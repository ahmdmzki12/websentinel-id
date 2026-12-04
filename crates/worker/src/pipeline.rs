use anyhow::Result;
use chrono::Utc;
use rand::Rng;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{RwLock, Semaphore, mpsc, watch};
use uuid::Uuid;
use websentinel_core::broker::{
    JobMessage, STREAM_ANALYZE, STREAM_FETCH, STREAM_RECHECK, StateBroker,
};
use websentinel_core::fusion::FusionConfig;
use websentinel_core::normalize::{AllowlistEntry, extract_site_key};
use websentinel_core::{
    AppConfig, CloakingSummary, DomainStatus, FetchMethod, FetchProfile, FindingEvent, Liveness,
    Reason, SourceKind, canonicalize_url, detect_institution_kind, fuse,
    has_non_root_path, institution_label, matches_allowlist,
};
use websentinel_db::models::SnapshotRow;
use websentinel_db::repo::{self, NewAnalysis, NewSnapshot};
use websentinel_discovery::certstream::{
    CertStreamConfig, CertStreamEvent, DEFAULT_CERTSTREAM_WS_URL, run_certstream_listener,
};
use websentinel_discovery::run_source_discovery;
use websentinel_extractors::{
    BanksConfig, BrandsConfig, HeuristicContext, LexiconEngine, LexiconTerm, ParsedHtml,
    compute_simhash, enrich_reasons_with_locations, extract_entities, extract_hackathon_forensics,
    merge_hackathon_forensics, parse_html, score_heuristics, simhash_distance,
};
use websentinel_fetcher::browser::{capture_with_chromium, fetch_diffbot_analyze};
use websentinel_fetcher::hackathon::{
    fetch_favicon_hash, fetch_hackathon_subpages, probe_deep_exposures,
};
use websentinel_fetcher::metadata::{collect_dns, collect_rdap, collect_tls};
use websentinel_fetcher::storage::EvidenceStore;
use websentinel_fetcher::{FetchOutcome, HttpFetcher};
use websentinel_llm::{
    LlmClient, LlmInvokeInput, OpenAiCompatClient, PROMPT_VERSION, analyze_with_llm,
    extract_hackathon_deposit_fields, heuristic_summary_id,
};

#[derive(Deserialize)]
struct SharedHostsFile {
    shared_hosts: Vec<String>,
}

pub fn load_shared_hosts(path: &Path) -> HashSet<String> {
    if let Ok(raw) = std::fs::read_to_string(path) {
        if let Ok(parsed) = serde_yaml::from_str::<SharedHostsFile>(&raw) {
            return parsed
                .shared_hosts
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
        }
    }
    ["blogspot.com", "github.io", "wordpress.com", "heylink.me"]
        .into_iter()
        .map(String::from)
        .collect()
}

pub struct PipelineCtx {
    pub pool: PgPool,
    pub broker: Arc<dyn StateBroker>,
    pub cfg: AppConfig,
    pub evidence: EvidenceStore,
    pub fetcher: HttpFetcher,
    pub lexicon: Arc<RwLock<LexiconEngine>>,
    pub banks_cfg: BanksConfig,
    pub brands_cfg: BrandsConfig,
    pub shared_hosts: HashSet<String>,
    pub llm: Arc<dyn LlmClient>,
    pub fetch_sem: Arc<Semaphore>,
}

impl PipelineCtx {
    pub async fn new(
        pool: PgPool,
        broker: Arc<dyn StateBroker>,
        cfg: AppConfig,
    ) -> Result<Arc<Self>> {
        let evidence = EvidenceStore::from_config(&cfg)?;
        let fetcher = HttpFetcher::new(&cfg.user_agent_contact);
        let banks_cfg = BanksConfig::from_yaml_file(&cfg.config_dir.join("banks.yaml"))
            .unwrap_or_else(|_| BanksConfig::builtin_default());
        let brands_cfg = BrandsConfig::from_yaml_file(&cfg.config_dir.join("brands.yaml"))
            .unwrap_or_else(|_| BrandsConfig::builtin_default());
        let shared_hosts = load_shared_hosts(&cfg.config_dir.join("shared_hosts.yaml"));

        let terms = repo::list_lexicon_terms(&pool, true).await?;
        let version = repo::compute_lexicon_version(&terms);
        let engine = build_lexicon_engine(version, &terms);

        let llm: Arc<dyn LlmClient> = Arc::new(OpenAiCompatClient::from_config(&cfg));
        let fetch_sem = Arc::new(Semaphore::new(cfg.fetch_concurrency.max(1)));

        Ok(Arc::new(Self {
            pool,
            broker,
            cfg,
            evidence,
            fetcher,
            lexicon: Arc::new(RwLock::new(engine)),
            banks_cfg,
            brands_cfg,
            shared_hosts,
            llm,
            fetch_sem,
        }))
    }

    pub async fn reload_lexicon(&self) -> Result<()> {
        let terms = repo::list_lexicon_terms(&self.pool, true).await?;
        let version = repo::compute_lexicon_version(&terms);
        let engine = build_lexicon_engine(version.clone(), &terms);
        *self.lexicon.write().await = engine;
        tracing::info!(version = %version, count = terms.len(), "Reloaded lexicon engine");
        Ok(())
    }

    pub async fn current_crawler_settings(&self) -> websentinel_db::models::CrawlerSettingsRow {
        repo::get_crawler_settings(&self.pool)
            .await
            .unwrap_or_else(|_| websentinel_db::models::CrawlerSettingsRow {
                id: 1,
                is_paused: false,
                fetch_concurrency: self.cfg.fetch_concurrency as i32,
                per_host_min_interval_secs: self.cfg.per_host_min_interval_secs as i32,
                connect_timeout_secs: 5,
                total_timeout_secs: 15,
                max_redirects: 5,
                max_body_kb: 2048,
                refetch_after_days: self.cfg.refetch_after_days as i32,
                max_attempts: self.cfg.max_attempts,
                enable_browser_screenshot: true,
                enable_rdap: true,
                enable_cloaking_probe: true,
                user_agent_contact: self.cfg.user_agent_contact.clone(),
                t_llm: self.cfg.t_llm as i16,
                llm_daily_budget_usd: self.cfg.llm_daily_budget_usd,
                updated_by: None,
                updated_at: Utc::now(),
            })
    }

    async fn emit_crawler_log(
        &self,
        event_type: &str,
        domain_id: Option<i64>,
        site_key: Option<&str>,
        status: Option<&str>,
        verdict: Option<&str>,
        risk_score: Option<i16>,
        message: String,
    ) {
        let ev = FindingEvent {
            id: format!("log-{}", Uuid::new_v4()),
            event_type: event_type.to_string(),
            domain_id,
            site_key: site_key.map(str::to_string),
            status: status.map(str::to_string),
            verdict: verdict.map(str::to_string),
            risk_score,
            message,
            created_at: Utc::now(),
        };
        let _ = self.broker.publish_finding(&ev).await;
    }

    /// Execute one discovery run immediately for a specific source (triggered from Admin UI).
    pub async fn run_single_source_now(&self, source_id: i64) -> Result<(i32, i32)> {
        let src = repo::get_source_by_id(&self.pool, source_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("sumber discovery tidak ditemukan"))?;
        let lexicon_rows = repo::list_lexicon_terms(&self.pool, true).await?;
        let lex_snapshot = self.lexicon.read().await.clone();
        self.execute_source_run(&src, &lex_snapshot, &lexicon_rows, true)
            .await
    }

    /// Capture and compress a headless Chromium screenshot on-demand for a domain's latest snapshot.
    pub async fn capture_domain_screenshot_now(
        &self,
        domain_id: i64,
    ) -> Result<websentinel_db::models::SnapshotRow> {
        let bin = self
            .cfg
            .chromium_bin
            .as_deref()
            .filter(|b| !b.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("CHROMIUM_BIN belum dikonfigurasi di server"))?;

        let domain = repo::get_domain(&self.pool, domain_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("domain tidak ditemukan"))?;
        let snap_id = domain
            .latest_snapshot_id
            .ok_or_else(|| anyhow::anyhow!("domain belum memiliki snapshot bukti"))?;
        let snap = repo::get_snapshot(&self.pool, snap_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("snapshot tidak ditemukan"))?;

        let target_url = snap.final_url.as_deref().unwrap_or(&snap.requested_url);
        let cap = capture_with_chromium(Some(bin), target_url)
            .await?
            .ok_or_else(|| anyhow::anyhow!("browser gagal dijalankan"))?;
        let shot_bytes = cap
            .screenshot_bytes
            .filter(|b| !b.is_empty())
            .ok_or_else(|| anyhow::anyhow!("halaman tidak menghasilkan gambar tangkapan layar"))?;

        let (shot_key, shot_sha) = self
            .evidence
            .put_immutable(
                "screenshots",
                &domain.site_key,
                cap.screenshot_ext,
                &shot_bytes,
            )
            .await?;

        self.emit_crawler_log(
            "crawler.screenshot",
            Some(domain.id),
            Some(&domain.site_key),
            Some("manual_ok"),
            None,
            None,
            format!(
                "[Screenshot Manual] {} berhasil dipotret ({} KB, .{})",
                domain.site_key,
                (shot_bytes.len() + 512) / 1024,
                cap.screenshot_ext
            ),
        )
        .await;

        sqlx::query(
            "UPDATE snapshots SET screenshot_object_key = $2, screenshot_sha256 = $3 WHERE id = $1",
        )
        .bind(snap.id)
        .bind(&shot_key)
        .bind(&shot_sha)
        .execute(&self.pool)
        .await?;

        repo::get_snapshot(&self.pool, snap.id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("snapshot gagal dimuat ulang"))
    }

    async fn execute_source_run(
        &self,
        src: &websentinel_db::models::SourceRow,
        lex_snapshot: &LexiconEngine,
        lexicon_rows: &[websentinel_db::models::LexiconTermRow],
        bypass_dedupe: bool,
    ) -> Result<(i32, i32)> {
        let quota_limit = src
            .config
            .get("daily_quota")
            .and_then(|v| v.as_i64())
            .unwrap_or(500);
        let day = Utc::now().format("%Y%m%d").to_string();
        let quota_key = format!("quota:src:{}:{day}", src.id);
        let run_id = repo::start_discovery_run(&self.pool, src.id).await?;

        self.emit_crawler_log(
            "crawler.discovery",
            None,
            None,
            Some("running"),
            None,
            None,
            format!("[Discovery] Memulai pencarian kandidat dari sumber {} ({:?})...", src.name, src.kind),
        )
        .await;

        match run_source_discovery(src, lex_snapshot, lexicon_rows, &self.cfg).await {
            Ok(candidates) => {
                let seen = candidates.len() as i32;
                let mut new_domains = 0i32;
                for cand in candidates {
                    let used = self.broker.incr_with_ttl(&quota_key, 172_800).await?;
                    if used > quota_limit {
                        tracing::warn!(source = %src.name, "Daily source quota reached");
                        break;
                    }
                    if let Ok(Some((_, is_new))) = self
                        .ingest_candidate(
                            &cand.url,
                            src.id,
                            Some(run_id),
                            cand.matched_term.as_deref(),
                            cand.context,
                            bypass_dedupe,
                            false,
                        )
                        .await
                    {
                        if is_new {
                            new_domains += 1;
                        }
                    }
                }
                repo::finish_discovery_run(
                    &self.pool,
                    run_id,
                    src.id,
                    "ok",
                    seen,
                    new_domains,
                    None,
                )
                .await?;
                self.emit_crawler_log(
                    "crawler.discovery",
                    None,
                    None,
                    Some("ok"),
                    None,
                    None,
                    format!(
                        "[Discovery OK] Sumber {}: {} kandidat ditemukan, {} domain baru diantrekan.",
                        src.name, seen, new_domains
                    ),
                )
                .await;
                Ok((seen, new_domains))
            }
            Err(e) => {
                let err_msg = e.to_string();
                let auto_disabled = repo::finish_discovery_run(
                    &self.pool,
                    run_id,
                    src.id,
                    "failed",
                    0,
                    0,
                    Some(&err_msg),
                )
                .await?;
                self.emit_crawler_log(
                    "crawler.error",
                    None,
                    None,
                    Some("discovery_failed"),
                    None,
                    None,
                    format!("[Discovery Gagal] Sumber {}: {}", src.name, err_msg),
                )
                .await;
                if auto_disabled {
                    let ev = repo::record_system_event(
                        &self.pool,
                        "source.health",
                        None,
                        None,
                        Some("disabled"),
                        None,
                        None,
                        &format!(
                            "Sumber {} dinonaktifkan otomatis setelah 5 kegagalan beruntun: {}",
                            src.name, err_msg
                        ),
                    )
                    .await?;
                    let _ = self.broker.publish_finding(&ev).await;
                }
                Err(e)
            }
        }
    }

    /// Normalize, check allowlist, dedup, persist candidate, and enqueue fetch (F2).
    pub async fn ingest_candidate(
        &self,
        raw_url: &str,
        source_id: i64,
        run_id: Option<i64>,
        matched_term: Option<&str>,
        context: serde_json::Value,
        bypass_dedupe_cooldown: bool,
        force_enqueue: bool,
    ) -> Result<Option<(i64, bool)>> {
        let canon = match canonicalize_url(raw_url, &self.shared_hosts) {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(url = %raw_url, error = %e, "Skipping invalid candidate URL");
                return Ok(None);
            }
        };

        let inst_kind = detect_institution_kind(&canon.site_key)
            .or_else(|| detect_institution_kind(&canon.host_ascii));
        let is_institutional_subpath = inst_kind.is_some() && has_non_root_path(&canon.url);
        let allowlist = repo::load_allowlist_entries(&self.pool).await?;
        if (matches_allowlist(&canon.site_key, &allowlist)
            || matches_allowlist(&canon.host_ascii, &allowlist))
            && !is_institutional_subpath
        {
            tracing::debug!(site_key = %canon.site_key, "Candidate skipped by allowlist");
            return Ok(None);
        }

        // Fast Redis dedup cooldown (6h) unless manual submission
        if !bypass_dedupe_cooldown {
            let dedupe_key = format!("dedupe:site:{}", canon.site_key);
            let acquired = self.broker.set_nx_ex(&dedupe_key, "1", 21_600).await?;
            if !acquired {
                // Still record sighting if needed, or dampen rapid duplicates
                tracing::trace!(site_key = %canon.site_key, "Dampened by Redis 6h dedup key");
                return Ok(None);
            }
        }

        let lex_ver = self.lexicon.read().await.version.clone();
        let live_cfg = self.current_crawler_settings().await;
        let outcome = repo::upsert_candidate(
            &self.pool,
            &canon,
            source_id,
            run_id,
            matched_term,
            Some(&lex_ver),
            context,
            i64::from(live_cfg.refetch_after_days),
            force_enqueue,
        )
        .await?;

        if outcome.should_enqueue_fetch {
            self.broker
                .enqueue_job(STREAM_FETCH, outcome.domain_id, Some(outcome.url_id), None, 1)
                .await?;
            self.emit_crawler_log(
                "crawler.queued",
                Some(outcome.domain_id),
                Some(&canon.site_key),
                Some("queued"),
                None,
                None,
                format!("[Antrean] {} masuk antrean fetch ({})", canon.site_key, canon.url),
            )
            .await;
        }

        Ok(Some((outcome.domain_id, outcome.is_new_domain)))
    }

    /// Ingest a single candidate from a continuous stream (e.g. CertStream realtime) with daily quota enforcement.
    pub async fn ingest_stream_candidate(
        &self,
        source_id: i64,
        daily_quota: i64,
        url: &str,
        matched_term: Option<&str>,
        context: serde_json::Value,
    ) -> Result<Option<(i64, bool)>> {
        if !allow_stream_quota(self.broker.as_ref(), source_id, daily_quota).await? {
            return Ok(None);
        }
        let res = self
            .ingest_candidate(url, source_id, None, matched_term, context, false, false)
            .await?;
        if res.is_some() {
            metrics::counter!("ct_ingested_total").increment(1);
        }
        Ok(res)
    }

    /// Self-managing supervisor that connects/disconnects the CertStream WebSocket listener
    /// dynamically based on whether a `ct_stream` source with `mode = "certstream"` is enabled
    /// and the global crawler is not paused.
    pub async fn run_certstream_supervisor(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        if self.cfg.replay_mode {
            return;
        }

        let allowlist_cache: Arc<RwLock<Vec<AllowlistEntry>>> = Arc::new(RwLock::new(
            repo::load_allowlist_entries(&self.pool)
                .await
                .unwrap_or_default(),
        ));
        let mut last_allowlist_refresh = tokio::time::Instant::now();
        let mut active_sig: Option<(i64, String, u8, i64)> = None;
        let mut child_shutdown: Option<watch::Sender<bool>> = None;

        let mut poll = tokio::time::interval(Duration::from_secs(15));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if let Some(tx) = child_shutdown.take() {
                        let _ = tx.send(true);
                    }
                    break;
                }
                _ = poll.tick() => {}
            }

            if *shutdown_rx.borrow() {
                if let Some(tx) = child_shutdown.take() {
                    let _ = tx.send(true);
                }
                break;
            }

            // Refresh allowlist cache every 5 minutes
            if last_allowlist_refresh.elapsed() >= Duration::from_secs(300) {
                if let Ok(fresh) = repo::load_allowlist_entries(&self.pool).await {
                    *allowlist_cache.write().await = fresh;
                    last_allowlist_refresh = tokio::time::Instant::now();
                }
            }

            let live_cfg = self.current_crawler_settings().await;
            let desired = if live_cfg.is_paused {
                None
            } else {
                match repo::list_sources(&self.pool).await {
                    Ok(sources) => sources.into_iter().find(|s| {
                        s.is_enabled
                            && s.kind == SourceKind::CtStream
                            && s.config.get("mode").and_then(|v| v.as_str()) == Some("certstream")
                    }),
                    Err(e) => {
                        tracing::warn!(error = %e, "CertStream supervisor failed to list sources");
                        continue;
                    }
                }
            };

            match desired {
                None => {
                    if let Some(tx) = child_shutdown.take() {
                        let _ = tx.send(true);
                        active_sig = None;
                        self.emit_crawler_log(
                            "crawler.discovery",
                            None,
                            None,
                            Some("certstream_stopped"),
                            None,
                            None,
                            "[CertStream] Listener realtime dihentikan (sumber nonaktif atau crawler dijeda).".into(),
                        )
                        .await;
                    }
                }
                Some(src) => {
                    let ws_url = src
                        .config
                        .get("ws_url")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .or_else(|| self.cfg.certstream_ws_url.clone())
                        .unwrap_or_else(|| DEFAULT_CERTSTREAM_WS_URL.to_string());
                    let min_score = src
                        .config
                        .get("min_score")
                        .and_then(|v| v.as_u64())
                        .map(|v| (v as u8).clamp(1, 5))
                        .unwrap_or(self.cfg.ct_min_score);
                    let daily_quota = src
                        .config
                        .get("daily_quota")
                        .and_then(|v| v.as_i64())
                        .map(|v| v.clamp(10, 100_000))
                        .unwrap_or(self.cfg.ct_stream_daily_quota);
                    let tld_blocklist: Vec<String> = src
                        .config
                        .get("tld_blocklist")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();

                    let next_sig = (src.id, ws_url.clone(), min_score, daily_quota);
                    if active_sig.as_ref() == Some(&next_sig) {
                        continue;
                    }

                    // Tear down previous listener if config changed
                    if let Some(old_tx) = child_shutdown.take() {
                        let _ = old_tx.send(true);
                    }

                    // Refresh allowlist immediately before starting stream
                    if let Ok(fresh) = repo::load_allowlist_entries(&self.pool).await {
                        *allowlist_cache.write().await = fresh;
                        last_allowlist_refresh = tokio::time::Instant::now();
                    }

                    let (c_tx, c_rx) = watch::channel(false);
                    let (ev_tx, mut ev_rx) = mpsc::channel::<CertStreamEvent>(64);
                    let cs_cfg = CertStreamConfig {
                        ws_url: ws_url.clone(),
                        min_score,
                        tld_blocklist,
                        ..CertStreamConfig::default()
                    };

                    tokio::spawn(run_certstream_listener(
                        cs_cfg,
                        self.lexicon.clone(),
                        allowlist_cache.clone(),
                        ev_tx,
                        c_rx,
                    ));

                    let p = self.clone();
                    let src_id = src.id;
                    tokio::spawn(async move {
                        let ingested_window = AtomicU64::new(0);
                        let mut quota_warned_day = String::new();
                        while let Some(ev) = ev_rx.recv().await {
                            match ev {
                                CertStreamEvent::Connected { ws_url } => {
                                    p.emit_crawler_log(
                                        "crawler.discovery",
                                        None,
                                        None,
                                        Some("certstream_connected"),
                                        None,
                                        None,
                                        format!(
                                            "[CertStream] Terhubung ke {ws_url} (min_score={min_score}, kuota={daily_quota}/hari)."
                                        ),
                                    )
                                    .await;
                                }
                                CertStreamEvent::Reconnecting {
                                    ws_url,
                                    backoff_secs,
                                    error,
                                } => {
                                    p.emit_crawler_log(
                                        "crawler.discovery",
                                        None,
                                        None,
                                        Some("certstream_reconnecting"),
                                        None,
                                        None,
                                        format!(
                                            "[CertStream] Reconnecting ke {ws_url} dalam {backoff_secs}d ({error})."
                                        ),
                                    )
                                    .await;
                                }
                                CertStreamEvent::Batch { candidates } => {
                                    for cand in candidates {
                                        match p
                                            .ingest_stream_candidate(
                                                src_id,
                                                daily_quota,
                                                &cand.url,
                                                cand.matched_term.as_deref(),
                                                cand.context,
                                            )
                                            .await
                                        {
                                            Ok(Some(_)) => {
                                                ingested_window.fetch_add(1, Ordering::Relaxed);
                                            }
                                            Ok(None) => {
                                                // If quota hit, log once per UTC day
                                                let day = Utc::now().format("%Y%m%d").to_string();
                                                if quota_warned_day != day {
                                                    let q_key = format!("quota:src:{src_id}:{day}");
                                                    if let Ok(cnt) = p.broker.get_float(&q_key).await {
                                                        if cnt as i64 >= daily_quota {
                                                            quota_warned_day = day;
                                                            p.emit_crawler_log(
                                                                "crawler.discovery",
                                                                None,
                                                                None,
                                                                Some("certstream_quota"),
                                                                None,
                                                                None,
                                                                format!(
                                                                    "[CertStream] Kuota harian ({daily_quota} kandidat) tercapai; kandidat baru ditahan hingga besok."
                                                                ),
                                                            )
                                                            .await;
                                                        }
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                tracing::debug!(error = %e, "CertStream candidate ingest error");
                                            }
                                        }
                                    }
                                }
                                CertStreamEvent::Summary {
                                    seen,
                                    passed,
                                    dropped_allowlist,
                                    dropped_dedupe,
                                    dropped_score,
                                } => {
                                    let ingested = ingested_window.swap(0, Ordering::Relaxed);
                                    p.emit_crawler_log(
                                        "crawler.discovery",
                                        None,
                                        None,
                                        Some("certstream_connected"),
                                        None,
                                        None,
                                        format!(
                                            "[CertStream] {seen} domain dilihat · {passed} lolos prefilter · {ingested} diantrekan (drop: allowlist={dropped_allowlist}, dedup={dropped_dedupe}, skor={dropped_score})."
                                        ),
                                    )
                                    .await;
                                }
                            }
                        }
                    });

                    active_sig = Some(next_sig);
                    child_shutdown = Some(c_tx);
                }
            }
        }
    }

    /// Run scheduled discovery sources via FOR UPDATE SKIP LOCKED (FR-1.2, FR-1.4).
    pub async fn run_scheduler_tick(&self) -> Result<()> {
        let live_cfg = self.current_crawler_settings().await;
        if live_cfg.is_paused {
            return Ok(());
        }

        // 1. Move due retries from jobs:retry ZSET back to target streams
        let moved = self.broker.move_due_retries(100).await?;
        if moved > 0 {
            tracing::info!(moved, "Moved due retry jobs back to streams");
        }

        // 2. Claim due sources and run discovery (skipped in REPLAY_MODE)
        if !self.cfg.replay_mode {
            let due_sources = repo::claim_due_sources(&self.pool, 5).await?;
            let lexicon_rows = repo::list_lexicon_terms(&self.pool, true).await?;
            let lex_snapshot = self.lexicon.read().await.clone();

            for src in due_sources {
                let _ = self
                    .execute_source_run(&src, &lex_snapshot, &lexicon_rows, false)
                    .await;
            }
        }

        // 3. Enqueue due rechecks (FR-9.1)
        let due_rechecks = repo::claim_due_rechecks(&self.pool, 25).await?;
        for dom in due_rechecks {
            self.broker
                .enqueue_job(STREAM_RECHECK, dom.id, None, None, 1)
                .await?;
        }

        Ok(())
    }

    /// Reconciler (PRD §7.2, §8.3): re-enqueue stuck domains older than 15 minutes.
    pub async fn run_reconciler_tick(&self) -> Result<()> {
        let stuck = repo::find_stuck_domains(&self.pool, 15, 200).await?;
        for (domain_id, status) in stuck {
            match status {
                DomainStatus::Queued | DomainStatus::Fetching => {
                    repo::mark_domain_status(&self.pool, domain_id, DomainStatus::Queued, None)
                        .await?;
                    let url_id = repo::get_latest_url_for_domain(&self.pool, domain_id)
                        .await?
                        .map(|u| u.id);
                    self.broker
                        .enqueue_job(STREAM_FETCH, domain_id, url_id, None, 1)
                        .await?;
                }
                DomainStatus::Analyzing => {
                    self.broker
                        .enqueue_job(STREAM_ANALYZE, domain_id, None, None, 1)
                        .await?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Retention job (FR-3.6): remove expired HTML/screenshot files while preserving DB hashes & metadata.
    pub async fn run_retention_tick(&self) -> Result<usize> {
        let expired = repo::find_expired_evidence_objects(&self.pool).await?;
        let mut cleaned = 0usize;
        for (snap_id, html_key, shot_key) in expired {
            if let Some(k) = html_key {
                let _ = self.evidence.delete_key(&k).await;
            }
            if let Some(k) = shot_key {
                let _ = self.evidence.delete_key(&k).await;
            }
            repo::clear_snapshot_object_keys(&self.pool, snap_id).await?;
            cleaned += 1;
        }
        Ok(cleaned)
    }

    async fn build_snapshot_from_fetch(
        &self,
        domain_id: i64,
        url_id: Option<i64>,
        site_key: &str,
        fallback_url: &str,
        profile: FetchProfile,
        fetch_out: &FetchOutcome,
        dns_json: Option<serde_json::Value>,
        tls_json: Option<serde_json::Value>,
    ) -> Result<NewSnapshot> {
        if let Some(err_code) = &fetch_out.error_code {
            return Ok(NewSnapshot {
                domain_id,
                url_id,
                method: FetchMethod::Http,
                profile: profile.as_str().into(),
                requested_url: fetch_out.requested_url.clone(),
                final_url: fetch_out.final_url.clone(),
                http_status: fetch_out.http_status,
                error_code: Some(err_code.clone()),
                redirect_chain: serde_json::to_value(&fetch_out.redirect_chain)?,
                response_headers: serde_json::to_value(&fetch_out.response_headers)?,
                title: None,
                text_content: None,
                text_sha256: None,
                html_sha256: None,
                html_object_key: None,
                screenshot_object_key: None,
                screenshot_sha256: None,
                dns: dns_json,
                tls: tls_json,
                bytes_downloaded: Some(fetch_out.bytes_downloaded as i32),
                duration_ms: Some(fetch_out.duration_ms),
            });
        }

        let raw_html = fetch_out.raw_html.as_deref().unwrap_or_default();
        let (html_key, html_sha) = self
            .evidence
            .put_immutable("html", site_key, "html", raw_html)
            .await?;
        let html_str = String::from_utf8_lossy(raw_html);
        let parsed = parse_html(
            &html_str,
            fetch_out.final_url.as_deref().or(Some(fallback_url)),
            site_key,
        );

        Ok(NewSnapshot {
            domain_id,
            url_id,
            method: FetchMethod::Http,
            profile: profile.as_str().into(),
            requested_url: fetch_out.requested_url.clone(),
            final_url: fetch_out.final_url.clone(),
            http_status: fetch_out.http_status,
            error_code: None,
            redirect_chain: serde_json::to_value(&fetch_out.redirect_chain)?,
            response_headers: serde_json::to_value(&fetch_out.response_headers)?,
            title: Some(parsed.title),
            text_content: Some(parsed.text_content),
            text_sha256: Some(parsed.text_sha256),
            html_sha256: Some(html_sha),
            html_object_key: Some(html_key),
            screenshot_object_key: None,
            screenshot_sha256: None,
            dns: dns_json,
            tls: tls_json,
            bytes_downloaded: Some(fetch_out.bytes_downloaded as i32),
            duration_ms: Some(fetch_out.duration_ms),
        })
    }

    /// On-demand dual-profile cloaking probe triggered by an analyst from the workbench UI.
    pub async fn probe_cloaking_for_domain(&self, domain_id: i64) -> Result<CloakingSummary> {
        let domain = repo::get_domain(&self.pool, domain_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("domain tidak ditemukan"))?;
        let latest_url = repo::get_latest_url_for_domain(&self.pool, domain.id).await?;
        let url_id = latest_url.as_ref().map(|u| u.id);
        let url_str = latest_url
            .map(|u| u.url)
            .unwrap_or_else(|| format!("https://{}/", domain.site_key));

        let live_cfg = self.current_crawler_settings().await;
        let runtime_fetcher = HttpFetcher::with_runtime_limits(
            &live_cfg.user_agent_contact,
            live_cfg.connect_timeout_secs as u64,
            live_cfg.total_timeout_secs as u64,
            live_cfg.max_redirects as usize,
            live_cfg.max_body_kb as usize,
        );

        let _permit = self.fetch_sem.acquire().await?;
        self.emit_crawler_log(
            "crawler.cloaking",
            Some(domain.id),
            Some(&domain.site_key),
            Some("probing"),
            None,
            None,
            format!("[Uji Cloaking] Membandingkan profil Desktop vs Mobile+Google Referer untuk {}", url_str),
        )
        .await;

        let (desktop_out, dns_meta) = tokio::join!(
            runtime_fetcher.fetch_with_profile(&url_str, FetchProfile::Desktop),
            collect_dns(&domain.site_key),
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mobile_out = runtime_fetcher
            .fetch_with_profile(&url_str, FetchProfile::MobileGoogleRef)
            .await;

        let tls_meta = if url_str.starts_with("https://") {
            if let Some(addr) = desktop_out.pinned_addr.or(mobile_out.pinned_addr) {
                collect_tls(&domain.site_key, addr).await
            } else {
                None
            }
        } else {
            None
        };
        let dns_json = serde_json::to_value(&dns_meta).ok();
        let tls_json = tls_meta.as_ref().and_then(|t| serde_json::to_value(t).ok());

        let desktop_snap = self
            .build_snapshot_from_fetch(
                domain.id,
                url_id,
                &domain.site_key,
                &url_str,
                FetchProfile::Desktop,
                &desktop_out,
                dns_json.clone(),
                tls_json.clone(),
            )
            .await?;
        let mobile_snap = self
            .build_snapshot_from_fetch(
                domain.id,
                url_id,
                &domain.site_key,
                &url_str,
                FetchProfile::MobileGoogleRef,
                &mobile_out,
                dns_json,
                tls_json,
            )
            .await?;

        let desktop_snap_id = repo::insert_snapshot_only(&self.pool, &desktop_snap).await?;
        let mobile_snap_id = repo::insert_snapshot_only(&self.pool, &mobile_snap).await?;

        // Point latest_snapshot_id at a readable snapshot if available
        let primary_snap_id = if mobile_out.error_code.is_none() && desktop_out.error_code.is_some() {
            mobile_snap_id
        } else {
            desktop_snap_id
        };
        sqlx::query("UPDATE domains SET latest_snapshot_id = $2, last_fetched_at = now() WHERE id = $1")
            .bind(domain.id)
            .bind(primary_snap_id)
            .execute(&self.pool)
            .await?;

        if desktop_out.error_code.is_none() || mobile_out.error_code.is_none() {
            if let Some(summary) = self.analyze_domain_inner(domain.id).await? {
                return Ok(summary);
            }
        }

        // Both profiles errored; still persist a clean non-cloaked comparison summary
        let fallback = CloakingSummary {
            is_cloaked: false,
            trigger_reasons: vec![],
            desktop_snapshot_id: Some(desktop_snap_id),
            mobile_snapshot_id: Some(mobile_snap_id),
            desktop_http_status: desktop_out.http_status,
            mobile_http_status: mobile_out.http_status,
            desktop_final_url: desktop_out.final_url,
            mobile_final_url: mobile_out.final_url,
            desktop_score: None,
            mobile_score: None,
            simhash_distance: None,
            checked_at: Utc::now(),
        };
        let summary_json = serde_json::to_value(&fallback)?;
        let inst_kind = detect_institution_kind(&domain.site_key);
        repo::update_domain_cloaking_and_institution(
            &self.pool,
            domain.id,
            false,
            Some(&summary_json),
            domain.is_institutional || (inst_kind.is_some() && has_non_root_path(&url_str)),
            inst_kind,
            None,
        )
        .await?;
        Ok(fallback)
    }

    /// On-demand Hackathon 303 passive evidence collector:
    /// favicon mmh3, subpages (/deposit, /link-alternatif, /rtp, /terms), read-only DEEP_* probes,
    /// and optional Netra AI deposit field extraction.
    pub async fn run_hackathon_deep_collect(
        &self,
        domain_id: i64,
    ) -> Result<websentinel_core::DomainHackathonForensics> {
        let domain = repo::get_domain(&self.pool, domain_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("domain tidak ditemukan"))?;
        let snap_id = domain
            .latest_snapshot_id
            .ok_or_else(|| anyhow::anyhow!("domain belum memiliki snapshot"))?;
        let snap = repo::get_snapshot(&self.pool, snap_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("snapshot tidak ditemukan"))?;
        let base_url = snap
            .final_url
            .clone()
            .unwrap_or_else(|| snap.requested_url.clone());
        let (raw_html, parsed) = self.load_and_parse_snapshot(&snap, &domain.site_key).await;

        let live_cfg = self.current_crawler_settings().await;
        let runtime_fetcher = HttpFetcher::with_runtime_limits(
            &live_cfg.user_agent_contact,
            live_cfg.connect_timeout_secs as u64,
            live_cfg.total_timeout_secs as u64,
            live_cfg.max_redirects as usize,
            live_cfg.max_body_kb as usize,
        );

        let _permit = self.fetch_sem.acquire().await?;
        let (favicon_res, subpages, deep_probes) = tokio::join!(
            fetch_favicon_hash(&runtime_fetcher, &base_url, &raw_html),
            fetch_hackathon_subpages(&runtime_fetcher, &base_url, &domain.site_key, &parsed.raw_links),
            probe_deep_exposures(&runtime_fetcher, &base_url, &raw_html),
        );

        let mut forensics = repo::get_domain_forensics(&self.pool, domain.id)
            .await?
            .unwrap_or_default();
        let mut new_entities: Vec<websentinel_core::ExtractedEntity> = Vec::new();

        if let Some((mmh3, sha)) = favicon_res {
            forensics.favicon_mmh3 = Some(mmh3);
            forensics.favicon_sha256 = Some(sha);
            new_entities.push(websentinel_core::ExtractedEntity {
                kind: websentinel_core::EntityKind::FaviconHash,
                provider: "MMH3".into(),
                value: mmh3.to_string(),
                strength: 1,
                context_excerpt: None,
            });
        }

        // Extract entities from captured subpages (especially /deposit and /link-alternatif)
        let empty_headers = std::collections::HashMap::new();
        for sub in &subpages {
            if let Some(exc) = &sub.excerpt {
                let (ents, _) = extract_entities(exc, exc, &self.banks_cfg);
                let sub_forensics =
                    extract_hackathon_forensics(exc, exc, &empty_headers, &[], &ents, &[]);
                merge_hackathon_forensics(&mut forensics, sub_forensics);
                new_entities.extend(ents);

                // Optional Netra AI extraction on /deposit text when credentials are configured
                if sub.path.contains("deposit")
                    && !self.cfg.replay_mode
                    && self.cfg.has_llm_credentials()
                {
                    if let Ok(ai_dep) =
                        extract_hackathon_deposit_fields(self.llm.as_ref(), &domain.site_key, exc)
                            .await
                    {
                        for inst in ai_dep.instruments {
                            if !forensics
                                .payment_instruments
                                .iter()
                                .any(|p| p.detail == inst.detail)
                            {
                                forensics.payment_instruments.push(inst);
                            }
                        }
                        if forensics.min_deposit.is_none() {
                            forensics.min_deposit = ai_dep.min_deposit;
                        }
                        if forensics.min_withdraw.is_none() {
                            forensics.min_withdraw = ai_dep.min_withdraw;
                        }
                        if forensics.operating_hours.is_none() {
                            forensics.operating_hours = ai_dep.operating_hours;
                        }
                    }
                }
            }
        }

        forensics.subpages = subpages;
        forensics.deep_probes = deep_probes;
        forensics.baseline.dns_active = snap
            .dns
            .as_ref()
            .and_then(|d| d.get("a"))
            .and_then(|a| a.as_array())
            .map(|arr| !arr.is_empty());
        if forensics.baseline.recorded_at.is_none() {
            forensics.baseline.recorded_at = Some(Utc::now());
        }
        if forensics.baseline.safe_browsing.is_empty() {
            forensics.baseline.safe_browsing = "Belum ditandai pada saat pemeriksaan".into();
        }

        repo::upsert_domain_forensics(&self.pool, domain.id, &forensics).await?;
        if !new_entities.is_empty() {
            let _ = repo::link_entities_and_cluster(
                &self.pool,
                domain.id,
                snap.id,
                domain.category,
                &new_entities,
            )
            .await;
        }

        self.emit_crawler_log(
            "crawler.hackathon_collect",
            Some(domain.id),
            Some(&domain.site_key),
            Some("completed"),
            None,
            None,
            format!(
                "[Hackathon Collect] {}: {} subpages, {} deep probes, favicon mmh3={:?}",
                domain.site_key,
                forensics.subpages.len(),
                forensics.deep_probes.len(),
                forensics.favicon_mmh3
            ),
        )
        .await;

        Ok(forensics)
    }

    /// Execute one fetch job with CAS claim, per-host rate limit, SSRF guard, dual-profile probe, and immutable evidence (F3).
    pub async fn process_fetch_job(&self, job: &JobMessage) -> Result<()> {
        let live_cfg = self.current_crawler_settings().await;
        if live_cfg.is_paused {
            self.broker.schedule_retry(job, 30).await?;
            return Ok(());
        }

        let Some(domain) = repo::claim_domain_for_fetch(&self.pool, job.domain_id).await? else {
            // Duplicate / already claimed -> idempotent skip
            return Ok(());
        };

        // Per-host rate limit via Redis (FR-3.8)
        let rl_key = format!("rl:host:{}", domain.site_key);
        let min_interval = live_cfg.per_host_min_interval_secs.max(1) as u64;
        let allowed = self.broker.set_nx_ex(&rl_key, "1", min_interval).await?;
        if !allowed {
            repo::mark_domain_status(&self.pool, domain.id, DomainStatus::Queued, None).await?;
            self.broker.schedule_retry(job, min_interval).await?;
            self.emit_crawler_log(
                "crawler.fetch",
                Some(domain.id),
                Some(&domain.site_key),
                Some("rate_limited"),
                None,
                None,
                format!("[Rate Limit] {} ditunda {min_interval}d sebelum fetch ulang.", domain.site_key),
            )
            .await;
            return Ok(());
        }

        let _permit = self.fetch_sem.acquire().await?;

        let target_url = if let Some(uid) = job.url_id {
            repo::get_url_by_id(&self.pool, uid)
                .await?
                .map(|u| u.url)
        } else {
            None
        };
        let url_str = match target_url {
            Some(u) => u,
            None => repo::get_latest_url_for_domain(&self.pool, domain.id)
                .await?
                .map(|u| u.url)
                .unwrap_or_else(|| format!("https://{}/", domain.site_key)),
        };

        self.emit_crawler_log(
            "crawler.fetch",
            Some(domain.id),
            Some(&domain.site_key),
            Some("fetching"),
            None,
            None,
            format!("[Fetch] Mengambil halaman {} (percobaan #{})", url_str, job.attempt),
        )
        .await;

        let runtime_fetcher = HttpFetcher::with_runtime_limits(
            &live_cfg.user_agent_contact,
            live_cfg.connect_timeout_secs as u64,
            live_cfg.total_timeout_secs as u64,
            live_cfg.max_redirects as usize,
            live_cfg.max_body_kb as usize,
        );
        let (fetch_out, dns_meta, rdap_opt) = tokio::join!(
            runtime_fetcher.fetch_with_profile(&url_str, FetchProfile::Desktop),
            collect_dns(&domain.site_key),
            async {
                if live_cfg.enable_rdap {
                    collect_rdap(&domain.site_key, &runtime_fetcher.user_agent_desktop).await
                } else {
                    None
                }
            }
        );

        let should_probe_mobile = live_cfg.enable_cloaking_probe
            && !matches!(
                fetch_out.error_code.as_deref(),
                Some("dns_nxdomain" | "ssrf_blocked")
            );
        let mobile_out = if should_probe_mobile {
            tokio::time::sleep(Duration::from_millis(400)).await;
            Some(
                runtime_fetcher
                    .fetch_with_profile(&url_str, FetchProfile::MobileGoogleRef)
                    .await,
            )
        } else {
            None
        };

        let tls_meta = if url_str.starts_with("https://") {
            let pinned = fetch_out
                .pinned_addr
                .or_else(|| mobile_out.as_ref().and_then(|m| m.pinned_addr));
            if let Some(addr) = pinned {
                collect_tls(&domain.site_key, addr).await
            } else {
                None
            }
        } else {
            None
        };
        if let Some(rdap) = rdap_opt {
            let _ = repo::upsert_domain_intel(
                &self.pool,
                domain.id,
                rdap.registered_at,
                rdap.expires_at,
                rdap.registrar.as_deref(),
                Some(&rdap.nameservers),
                rdap.raw,
            )
            .await;
        }

        let dns_json = serde_json::to_value(&dns_meta).ok();
        let tls_json = tls_meta.as_ref().and_then(|t| serde_json::to_value(t).ok());
        let desktop_snap = self
            .build_snapshot_from_fetch(
                domain.id,
                job.url_id,
                &domain.site_key,
                &url_str,
                FetchProfile::Desktop,
                &fetch_out,
                dns_json.clone(),
                tls_json.clone(),
            )
            .await?;

        let mobile_succeeded = mobile_out
            .as_ref()
            .map(|m| m.error_code.is_none())
            .unwrap_or(false);

        if let Some(err_code) = &fetch_out.error_code {
            // Classic cloaking: Desktop got 403/404 (`http_4xx`) while Mobile+GoogleRef got 200 OK
            if err_code == "http_4xx" && mobile_succeeded {
                if let Some(m_out) = &mobile_out {
                    let _ = repo::insert_snapshot_only(&self.pool, &desktop_snap).await?;
                    let mobile_snap = self
                        .build_snapshot_from_fetch(
                            domain.id,
                            job.url_id,
                            &domain.site_key,
                            &url_str,
                            FetchProfile::MobileGoogleRef,
                            m_out,
                            dns_json,
                            tls_json,
                        )
                        .await?;
                    repo::insert_snapshot_and_advance(&self.pool, &mobile_snap, DomainStatus::Analyzing)
                        .await?;
                    self.emit_crawler_log(
                        "crawler.cloaking",
                        Some(domain.id),
                        Some(&domain.site_key),
                        Some("status_flip"),
                        None,
                        None,
                        format!(
                            "[Indikasi Cloaking] {} Desktop HTTP {} tetapi Mobile+Google Ref HTTP {} ({} KB)",
                            domain.site_key,
                            fetch_out.http_status.unwrap_or(0),
                            m_out.http_status.unwrap_or(0),
                            (m_out.bytes_downloaded + 512) / 1024,
                        ),
                    )
                    .await;
                    self.broker
                        .enqueue_job(STREAM_ANALYZE, domain.id, job.url_id, None, 1)
                        .await?;
                    return Ok(());
                }
            }

            if fetch_out.is_transient_error() && job.attempt < live_cfg.max_attempts {
                let delay_secs = match job.attempt {
                    1 => 60,
                    2 => 300,
                    _ => 1800,
                };
                repo::insert_snapshot_and_advance(&self.pool, &desktop_snap, DomainStatus::Queued)
                    .await?;
                self.broker.schedule_retry(job, delay_secs).await?;
                self.emit_crawler_log(
                    "crawler.error",
                    Some(domain.id),
                    Some(&domain.site_key),
                    Some("retry"),
                    None,
                    None,
                    format!("[Fetch Retry] {}: {} (tunda {delay_secs}d)", domain.site_key, err_code),
                )
                .await;
            } else {
                repo::insert_snapshot_and_advance(
                    &self.pool,
                    &desktop_snap,
                    DomainStatus::FetchFailed,
                )
                .await?;
                if let Some(m_out) = &mobile_out {
                    let mobile_snap = self
                        .build_snapshot_from_fetch(
                            domain.id,
                            job.url_id,
                            &domain.site_key,
                            &url_str,
                            FetchProfile::MobileGoogleRef,
                            m_out,
                            dns_json,
                            tls_json,
                        )
                        .await?;
                    let _ = repo::insert_snapshot_only(&self.pool, &mobile_snap).await;
                }
                self.emit_crawler_log(
                    "crawler.error",
                    Some(domain.id),
                    Some(&domain.site_key),
                    Some("fetch_failed"),
                    None,
                    None,
                    format!("[Fetch Gagal] {}: {}", domain.site_key, err_code),
                )
                .await;
                if job.attempt >= live_cfg.max_attempts {
                    repo::insert_dead_letter(
                        &self.pool,
                        STREAM_FETCH,
                        serde_json::to_value(job)?,
                        err_code,
                        job.attempt,
                    )
                    .await?;
                }
            }
            return Ok(());
        }

        repo::insert_snapshot_and_advance(&self.pool, &desktop_snap, DomainStatus::Analyzing).await?;
        if let Some(m_out) = &mobile_out {
            let mobile_snap = self
                .build_snapshot_from_fetch(
                    domain.id,
                    job.url_id,
                    &domain.site_key,
                    &url_str,
                    FetchProfile::MobileGoogleRef,
                    m_out,
                    dns_json,
                    tls_json,
                )
                .await?;
            let _ = repo::insert_snapshot_only(&self.pool, &mobile_snap).await?;
        }

        self.emit_crawler_log(
            "crawler.fetch",
            Some(domain.id),
            Some(&domain.site_key),
            Some("analyzing"),
            None,
            None,
            format!(
                "[Fetch OK] {} HTTP {} ({} KB, {} ms){}",
                domain.site_key,
                fetch_out.http_status.unwrap_or(0),
                (fetch_out.bytes_downloaded + 512) / 1024,
                fetch_out.duration_ms,
                if mobile_out.is_some() { " + probe mobile" } else { "" }
            ),
        )
        .await;
        self.broker
            .enqueue_job(STREAM_ANALYZE, domain.id, job.url_id, None, 1)
            .await?;

        Ok(())
    }

    async fn load_and_parse_snapshot(&self, snap: &SnapshotRow, site_key: &str) -> (String, ParsedHtml) {
        let raw_html_str = if let Some(k) = snap.html_object_key.as_deref() {
            self.evidence
                .read_bytes(k)
                .await
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        } else {
            String::new()
        };

        let parsed = if !raw_html_str.is_empty() {
            parse_html(
                &raw_html_str,
                snap.final_url.as_deref().or(Some(&snap.requested_url)),
                site_key,
            )
        } else {
            let text = snap.text_content.clone().unwrap_or_default();
            let mut h = Sha256::new();
            h.update(text.as_bytes());
            ParsedHtml {
                title: snap.title.clone().unwrap_or_default(),
                text_content: text.clone(),
                text_sha256: h.finalize().to_vec(),
                simhash: compute_simhash(&text),
                ..Default::default()
            }
        };
        (raw_html_str, parsed)
    }

    /// Execute one analysis job: cloaking comparison -> extraction -> heuristics -> optional LLM + grounding -> fusion -> clustering (F4, F8).
    pub async fn process_analyze_job(&self, job: &JobMessage) -> Result<()> {
        let _ = self.analyze_domain_inner(job.domain_id).await?;
        Ok(())
    }

    async fn analyze_domain_inner(&self, domain_id: i64) -> Result<Option<CloakingSummary>> {
        let Some(domain) = repo::get_domain(&self.pool, domain_id).await? else {
            return Ok(None);
        };
        let Some(snap_id) = domain.latest_snapshot_id else {
            return Ok(None);
        };
        let Some(latest_snap) = repo::get_snapshot(&self.pool, snap_id).await? else {
            return Ok(None);
        };

        let intel = repo::get_domain_intel(&self.pool, domain.id).await?;
        let domain_age_days = intel
            .and_then(|i| i.registered_at)
            .map(|r| (Utc::now() - r).num_days());
        let lexicon = self.lexicon.read().await.clone();

        // Dual-profile cloaking comparison when both desktop and mobile_google_ref snapshots exist
        let desktop_snap = repo::get_latest_snapshot_by_profile(&self.pool, domain.id, "desktop").await?;
        let mobile_snap =
            repo::get_latest_snapshot_by_profile(&self.pool, domain.id, "mobile_google_ref").await?;

        let mut cloaking_summary: Option<CloakingSummary> = None;
        let mut snap = latest_snap;
        let mut preloaded_snap_content: Option<(String, ParsedHtml)> = None;

        if let (Some(d_snap), Some(m_snap)) = (desktop_snap, mobile_snap) {
            let d_readable = d_snap.error_code.is_none()
                && (d_snap.html_object_key.is_some() || d_snap.text_content.is_some());
            let m_readable = m_snap.error_code.is_none()
                && (m_snap.html_object_key.is_some() || m_snap.text_content.is_some());

            let (d_html, d_parsed, d_score) = if d_readable {
                let (h, p) = self.load_and_parse_snapshot(&d_snap, &domain.site_key).await;
                let (ents, qris) = extract_entities(&p.text_content, &h, &self.banks_cfg);
                let sc = score_heuristics(
                    &HeuristicContext {
                        site_key: &domain.site_key,
                        host_ascii: &domain.site_key,
                        idn_mixed_script: domain.host_display != domain.site_key,
                        domain_age_days,
                        parsed: &p,
                        entities: &ents,
                        mentions_qris: qris,
                        allowlisted: false,
                    },
                    &lexicon,
                    &self.brands_cfg,
                )
                .score;
                (Some(h), Some(p), Some(sc))
            } else {
                (None, None, None)
            };

            let (m_html, m_parsed, m_score) = if m_readable {
                let (h, p) = self.load_and_parse_snapshot(&m_snap, &domain.site_key).await;
                let (ents, qris) = extract_entities(&p.text_content, &h, &self.banks_cfg);
                let sc = score_heuristics(
                    &HeuristicContext {
                        site_key: &domain.site_key,
                        host_ascii: &domain.site_key,
                        idn_mixed_script: domain.host_display != domain.site_key,
                        domain_age_days,
                        parsed: &p,
                        entities: &ents,
                        mentions_qris: qris,
                        allowlisted: false,
                    },
                    &lexicon,
                    &self.brands_cfg,
                )
                .score;
                (Some(h), Some(p), Some(sc))
            } else {
                (None, None, None)
            };

            let summary = evaluate_cloaking(
                &d_snap,
                d_parsed.as_ref(),
                d_score,
                &m_snap,
                m_parsed.as_ref(),
                m_score,
                &self.shared_hosts,
            );

            if summary.is_cloaked && m_readable {
                // Promote mobile_google_ref snapshot as active forensic evidence
                snap = m_snap;
                if let (Some(mh), Some(mp)) = (m_html, m_parsed) {
                    preloaded_snap_content = Some((mh, mp));
                }
                self.emit_crawler_log(
                    "crawler.cloaking",
                    Some(domain.id),
                    Some(&domain.site_key),
                    Some("cloaking_detected"),
                    None,
                    m_score.map(|s| s as i16),
                    format!(
                        "[Cloaking Terdeteksi] {} ({}) — Desktop skor {} vs Mobile+Google Ref skor {}",
                        domain.site_key,
                        summary.trigger_reasons.join(", "),
                        d_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                        m_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    ),
                )
                .await;
            } else if snap.id == d_snap.id {
                if let (Some(dh), Some(dp)) = (d_html, d_parsed) {
                    preloaded_snap_content = Some((dh, dp));
                }
            } else if snap.id == m_snap.id {
                if let (Some(mh), Some(mp)) = (m_html, m_parsed) {
                    preloaded_snap_content = Some((mh, mp));
                }
            }

            cloaking_summary = Some(summary);
        }

        let is_cloaked = cloaking_summary
            .as_ref()
            .map(|c| c.is_cloaked)
            .unwrap_or(false);

        let (raw_html_str, mut parsed) = match preloaded_snap_content {
            Some(pair) => pair,
            None => self.load_and_parse_snapshot(&snap, &domain.site_key).await,
        };

        // Optional Diffbot Analyze SPA enrichment when passive HTTP saw minimal shell HTML
        if parsed.is_suspected_spa && self.cfg.diffbot_token.is_some() {
            let target_url = snap.final_url.as_deref().unwrap_or(&snap.requested_url);
            if let Ok(Some(db_res)) =
                fetch_diffbot_analyze(self.cfg.diffbot_token.as_deref(), target_url).await
            {
                if let Some(t) = db_res.title {
                    if parsed.title.is_empty() {
                        parsed.title = t;
                    }
                }
                if let Some(txt) = db_res.text {
                    if txt.chars().count() > parsed.text_content.chars().count() {
                        parsed.text_content = txt;
                        self.emit_crawler_log(
                            "crawler.analyze",
                            Some(domain.id),
                            Some(&domain.site_key),
                            Some("diffbot_spa"),
                            None,
                            None,
                            format!(
                                "[Diffbot Analyze] Ekstraksi SPA {} berhasil ({} karakter)",
                                domain.site_key,
                                parsed.text_content.chars().count()
                            ),
                        )
                        .await;
                    }
                }
            }
        }

        let (mut entities, mentions_qris) =
            extract_entities(&parsed.text_content, &raw_html_str, &self.banks_cfg);

        // Also include DNS IP/NS as weak entities (strength = 0)
        if let Some(dns_val) = &snap.dns {
            if let Some(ips) = dns_val.get("a").and_then(|v| v.as_array()) {
                for ip in ips.iter().filter_map(|v| v.as_str()).take(3) {
                    entities.push(websentinel_core::ExtractedEntity {
                        kind: websentinel_core::EntityKind::Ip,
                        provider: String::new(),
                        value: ip.to_string(),
                        strength: 0,
                        context_excerpt: None,
                    });
                }
            }
            if let Some(nss) = dns_val.get("ns").and_then(|v| v.as_array()) {
                for ns in nss.iter().filter_map(|v| v.as_str()).take(4) {
                    entities.push(websentinel_core::ExtractedEntity {
                        kind: websentinel_core::EntityKind::Nameserver,
                        provider: String::new(),
                        value: ns.to_lowercase(),
                        strength: 0,
                        context_excerpt: None,
                    });
                }
            }
        }

        let allowlist = repo::load_allowlist_entries(&self.pool).await?;
        let is_allowlisted = matches_allowlist(&domain.site_key, &allowlist);
        let institution_kind = detect_institution_kind(&domain.site_key);
        let institutional_subpath = institution_kind.is_some()
            && (has_non_root_path(&snap.requested_url) || is_cloaked);
        let effective_allowlisted = is_allowlisted && !institutional_subpath;

        let mut heur = score_heuristics(
            &HeuristicContext {
                site_key: &domain.site_key,
                host_ascii: &domain.site_key,
                idn_mixed_script: domain.host_display != domain.site_key,
                domain_age_days,
                parsed: &parsed,
                entities: &entities,
                mentions_qris,
                allowlisted: effective_allowlisted,
            },
            &lexicon,
            &self.brands_cfg,
        );

        if is_cloaked {
            heur.score = heur.score.saturating_add(15).min(100);
            if let Some(cs) = &cloaking_summary {
                heur.reasons.push(Reason::new(
                    "cloaking_detected",
                    format!(
                        "Respons berbeda antara Desktop (HTTP {}, skor {}) dan Mobile+Google Referer (HTTP {}, skor {}); pemicu: {}",
                        cs.desktop_http_status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                        cs.desktop_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                        cs.mobile_http_status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                        cs.mobile_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                        cs.trigger_reasons.join(", ")
                    ),
                    "heuristic",
                    15,
                ));
            }
        }
        if let Some(kind) = institution_kind {
            if institutional_subpath && heur.score >= 25 {
                heur.reasons.push(Reason::new(
                    "institutional_subpath",
                    format!(
                        "Indikasi injeksi subpath pada domain {} ({}) — gunakan Notifikasi CSIRT, jangan blokir root domain.",
                        institution_label(kind),
                        snap.requested_url
                    ),
                    "heuristic",
                    0,
                ));
            }
        }

        self.emit_crawler_log(
            "crawler.analyze",
            Some(domain.id),
            Some(&domain.site_key),
            Some("heuristic"),
            None,
            Some(heur.score as i16),
            format!(
                "[Heuristik] {} skor {}/100 ({}, {} indikator)",
                domain.site_key,
                heur.score,
                heur.category.label_id(),
                heur.reasons.len()
            ),
        )
        .await;

        let live_cfg = self.current_crawler_settings().await;
        let t_llm = live_cfg.t_llm.clamp(0, 100) as u8;
        let max_trust = repo::get_max_source_trust_for_domain(&self.pool, domain.id).await?;
        let audit_sample = heur.score < t_llm
            && max_trust < 2
            && !effective_allowlisted
            && rand::thread_rng().gen_bool(self.cfg.audit_sample_rate.clamp(0.0, 1.0));
        let wants_llm = !effective_allowlisted
            && !self.cfg.replay_mode
            && self.cfg.has_llm_credentials()
            && (heur.score >= t_llm || max_trust >= 2 || audit_sample);

        // Also capture screenshot when heuristic or external fetch succeeded for high-signal domains
        if live_cfg.enable_browser_screenshot && (heur.score >= t_llm || max_trust >= 2) && snap.screenshot_object_key.is_none() {
            match capture_with_chromium(
                self.cfg.chromium_bin.as_deref(),
                snap.final_url.as_deref().unwrap_or(&snap.requested_url),
            )
            .await
            {
                Ok(Some(cap)) => {
                    if let Some(shot_bytes) = cap.screenshot_bytes {
                        if let Ok((shot_key, shot_sha)) = self
                            .evidence
                            .put_immutable(
                                "screenshots",
                                &domain.site_key,
                                cap.screenshot_ext,
                                &shot_bytes,
                            )
                            .await
                        {
                            let _ = sqlx::query(
                                "UPDATE snapshots SET screenshot_object_key = $2, screenshot_sha256 = $3 WHERE id = $1",
                            )
                            .bind(snap.id)
                            .bind(&shot_key)
                            .bind(&shot_sha)
                            .execute(&self.pool)
                            .await;
                            self.emit_crawler_log(
                                "crawler.screenshot",
                                Some(domain.id),
                                Some(&domain.site_key),
                                Some("ok"),
                                None,
                                None,
                                format!(
                                    "[Screenshot] {} tersimpan ({} KB, .{})",
                                    domain.site_key,
                                    (shot_bytes.len() + 512) / 1024,
                                    cap.screenshot_ext
                                ),
                            )
                            .await;
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(domain = %domain.site_key, error = %e, "Chromium screenshot capture failed");
                    self.emit_crawler_log(
                        "crawler.error",
                        Some(domain.id),
                        Some(&domain.site_key),
                        Some("screenshot_failed"),
                        None,
                        None,
                        format!("[Screenshot Gagal] {}: {}", domain.site_key, e),
                    )
                    .await;
                }
            }
        }

        let mut all_reasons: Vec<Reason> = heur.reasons.clone();
        let mut llm_used = false;
        let mut llm_output_opt = None;
        let mut llm_raw = None;
        let mut llm_model = String::new();
        let mut llm_provider = None;
        let mut input_tokens = None;
        let mut output_tokens = None;
        let mut cost_usd = None;
        let mut latency_ms = None;
        let mut fallback_reason: Option<String> = None;
        let mut needs_attention = false;
        let mut summary: Option<String> = None;

        if wants_llm {
            // Check hash cache first (FR-4.4)
            let cached = repo::find_cached_analysis_by_text_hash(
                &self.pool,
                &parsed.text_sha256,
                PROMPT_VERSION,
                self.llm.model_name(),
            )
            .await?;

            if let Some(c) = cached {
                llm_model = c.llm_model.clone();
                llm_provider = c.llm_provider.clone();
                summary = c.summary.clone();
                needs_attention = c.needs_attention;
                self.emit_crawler_log(
                    "crawler.analyze",
                    Some(domain.id),
                    Some(&domain.site_key),
                    Some("llm_cache"),
                    None,
                    c.llm_risk,
                    format!("[LLM Cache] {} memakai hasil analisis cache identik.", domain.site_key),
                )
                .await;
                if let Ok(cached_reasons) = serde_json::from_value::<Vec<Reason>>(c.reasons) {
                    for r in cached_reasons.into_iter().filter(|r| r.source == "llm") {
                        all_reasons.push(r);
                    }
                }
                if let (Some(cat), Some(risk)) = (c.llm_category, c.llm_risk) {
                    llm_output_opt = Some(websentinel_core::LlmAnalysisOutput {
                        category: cat,
                        risk_score: risk.clamp(0, 100) as u8,
                        confidence: c.llm_confidence.unwrap_or(0.8),
                        summary_id: summary.clone().unwrap_or_default(),
                        signals: vec![],
                        payment_mentions: vec![],
                        brand_impersonated: None,
                        language: "id".into(),
                        needs_human_attention: needs_attention,
                    });
                }
            } else {
                // Check daily USD budget in Redis (FR-4.4)
                let day = Utc::now().format("%Y%m%d").to_string();
                let budget_key = format!("budget:llm:{day}");
                let spent = self.broker.get_float(&budget_key).await.unwrap_or(0.0);
                if spent >= live_cfg.llm_daily_budget_usd {
                    fallback_reason = Some("budget_exceeded".into());
                    let ev = repo::record_system_event(
                        &self.pool,
                        "source.health",
                        Some(domain.id),
                        Some(&domain.site_key),
                        Some("budget_exceeded"),
                        None,
                        None,
                        "Anggaran harian LLM tercapai; analisis dialihkan ke heuristik.",
                    )
                    .await?;
                    let _ = self.broker.publish_finding(&ev).await;
                } else {
                    self.emit_crawler_log(
                        "crawler.analyze",
                        Some(domain.id),
                        Some(&domain.site_key),
                        Some("llm_running"),
                        None,
                        Some(heur.score as i16),
                        format!(
                            "[LLM] Mengirim {} ke model {}...",
                            domain.site_key,
                            self.llm.model_name()
                        ),
                    )
                    .await;
                    let invoke_input = LlmInvokeInput {
                        site_key: domain.site_key.clone(),
                        title: parsed.title.clone(),
                        text_content: parsed.text_content.clone(),
                        heuristic_score: heur.score,
                        heuristic_signals: heur.reasons.iter().map(|r| r.signal.clone()).collect(),
                    };
                    match analyze_with_llm(
                        self.llm.as_ref(),
                        &invoke_input,
                        &self.banks_cfg,
                        self.cfg.llm_input_cost_per_1m,
                        self.cfg.llm_output_cost_per_1m,
                    )
                    .await
                    {
                        Ok(grounded) => {
                            llm_used = true;
                            llm_model = grounded.model;
                            llm_provider = Some(grounded.provider);
                            input_tokens = Some(grounded.input_tokens);
                            output_tokens = Some(grounded.output_tokens);
                            cost_usd = Some(grounded.cost_usd);
                            latency_ms = Some(grounded.latency_ms);
                            llm_raw = Some(grounded.raw_json);
                            needs_attention = grounded.output.needs_human_attention;
                            summary = Some(grounded.output.summary_id.clone());
                            self.emit_crawler_log(
                                "crawler.analyze",
                                Some(domain.id),
                                Some(&domain.site_key),
                                Some("llm_ok"),
                                None,
                                Some(grounded.output.risk_score as i16),
                                format!(
                                    "[LLM OK] {} skor {}/100 ({}, {} ms)",
                                    domain.site_key,
                                    grounded.output.risk_score,
                                    grounded.output.category.label_id(),
                                    grounded.latency_ms
                                ),
                            )
                            .await;
                            all_reasons.extend(grounded.grounded_reasons);
                            for ve in grounded.validated_entities {
                                if !entities.contains(&ve) {
                                    entities.push(ve);
                                }
                            }
                            let _ = self
                                .broker
                                .incr_float_with_ttl(&budget_key, grounded.cost_usd, 172_800)
                                .await;
                            llm_output_opt = Some(grounded.output);
                        }
                        Err(e) => {
                            tracing::warn!(domain = %domain.site_key, error = %e, "LLM failed; falling back to heuristic");
                            fallback_reason = Some("llm_failed".into());
                            self.emit_crawler_log(
                                "crawler.error",
                                Some(domain.id),
                                Some(&domain.site_key),
                                Some("llm_failed"),
                                None,
                                None,
                                format!("[LLM Gagal] {}: {}; fallback ke heuristik.", domain.site_key, e),
                            )
                            .await;
                        }
                    }
                }
            }
        }

        enrich_reasons_with_locations(&mut all_reasons, &raw_html_str, &parsed.text_content);

        let decision = fuse(
            heur.score,
            heur.category,
            llm_output_opt.as_ref(),
            &entities,
            effective_allowlisted,
            FusionConfig::from(&self.cfg),
        );

        let final_summary = summary.unwrap_or_else(|| {
            heuristic_summary_id(
                &domain.site_key,
                decision.final_category,
                decision.final_score,
                &all_reasons,
            )
        });

        let new_analysis = NewAnalysis {
            domain_id: domain.id,
            snapshot_id: snap.id,
            heuristic_score: heur.score as i16,
            lexicon_version: Some(lexicon.version),
            llm_used,
            audit_sample,
            llm_provider,
            llm_model,
            prompt_version: PROMPT_VERSION.into(),
            llm_category: llm_output_opt.as_ref().map(|o| o.category),
            llm_risk: llm_output_opt.as_ref().map(|o| o.risk_score as i16),
            llm_confidence: llm_output_opt.as_ref().map(|o| o.confidence),
            final_category: decision.final_category,
            final_score: decision.final_score as i16,
            verdict: decision.verdict,
            summary: Some(final_summary),
            reasons: serde_json::to_value(&all_reasons)?,
            needs_attention,
            llm_raw,
            input_tokens,
            output_tokens,
            cost_usd,
            latency_ms,
            fallback_reason,
        };

        repo::save_analysis_and_route(&self.pool, &new_analysis, decision.target_status).await?;

        let summary_json = cloaking_summary
            .as_ref()
            .and_then(|c| serde_json::to_value(c).ok());
        let is_institutional_flagged = institution_kind.is_some()
            && (institutional_subpath || decision.final_score >= 25 || is_cloaked);
        let promoted_snap_id = if is_cloaked { Some(snap.id) } else { None };
        repo::update_domain_cloaking_and_institution(
            &self.pool,
            domain.id,
            is_cloaked,
            summary_json.as_ref(),
            is_institutional_flagged,
            institution_kind,
            promoted_snap_id,
        )
        .await?;

        // Link extracted entities and execute incremental network clustering (F8)
        let mut stored_forensics = repo::get_domain_forensics(&self.pool, domain.id)
            .await?
            .unwrap_or_default();
        if let Some(mmh3) = stored_forensics.favicon_mmh3 {
            entities.push(websentinel_core::ExtractedEntity {
                kind: websentinel_core::EntityKind::FaviconHash,
                provider: "MMH3".into(),
                value: mmh3.to_string(),
                strength: 1,
                context_excerpt: None,
            });
        }
        let resp_headers_map: std::collections::HashMap<String, String> = serde_json::from_value(
            snap.response_headers.clone(),
        )
        .unwrap_or_default();
        let redirect_vec: Vec<String> = serde_json::from_value(snap.redirect_chain.clone())
            .unwrap_or_default();
        let page_forensics = extract_hackathon_forensics(
            &parsed.text_content,
            &raw_html_str,
            &resp_headers_map,
            &redirect_vec,
            &entities,
            &parsed.apk_links,
        );
        merge_hackathon_forensics(&mut stored_forensics, page_forensics);
        if stored_forensics.baseline.dns_active.is_none() {
            stored_forensics.baseline.dns_active = snap
                .dns
                .as_ref()
                .and_then(|d| d.get("a"))
                .and_then(|a| a.as_array())
                .map(|arr| !arr.is_empty());
            stored_forensics.baseline.recorded_at = Some(Utc::now());
        }
        let _ = repo::upsert_domain_forensics(&self.pool, domain.id, &stored_forensics).await;

        let _cluster_id = repo::link_entities_and_cluster(
            &self.pool,
            domain.id,
            snap.id,
            decision.final_category,
            &entities,
        )
        .await?;

        // Emit live SSE event
        let ev = repo::record_system_event(
            &self.pool,
            "finding.created",
            Some(domain.id),
            Some(&domain.site_key),
            Some(&format!("{:?}", decision.target_status).to_lowercase()),
            Some(decision.verdict.label_id()),
            Some(decision.final_score as i16),
            &format!(
                "{} selesai dianalisis: {} (skor {}/100)",
                domain.site_key,
                decision.final_category.label_id(),
                decision.final_score
            ),
        )
        .await?;
        let _ = self.broker.publish_finding(&ev).await;

        // Snowball Link Mining: enqueue external mirror/CTA domains from high-risk gambling/phishing pages
        if decision.final_score >= 60 && !parsed.cta_links.is_empty() {
            if let Ok(Some(link_src)) = repo::find_source_by_kind(&self.pool, SourceKind::LinkMining).await {
                let mut mined = 0usize;
                for cta in &parsed.cta_links {
                    if mined >= 4 {
                        break;
                    }
                    if !cta.is_external
                        || !matches!(
                            cta.category_hint.as_str(),
                            "Link Alternatif / RTP" | "CTA Login / Daftar / Promo" | "APK Eksternal"
                        )
                    {
                        continue;
                    }
                    let low = cta.resolved_url.to_ascii_lowercase();
                    if [
                        "wa.me",
                        "whatsapp.com",
                        "t.me/",
                        "telegram.me",
                        "facebook.com",
                        "instagram.com",
                        "youtube.com",
                        "google.com",
                        "play.google.com",
                        "twitter.com",
                        "x.com",
                        "tiktok.com",
                    ]
                    .iter()
                    .any(|s| low.contains(s))
                    {
                        continue;
                    }
                    if let Ok(Some((new_id, true))) = self
                        .ingest_candidate(
                            &cta.resolved_url,
                            link_src.id,
                            None,
                            Some("cta_link_mining"),
                            serde_json::json!({
                                "from_domain_id": domain.id,
                                "from_site_key": domain.site_key,
                                "anchor_text": cta.anchor_text
                            }),
                            false,
                            false,
                        )
                        .await
                    {
                        mined += 1;
                        self.emit_crawler_log(
                            "crawler.discovery",
                            Some(new_id),
                            None,
                            Some("link_mined"),
                            None,
                            None,
                            format!(
                                "[Link Mining] {} menemukan tautan eksternal [{}] -> {}",
                                domain.site_key, cta.anchor_text, cta.resolved_url
                            ),
                        )
                        .await;
                    }
                }
            }
        }

        Ok(cloaking_summary)
    }

    /// Execute one liveness recheck job (F9): up / down / blocked_suspected / moved + resolved.
    pub async fn process_recheck_job(&self, job: &JobMessage) -> Result<()> {
        let Some(domain) = repo::get_domain(&self.pool, job.domain_id).await? else {
            return Ok(());
        };
        let url_str = repo::get_latest_url_for_domain(&self.pool, domain.id)
            .await?
            .map(|u| u.url)
            .unwrap_or_else(|| format!("https://{}/", domain.site_key));

        let out = self.fetcher.fetch(&url_str, false).await;
        let dns_resolves = out.error_code.as_deref() != Some("dns_nxdomain");

        let (result, sim_dist) = if let Some(err) = &out.error_code {
            let _ = err;
            (Liveness::Down, None)
        } else {
            let html = out
                .raw_html
                .as_deref()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            let lower = html.to_lowercase();

            // Check if redirected to a different site_key (FR-9.2 / FR-9.3)
            let moved_to = out
                .final_url
                .as_deref()
                .and_then(|u| canonicalize_url(u, &self.shared_hosts).ok())
                .filter(|c| c.site_key != domain.site_key);

            if let Some(new_canon) = moved_to {
                if let Some(redir_src) = repo::find_source_by_kind(&self.pool, SourceKind::Redirect).await? {
                    let _ = self
                        .ingest_candidate(
                            &new_canon.url,
                            redir_src.id,
                            None,
                            Some("redirect_moved"),
                            serde_json::json!({ "from_domain_id": domain.id, "from_site_key": domain.site_key }),
                            true,
                            true,
                        )
                        .await;
                }
                (Liveness::Moved, None)
            } else if lower.contains("internetpositif")
                || lower.contains("trustpositif")
                || lower.contains("situs ini diblokir")
                || lower.contains("konten negatif")
            {
                (Liveness::BlockedSuspected, None)
            } else {
                let parsed = parse_html(&html, out.final_url.as_deref(), &domain.site_key);
                let dist = if let Some(sid) = domain.latest_snapshot_id {
                    repo::get_snapshot(&self.pool, sid)
                        .await?
                        .and_then(|s| s.text_content)
                        .map(|old_txt| simhash_distance(compute_simhash(&old_txt), parsed.simhash))
                } else {
                    None
                };
                (Liveness::Up, dist)
            }
        };

        let resolved = repo::record_liveness_check(
            &self.pool,
            domain.id,
            result,
            out.http_status,
            Some(dns_resolves),
            out.final_url.as_deref(),
            sim_dist,
            domain.latest_snapshot_id,
            "default",
        )
        .await?;

        self.emit_crawler_log(
            "crawler.recheck",
            Some(domain.id),
            Some(&domain.site_key),
            Some(&format!("{result:?}").to_lowercase()),
            None,
            domain.risk_score,
            format!(
                "[Recheck] {} status {:?} (HTTP {})",
                domain.site_key,
                result,
                out.http_status.map(|s| s.to_string()).unwrap_or_else(|| "-".into())
            ),
        )
        .await;

        if resolved {
            let ev = repo::record_system_event(
                &self.pool,
                "domain.status_changed",
                Some(domain.id),
                Some(&domain.site_key),
                Some("resolved"),
                None,
                domain.risk_score,
                &format!(
                    "{} ditandai resolved setelah 3 pemeriksaan down/diblokir dalam >= 72 jam.",
                    domain.site_key
                ),
            )
            .await?;
            let _ = self.broker.publish_finding(&ev).await;
        }

        Ok(())
    }
}

fn build_lexicon_engine(version: String, rows: &[websentinel_db::models::LexiconTermRow]) -> LexiconEngine {
    let terms = rows
        .iter()
        .filter(|r| r.is_active)
        .map(|r| LexiconTerm {
            term: r.term.clone(),
            match_kind: r.match_kind,
            tier: r.tier,
            category: r.category,
            applies_to: r.applies_to.clone(),
        })
        .collect();
    LexiconEngine::build(version, terms)
}

/// Shared daily source quota guard used by realtime stream ingestion.
pub async fn allow_stream_quota(
    broker: &dyn StateBroker,
    source_id: i64,
    daily_quota: i64,
) -> Result<bool> {
    if daily_quota <= 0 {
        return Ok(false);
    }
    let day = Utc::now().format("%Y%m%d").to_string();
    let quota_key = format!("quota:src:{source_id}:{day}");
    let used = broker.incr_with_ttl(&quota_key, 172_800).await?;
    Ok(used <= daily_quota)
}

/// Deterministic comparison of Desktop (direct) vs Mobile + Google Referer snapshots.
/// Avoids false positives on responsive mobile subdomains (e.g. `m.example.com`) by comparing
/// registrable site keys and requiring non-trivial content/score divergence.
pub fn evaluate_cloaking(
    desktop: &SnapshotRow,
    desktop_parsed: Option<&ParsedHtml>,
    desktop_score: Option<u8>,
    mobile: &SnapshotRow,
    mobile_parsed: Option<&ParsedHtml>,
    mobile_score: Option<u8>,
    shared_hosts: &HashSet<String>,
) -> CloakingSummary {
    let mut trigger_reasons = Vec::new();
    let d_score = desktop_score.unwrap_or(0);
    let m_score = mobile_score.unwrap_or(0);
    let sim_dist = match (desktop_parsed, mobile_parsed) {
        (Some(d), Some(m)) => Some(simhash_distance(d.simhash, m.simhash)),
        _ => None,
    };

    // 1. Status flip: desktop blocked/404/error while mobile+GoogleRef returns 200 with threat signals
    let desktop_hidden = desktop.error_code.is_some()
        || matches!(desktop.http_status, Some(403 | 404 | 410 | 451));
    let mobile_ok = mobile.error_code.is_none() && mobile.http_status == Some(200);
    if desktop_hidden && mobile_ok && m_score >= 40 {
        trigger_reasons.push("status_flip".to_string());
    }

    // 2. Redirect host divergence across distinct registrable domains
    let d_site = desktop
        .final_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(|h| extract_site_key(h, shared_hosts).0));
    let m_site = mobile
        .final_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(|h| extract_site_key(h, shared_hosts).0));
    if let (Some(ds), Some(ms)) = (&d_site, &m_site) {
        if ds != ms && m_score >= 25 {
            trigger_reasons.push("redirect_host_divergence".to_string());
        }
    }

    // 3. Large content divergence (SimHash Hamming distance >= 14) + risk score jump (>= +25)
    if let Some(dist) = sim_dist {
        if dist >= 14 && m_score >= d_score.saturating_add(25) {
            trigger_reasons.push("content_divergence_score_jump".to_string());
        }
    }

    // 4. Hidden threat reveal: desktop benign (< 25) while mobile+GoogleRef is high-risk (>= 55)
    if d_score < 25 && m_score >= 55 {
        trigger_reasons.push("hidden_threat_reveal".to_string());
    }

    CloakingSummary {
        is_cloaked: !trigger_reasons.is_empty(),
        trigger_reasons,
        desktop_snapshot_id: Some(desktop.id),
        mobile_snapshot_id: Some(mobile.id),
        desktop_http_status: desktop.http_status,
        mobile_http_status: mobile.http_status,
        desktop_final_url: desktop.final_url.clone(),
        mobile_final_url: mobile.final_url.clone(),
        desktop_score: desktop_score.map(|s| s as i16),
        mobile_score: mobile_score.map(|s| s as i16),
        simhash_distance: sim_dist,
        checked_at: Utc::now(),
    }
}

#[cfg(test)]
mod cloaking_tests {
    use super::*;

    fn dummy_snap(id: i64, profile: &str, status: Option<i16>, err: Option<&str>, final_url: &str) -> SnapshotRow {
        SnapshotRow {
            id,
            domain_id: 1,
            url_id: None,
            method: FetchMethod::Http,
            profile: profile.into(),
            requested_url: "https://kampus.ac.id/wp-content/promo/".into(),
            final_url: Some(final_url.into()),
            http_status: status,
            error_code: err.map(str::to_string),
            redirect_chain: serde_json::json!([]),
            response_headers: serde_json::json!({}),
            title: None,
            text_content: None,
            text_sha256_hex: None,
            html_sha256_hex: None,
            html_object_key: None,
            screenshot_object_key: None,
            screenshot_sha256_hex: None,
            dns: None,
            tls: None,
            bytes_downloaded: None,
            duration_ms: None,
            fetched_at: Utc::now(),
        }
    }

    #[test]
    fn flags_status_flip_and_hidden_threat_reveal() {
        let desktop = dummy_snap(10, "desktop", Some(404), Some("http_4xx"), "https://kampus.ac.id/wp-content/promo/");
        let mobile = dummy_snap(11, "mobile_google_ref", Some(200), None, "https://kampus.ac.id/wp-content/promo/");
        let summary = evaluate_cloaking(&desktop, None, None, &mobile, None, Some(72), &HashSet::new());
        assert!(summary.is_cloaked);
        assert!(summary.trigger_reasons.contains(&"status_flip".to_string()));
        assert!(summary.trigger_reasons.contains(&"hidden_threat_reveal".to_string()));
    }

    #[test]
    fn ignores_legitimate_mobile_subdomain_without_threat() {
        let desktop = dummy_snap(10, "desktop", Some(200), None, "https://www.berita.co.id/");
        let mobile = dummy_snap(11, "mobile_google_ref", Some(200), None, "https://m.berita.co.id/");
        let summary = evaluate_cloaking(&desktop, None, Some(5), &mobile, None, Some(8), &HashSet::new());
        assert!(!summary.is_cloaked);
        assert!(summary.trigger_reasons.is_empty());
    }

    #[test]
    fn flags_cross_domain_redirect_cloaking() {
        let desktop = dummy_snap(10, "desktop", Some(200), None, "https://kampus.ac.id/wp-content/promo/");
        let mobile = dummy_snap(11, "mobile_google_ref", Some(200), None, "https://promo-mirror.example.xyz/");
        let summary = evaluate_cloaking(&desktop, None, Some(0), &mobile, None, Some(68), &HashSet::new());
        assert!(summary.is_cloaked);
        assert!(summary.trigger_reasons.contains(&"redirect_host_divergence".to_string()));
    }

    #[tokio::test]
    async fn stream_daily_quota_enforces_exact_limit() {
        let broker = websentinel_core::broker::build_broker("memory://").await.unwrap();
        assert!(allow_stream_quota(broker.as_ref(), 42, 3).await.unwrap());
        assert!(allow_stream_quota(broker.as_ref(), 42, 3).await.unwrap());
        assert!(allow_stream_quota(broker.as_ref(), 42, 3).await.unwrap());
        assert!(!allow_stream_quota(broker.as_ref(), 42, 3).await.unwrap());
    }
}
