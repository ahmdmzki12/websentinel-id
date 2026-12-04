use anyhow::Result;
use metrics_exporter_prometheus::PrometheusBuilder;
use std::time::Duration;
use tracing_subscriber::{EnvFilter, fmt};
use websentinel_api::{AppState, build_router};
use websentinel_core::AppConfig;
use websentinel_core::broker::{STREAM_ANALYZE, STREAM_FETCH, STREAM_RECHECK, build_broker};
use websentinel_fetcher::storage::EvidenceStore;
use websentinel_worker::pipeline::PipelineCtx;
use websentinel_worker::replay::run_replay_fixtures;

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = dotenvy::dotenv();
    fmt()
        .json()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cfg = AppConfig::from_env();
    tracing::info!(
        dns_servers = ?cfg.dns_servers,
        dns_doh_url = ?cfg.dns_doh_url,
        "Configured in-process crawler DNS resolver (OS DNS untouched)"
    );
    if !cfg.replay_mode {
        if cfg.session_secret.starts_with("dev-insecure")
            || cfg.session_secret.starts_with("change-this")
            || cfg.session_secret.len() < 32
        {
            tracing::warn!("SECURITY: SESSION_SECRET masih menggunakan nilai default/pendek; segera rotasi di .env untuk produksi.");
        }
        if cfg.seed_admin_password == "ChangeMeAdmin123!" {
            tracing::warn!("SECURITY: SEED_ADMIN_PASSWORD masih menggunakan password default contoh; ganti di .env.");
        }
    }
    let pool = websentinel_db::connect_pool(&cfg.database_url).await?;
    websentinel_db::run_migrations(&pool).await?;
    websentinel_db::seed::seed_all(&pool, &cfg).await?;

    let broker = build_broker(&cfg.redis_url).await?;
    let evidence = EvidenceStore::from_config(&cfg)?;
    let pipeline = PipelineCtx::new(pool.clone(), broker.clone(), cfg.clone()).await?;

    if cfg.replay_mode {
        let fixture_path = cfg.fixtures_dir.join("replay_sites.json");
        let _ = run_replay_fixtures(&pipeline, &fixture_path).await;
    }

    // In local memory:// mode, run an embedded lightweight worker + scheduler loop so crawling & manual submits work without a second process
    if cfg.redis_url.starts_with("memory://") || cfg.redis_url.eq_ignore_ascii_case("memory") {
        // Re-enqueue any domains left in `queued`/`fetching`/`analyzing` from an earlier restart
        if let Ok(rows) = sqlx::query_as::<_, (i64, websentinel_core::DomainStatus)>(
            "SELECT id, status FROM domains WHERE status IN ('queued','fetching','analyzing') ORDER BY id ASC LIMIT 200",
        )
        .fetch_all(&pool)
        .await
        {
            for (did, st) in rows {
                if st == websentinel_core::DomainStatus::Fetching {
                    let _ = websentinel_db::repo::mark_domain_status(
                        &pool,
                        did,
                        websentinel_core::DomainStatus::Queued,
                        None,
                    )
                    .await;
                }
                if st == websentinel_core::DomainStatus::Analyzing {
                    let _ = broker.enqueue_job(STREAM_ANALYZE, did, None, None, 1).await;
                } else {
                    let url_id = websentinel_db::repo::get_latest_url_for_domain(&pool, did)
                        .await
                        .ok()
                        .flatten()
                        .map(|u| u.id);
                    let _ = broker.enqueue_job(STREAM_FETCH, did, url_id, None, 1).await;
                }
            }
        }

        let p_cs = pipeline.clone();
        let (_cs_shutdown_tx, cs_shutdown_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _keep_tx = _cs_shutdown_tx;
            p_cs.run_certstream_supervisor(cs_shutdown_rx).await;
        });

        let p = pipeline.clone();
        tokio::spawn(async move {
            let mut last_sched = tokio::time::Instant::now() - Duration::from_secs(30);
            loop {
                if last_sched.elapsed() >= Duration::from_secs(30) {
                    last_sched = tokio::time::Instant::now();
                    let _ = p.run_scheduler_tick().await;
                }
                let fetch_jobs = p.broker.read_jobs(STREAM_FETCH, "api-local", 8, 100).await.unwrap_or_default();
                if !fetch_jobs.is_empty() {
                    let mut set = tokio::task::JoinSet::new();
                    for job in fetch_jobs {
                        let pc = p.clone();
                        set.spawn(async move {
                            if let Err(e) = pc.process_fetch_job(&job).await {
                                tracing::warn!(domain_id = job.domain_id, error = %e, "Embedded fetch error");
                            }
                        });
                    }
                    while set.join_next().await.is_some() {}
                }
                for job in p.broker.read_jobs(STREAM_ANALYZE, "api-local", 8, 50).await.unwrap_or_default() {
                    if let Err(e) = p.process_analyze_job(&job).await {
                        tracing::warn!(domain_id = job.domain_id, error = %e, "Embedded analyze error");
                    }
                }
                for job in p.broker.read_jobs(STREAM_RECHECK, "api-local", 5, 50).await.unwrap_or_default() {
                    if let Err(e) = p.process_recheck_job(&job).await {
                        tracing::warn!(domain_id = job.domain_id, error = %e, "Embedded recheck error");
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
    }

    let metrics_handle = PrometheusBuilder::new().install_recorder().ok();

    let state = AppState {
        pool,
        broker,
        cfg: cfg.clone(),
        evidence,
        pipeline,
        metrics_handle,
        log_buffer: std::sync::Arc::new(tokio::sync::RwLock::new(std::collections::VecDeque::new())),
    };
    state.init_log_buffer().await;

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&cfg.api_bind).await?;
    tracing::info!(bind = %cfg.api_bind, "WebSentinel API listening");
    axum::serve(listener, app).await?;
    Ok(())
}
