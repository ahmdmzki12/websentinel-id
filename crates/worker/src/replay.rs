use crate::pipeline::PipelineCtx;
use anyhow::{Context, Result};
use base64::Engine as _;
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::path::Path;
use websentinel_core::{DomainStatus, FetchMethod, Liveness, SourceKind, canonicalize_url};
use websentinel_db::repo::{self, NewSnapshot};
use websentinel_extractors::parse_html;

#[derive(Debug, Deserialize)]
pub struct ReplayFixtureFile {
    pub sites: Vec<ReplaySite>,
}

#[derive(Debug, Deserialize)]
pub struct ReplaySite {
    pub url: String,
    pub source_kind: SourceKind,
    pub matched_term: Option<String>,
    pub http_status: i16,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default)]
    pub html_base64: Option<String>,
    pub domain_age_days: Option<i64>,
    pub registrar: Option<String>,
    pub dns_a: Vec<String>,
    pub dns_ns: Vec<String>,
    pub simulated_liveness: Option<Liveness>,
}

impl ReplaySite {
    /// Resolve either raw `html` or base64-encoded `html_base64` fixture payload.
    fn resolve_html(&self) -> Result<String> {
        if let Some(b64) = &self.html_base64 {
            let compact: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(compact.as_bytes())
                .with_context(|| format!("decode html_base64 for {}", self.url))?;
            return String::from_utf8(bytes)
                .with_context(|| format!("utf8 html_base64 for {}", self.url));
        }
        Ok(self.html.clone().unwrap_or_default())
    }
}

/// Deterministic offline replay loader for REPLAY_MODE=1 demo & E2E verification (PRD §13).
pub async fn run_replay_fixtures(ctx: &PipelineCtx, fixture_path: &Path) -> Result<usize> {
    if !fixture_path.exists() {
        tracing::warn!(path = %fixture_path.display(), "Replay fixture file not found");
        return Ok(0);
    }

    let raw = std::fs::read_to_string(fixture_path).context("read replay_sites.json")?;
    let parsed: ReplayFixtureFile =
        serde_json::from_str(&raw).context("parse replay_sites.json")?;

    let mut processed = 0usize;
    for site in parsed.sites {
        let Ok(canon) = canonicalize_url(&site.url, &ctx.shared_hosts) else {
            continue;
        };
        let Some(src) = repo::find_source_by_kind(&ctx.pool, site.source_kind).await? else {
            continue;
        };

        let outcome = repo::upsert_candidate(
            &ctx.pool,
            &canon,
            src.id,
            None,
            site.matched_term.as_deref(),
            Some(&ctx.lexicon.read().await.version),
            serde_json::json!({ "replay_mode": true }),
            ctx.cfg.refetch_after_days,
            false,
        )
        .await?;

        if !outcome.is_new_domain {
            continue;
        }

        if let Some(age) = site.domain_age_days {
            let reg_at = Utc::now() - Duration::days(age);
            let _ = repo::upsert_domain_intel(
                &ctx.pool,
                outcome.domain_id,
                Some(reg_at),
                Some(reg_at + Duration::days(365)),
                site.registrar.as_deref(),
                Some(&site.dns_ns),
                Some(serde_json::json!({ "replay_mode": true })),
            )
            .await;
        }

        let html = site.resolve_html()?;
        let (html_key, html_sha) = ctx
            .evidence
            .put_immutable("html", &canon.site_key, "html", html.as_bytes())
            .await?;
        let html_parsed = parse_html(&html, Some(&canon.url), &canon.site_key);

        let snap = NewSnapshot {
            domain_id: outcome.domain_id,
            url_id: Some(outcome.url_id),
            method: FetchMethod::Http,
            profile: "desktop".into(),
            requested_url: canon.url.clone(),
            final_url: Some(canon.url.clone()),
            http_status: Some(site.http_status),
            error_code: None,
            redirect_chain: serde_json::json!([canon.url]),
            response_headers: serde_json::json!({ "content-type": "text/html; charset=utf-8" }),
            title: Some(html_parsed.title),
            text_content: Some(html_parsed.text_content),
            text_sha256: Some(html_parsed.text_sha256),
            html_sha256: Some(html_sha),
            html_object_key: Some(html_key),
            screenshot_object_key: None,
            screenshot_sha256: None,
            dns: Some(serde_json::json!({
                "a": site.dns_a,
                "aaaa": [],
                "ns": site.dns_ns,
                "cname": []
            })),
            tls: Some(serde_json::json!({
                "issuer": "CN=Let's Encrypt R10",
                "san": [canon.site_key]
            })),
            bytes_downloaded: Some(html.len() as i32),
            duration_ms: Some(120),
        };

        repo::insert_snapshot_and_advance(&ctx.pool, &snap, DomainStatus::Analyzing).await?;

        let analyze_job = websentinel_core::JobMessage {
            id: format!("replay-{}", outcome.domain_id),
            stream: websentinel_core::broker::STREAM_ANALYZE.into(),
            domain_id: outcome.domain_id,
            url_id: Some(outcome.url_id),
            report_id: None,
            attempt: 1,
            enqueued_at: Utc::now(),
        };
        ctx.process_analyze_job(&analyze_job).await?;

        if let Some(live) = site.simulated_liveness {
            let _ = repo::record_liveness_check(
                &ctx.pool,
                outcome.domain_id,
                live,
                Some(site.http_status),
                Some(live != Liveness::Down),
                Some(&canon.url),
                Some(0),
                None,
                "replay",
            )
            .await;
        }

        processed += 1;
    }

    tracing::info!(processed, "Replay fixtures loaded deterministically");
    Ok(processed)
}
