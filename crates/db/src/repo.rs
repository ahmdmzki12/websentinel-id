use crate::models::*;
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::HashSet;
use utoipa::ToSchema;
use websentinel_core::{
    AllowlistEntry, AllowlistMatchKind, CanonicalUrl, DomainStatus, EntityKind, ExtractedEntity,
    FetchMethod, FindingEvent, LexiconMatch, Liveness, ReportChannel, ReportStatus, ReviewDecision,
    SourceKind, ThreatCategory, UserRole, Verdict, can_transition_report, compute_review_priority,
    next_recheck_schedule,
};

#[derive(Debug, Clone)]
pub struct NewSnapshot {
    pub domain_id: i64,
    pub url_id: Option<i64>,
    pub method: FetchMethod,
    pub profile: String,
    pub requested_url: String,
    pub final_url: Option<String>,
    pub http_status: Option<i16>,
    pub error_code: Option<String>,
    pub redirect_chain: serde_json::Value,
    pub response_headers: serde_json::Value,
    pub title: Option<String>,
    pub text_content: Option<String>,
    pub text_sha256: Option<Vec<u8>>,
    pub html_sha256: Option<Vec<u8>>,
    pub html_object_key: Option<String>,
    pub screenshot_object_key: Option<String>,
    pub screenshot_sha256: Option<Vec<u8>>,
    pub dns: Option<serde_json::Value>,
    pub tls: Option<serde_json::Value>,
    pub bytes_downloaded: Option<i32>,
    pub duration_ms: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct NewAnalysis {
    pub domain_id: i64,
    pub snapshot_id: i64,
    pub heuristic_score: i16,
    pub lexicon_version: Option<String>,
    pub llm_used: bool,
    pub audit_sample: bool,
    pub llm_provider: Option<String>,
    pub llm_model: String,
    pub prompt_version: String,
    pub llm_category: Option<ThreatCategory>,
    pub llm_risk: Option<i16>,
    pub llm_confidence: Option<f32>,
    pub final_category: ThreatCategory,
    pub final_score: i16,
    pub verdict: Verdict,
    pub summary: Option<String>,
    pub reasons: serde_json::Value,
    pub needs_attention: bool,
    pub llm_raw: Option<serde_json::Value>,
    pub input_tokens: Option<i32>,
    pub output_tokens: Option<i32>,
    pub cost_usd: Option<f64>,
    pub latency_ms: Option<i32>,
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CandidateUpsertOutcome {
    pub domain_id: i64,
    pub url_id: i64,
    pub is_new_domain: bool,
    pub should_enqueue_fetch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DashboardOverview {
    pub new_24h: i64,
    pub pending_review: i64,
    pub confirmed: i64,
    pub reported: i64,
    pub resolved: i64,
    pub total_domains: i64,
    pub total_clusters: i64,
    pub reviewer_precision: Option<f64>,
    pub confirmed_reviews: i64,
    pub rejected_reviews: i64,
    pub reported_down_rate: Option<f64>,
    pub llm_avoided_rate: Option<f64>,
    pub dlq_open_count: i64,
    pub cloaked_count: i64,
    pub institutional_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TrendPoint {
    pub day: String,
    pub online_gambling: i64,
    pub phishing: i64,
    pub online_scam: i64,
    pub other: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SourcePerfRow {
    pub source_id: i64,
    pub name: String,
    pub kind: SourceKind,
    pub is_enabled: bool,
    pub consecutive_failures: i32,
    pub candidates_seen: i64,
    pub reached_review: i64,
    pub confirmed: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CostPoint {
    pub day: String,
    pub analyses_total: i64,
    pub llm_used_count: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_usd: f64,
}

// ----- Users & Auth -----

pub async fn find_user_by_email(pool: &PgPool, email: &str) -> Result<Option<UserRow>> {
    let row = sqlx::query_as::<_, UserRow>(
        "SELECT id, email::text, display_name, password_hash, role, is_active, created_at, last_login_at
         FROM users WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn touch_user_login(pool: &PgPool, user_id: i64) -> Result<()> {
    sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn list_users(pool: &PgPool) -> Result<Vec<UserRow>> {
    let rows = sqlx::query_as::<_, UserRow>(
        "SELECT id, email::text, display_name, password_hash, role, is_active, created_at, last_login_at
         FROM users ORDER BY id ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn create_user(
    pool: &PgPool,
    email: &str,
    display_name: &str,
    password_hash: &str,
    role: UserRole,
) -> Result<UserRow> {
    let row = sqlx::query_as::<_, UserRow>(
        "INSERT INTO users (email, display_name, password_hash, role)
         VALUES ($1, $2, $3, $4)
         RETURNING id, email::text, display_name, password_hash, role, is_active, created_at, last_login_at",
    )
    .bind(email)
    .bind(display_name)
    .bind(password_hash)
    .bind(role)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn update_user(
    pool: &PgPool,
    id: i64,
    display_name: Option<&str>,
    role: Option<UserRole>,
    is_active: Option<bool>,
) -> Result<Option<UserRow>> {
    let row = sqlx::query_as::<_, UserRow>(
        "UPDATE users
         SET display_name = COALESCE($2, display_name),
             role = COALESCE($3, role),
             is_active = COALESCE($4, is_active)
         WHERE id = $1
         RETURNING id, email::text, display_name, password_hash, role, is_active, created_at, last_login_at",
    )
    .bind(id)
    .bind(display_name)
    .bind(role)
    .bind(is_active)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

// ----- Allowlist & Lexicon -----

pub async fn list_allowlist(pool: &PgPool) -> Result<Vec<AllowlistRow>> {
    let rows = sqlx::query_as::<_, AllowlistRow>(
        "SELECT id, pattern, match_kind, reason, created_by, created_at
         FROM allowlist ORDER BY pattern ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn load_allowlist_entries(pool: &PgPool) -> Result<Vec<AllowlistEntry>> {
    let rows = list_allowlist(pool).await?;
    Ok(rows
        .into_iter()
        .map(|r| AllowlistEntry {
            pattern: r.pattern,
            match_kind: if r.match_kind == "exact" {
                AllowlistMatchKind::Exact
            } else {
                AllowlistMatchKind::Suffix
            },
            reason: r.reason,
        })
        .collect())
}

pub async fn insert_allowlist(
    pool: &PgPool,
    pattern: &str,
    match_kind: &str,
    reason: &str,
    created_by: Option<i64>,
) -> Result<AllowlistRow> {
    let row = sqlx::query_as::<_, AllowlistRow>(
        "INSERT INTO allowlist (pattern, match_kind, reason, created_by)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (pattern) DO UPDATE SET match_kind = EXCLUDED.match_kind, reason = EXCLUDED.reason
         RETURNING id, pattern, match_kind, reason, created_by, created_at",
    )
    .bind(pattern.trim().to_lowercase())
    .bind(match_kind)
    .bind(reason)
    .bind(created_by)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn delete_allowlist(pool: &PgPool, id: i64) -> Result<bool> {
    let res = sqlx::query("DELETE FROM allowlist WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn list_lexicon_terms(pool: &PgPool, active_only: bool) -> Result<Vec<LexiconTermRow>> {
    let sql = if active_only {
        "SELECT id, term, match_kind, tier, category, applies_to, is_active, origin, note, created_by, created_at, updated_at
         FROM lexicon_terms WHERE is_active = true ORDER BY tier ASC, term ASC"
    } else {
        "SELECT id, term, match_kind, tier, category, applies_to, is_active, origin, note, created_by, created_at, updated_at
         FROM lexicon_terms ORDER BY is_active DESC, tier ASC, term ASC"
    };
    let rows = sqlx::query_as::<_, LexiconTermRow>(sql)
        .fetch_all(pool)
        .await?;
    Ok(rows)
}

pub fn compute_lexicon_version(terms: &[LexiconTermRow]) -> String {
    let mut h = Sha256::new();
    for t in terms.iter().filter(|t| t.is_active) {
        h.update(t.term.as_bytes());
        h.update(b"|");
        h.update([t.tier as u8]);
        h.update(t.category.as_str().as_bytes());
    }
    let hex_digest = hex::encode(h.finalize());
    format!("lex-{}", &hex_digest[..12])
}

pub async fn upsert_lexicon_term(
    pool: &PgPool,
    term: &str,
    match_kind: LexiconMatch,
    tier: i16,
    category: ThreatCategory,
    applies_to: &[String],
    is_active: bool,
    origin: &str,
    note: Option<&str>,
    created_by: Option<i64>,
) -> Result<LexiconTermRow> {
    let row = sqlx::query_as::<_, LexiconTermRow>(
        "INSERT INTO lexicon_terms (term, match_kind, tier, category, applies_to, is_active, origin, note, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (term, match_kind, category)
         DO UPDATE SET tier = EXCLUDED.tier, applies_to = EXCLUDED.applies_to,
                       is_active = EXCLUDED.is_active, note = COALESCE(EXCLUDED.note, lexicon_terms.note),
                       updated_at = now()
         RETURNING id, term, match_kind, tier, category, applies_to, is_active, origin, note, created_by, created_at, updated_at",
    )
    .bind(term.trim().to_lowercase())
    .bind(match_kind)
    .bind(tier)
    .bind(category)
    .bind(applies_to)
    .bind(is_active)
    .bind(origin)
    .bind(note)
    .bind(created_by)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn update_lexicon_term(
    pool: &PgPool,
    id: i64,
    tier: Option<i16>,
    is_active: Option<bool>,
    note: Option<&str>,
) -> Result<Option<LexiconTermRow>> {
    let row = sqlx::query_as::<_, LexiconTermRow>(
        "UPDATE lexicon_terms
         SET tier = COALESCE($2, tier),
             is_active = COALESCE($3, is_active),
             note = COALESCE($4, note),
             updated_at = now()
         WHERE id = $1
         RETURNING id, term, match_kind, tier, category, applies_to, is_active, origin, note, created_by, created_at, updated_at",
    )
    .bind(id)
    .bind(tier)
    .bind(is_active)
    .bind(note)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

// ----- Sources & Discovery -----

pub async fn list_sources(pool: &PgPool) -> Result<Vec<SourceRow>> {
    let rows = sqlx::query_as::<_, SourceRow>(
        "SELECT id, name, kind, config, interval_secs, trust_level, is_enabled, next_run_at, last_run_at, consecutive_failures, created_at
         FROM sources ORDER BY id ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn find_source_by_kind(pool: &PgPool, kind: SourceKind) -> Result<Option<SourceRow>> {
    let row = sqlx::query_as::<_, SourceRow>(
        "SELECT id, name, kind, config, interval_secs, trust_level, is_enabled, next_run_at, last_run_at, consecutive_failures, created_at
         FROM sources WHERE kind = $1 ORDER BY id ASC LIMIT 1",
    )
    .bind(kind)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn create_source(
    pool: &PgPool,
    name: &str,
    kind: SourceKind,
    config: serde_json::Value,
    interval_secs: i32,
    trust_level: i16,
    is_enabled: bool,
) -> Result<SourceRow> {
    let row = sqlx::query_as::<_, SourceRow>(
        "INSERT INTO sources (name, kind, config, interval_secs, trust_level, is_enabled)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, name, kind, config, interval_secs, trust_level, is_enabled, next_run_at, last_run_at, consecutive_failures, created_at",
    )
    .bind(name)
    .bind(kind)
    .bind(config)
    .bind(interval_secs)
    .bind(trust_level)
    .bind(is_enabled)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn update_source(
    pool: &PgPool,
    id: i64,
    config: Option<serde_json::Value>,
    interval_secs: Option<i32>,
    trust_level: Option<i16>,
    is_enabled: Option<bool>,
) -> Result<Option<SourceRow>> {
    let row = sqlx::query_as::<_, SourceRow>(
        "UPDATE sources
         SET config = COALESCE($2, config),
             interval_secs = COALESCE($3, interval_secs),
             trust_level = COALESCE($4, trust_level),
             is_enabled = COALESCE($5, is_enabled),
             consecutive_failures = CASE WHEN COALESCE($5, is_enabled) = true THEN 0 ELSE consecutive_failures END
         WHERE id = $1
         RETURNING id, name, kind, config, interval_secs, trust_level, is_enabled, next_run_at, last_run_at, consecutive_failures, created_at",
    )
    .bind(id)
    .bind(config)
    .bind(interval_secs)
    .bind(trust_level)
    .bind(is_enabled)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Claim due scheduled sources without a leader lock (PRD §7.4).
pub async fn claim_due_sources(pool: &PgPool, limit: i64) -> Result<Vec<SourceRow>> {
    let rows = sqlx::query_as::<_, SourceRow>(
        "UPDATE sources s
         SET next_run_at = now() + make_interval(secs => s.interval_secs),
             last_run_at = now()
         WHERE s.id IN (
           SELECT id FROM sources
           WHERE is_enabled = true
             AND kind NOT IN ('manual', 'redirect')
             AND next_run_at <= now()
           ORDER BY next_run_at
           LIMIT $1
           FOR UPDATE SKIP LOCKED
         )
         RETURNING s.id, s.name, s.kind, s.config, s.interval_secs, s.trust_level, s.is_enabled, s.next_run_at, s.last_run_at, s.consecutive_failures, s.created_at",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn start_discovery_run(pool: &PgPool, source_id: i64) -> Result<i64> {
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO discovery_runs (source_id, status) VALUES ($1, 'running') RETURNING id",
    )
    .bind(source_id)
    .fetch_one(pool)
    .await?;
    Ok(id)
}

pub async fn finish_discovery_run(
    pool: &PgPool,
    run_id: i64,
    source_id: i64,
    status: &str,
    candidates_seen: i32,
    new_domains: i32,
    error: Option<&str>,
) -> Result<bool> {
    sqlx::query(
        "UPDATE discovery_runs
         SET finished_at = now(), status = $2, candidates_seen = $3, new_domains = $4, error = $5
         WHERE id = $1",
    )
    .bind(run_id)
    .bind(status)
    .bind(candidates_seen)
    .bind(new_domains)
    .bind(error)
    .execute(pool)
    .await?;

    if status == "failed" {
        let (failures,): (i32,) = sqlx::query_as(
            "UPDATE sources
             SET consecutive_failures = consecutive_failures + 1,
                 is_enabled = CASE WHEN consecutive_failures + 1 >= 5 THEN false ELSE is_enabled END
             WHERE id = $1
             RETURNING consecutive_failures",
        )
        .bind(source_id)
        .fetch_one(pool)
        .await?;
        return Ok(failures >= 5);
    } else {
        sqlx::query("UPDATE sources SET consecutive_failures = 0 WHERE id = $1")
            .bind(source_id)
            .execute(pool)
            .await?;
    }
    Ok(false)
}

// ----- Domains & Discoveries -----

fn url_has_specific_path(canonical_url: &str) -> bool {
    if canonical_url.contains('?') {
        return true;
    }
    if let Some(after_scheme) = canonical_url.split("://").nth(1) {
        if let Some(path_idx) = after_scheme.find('/') {
            return !after_scheme[path_idx + 1..].is_empty();
        }
    }
    false
}

pub async fn upsert_candidate(
    pool: &PgPool,
    canon: &CanonicalUrl,
    source_id: i64,
    run_id: Option<i64>,
    matched_term: Option<&str>,
    lexicon_version: Option<&str>,
    context: serde_json::Value,
    refetch_after_days: i64,
    force_enqueue: bool,
) -> Result<CandidateUpsertOutcome> {
    let mut tx = pool.begin().await?;

    let existing: Option<DomainRow> = sqlx::query_as(
        "SELECT id, site_key, host_display, is_shared_host, status, status_changed_at, liveness,
                category, risk_score, verdict, review_priority, latest_analysis_id, latest_snapshot_id,
                sources_count, fetch_attempts, first_seen_at, last_seen_at, last_fetched_at,
                next_recheck_at, cluster_id
         FROM domains WHERE site_key = $1 FOR UPDATE",
    )
    .bind(&canon.site_key)
    .fetch_optional(&mut *tx)
    .await?;

    let (domain_id, is_new_domain, should_enqueue_fetch) = match existing {
        None => {
            let (id,): (i64,) = sqlx::query_as(
                "INSERT INTO domains (site_key, host_display, is_shared_host, status)
                 VALUES ($1, $2, $3, 'queued')
                 RETURNING id",
            )
            .bind(&canon.site_key)
            .bind(&canon.host_display)
            .bind(canon.is_shared_host)
            .fetch_one(&mut *tx)
            .await?;
            (id, true, true)
        }
        Some(dom) => {
            let seen_by_this_source: (i64,) = sqlx::query_as(
                "SELECT count(*) FROM discoveries WHERE domain_id = $1 AND source_id = $2",
            )
            .bind(dom.id)
            .bind(source_id)
            .fetch_one(&mut *tx)
            .await?;

            let is_new_source = seen_by_this_source.0 == 0;
            let new_sources_count = if is_new_source {
                dom.sources_count.saturating_add(1)
            } else {
                dom.sources_count
            };

            let existing_url: Option<(i64,)> = sqlx::query_as(
                "SELECT id FROM urls WHERE url_hash = $1",
            )
            .bind(&canon.url_hash)
            .fetch_optional(&mut *tx)
            .await?;

            let cutoff = Utc::now() - Duration::days(refetch_after_days);
            let stale = dom.last_fetched_at.map(|t| t < cutoff).unwrap_or(false);
            let can_requeue_status = !matches!(
                dom.status,
                DomainStatus::Confirmed
                    | DomainStatus::Reported
                    | DomainStatus::Resolved
                    | DomainStatus::Fetching
                    | DomainStatus::Analyzing
            );
            let should_refetch = (is_new_source
                && stale
                && matches!(
                    dom.status,
                    DomainStatus::Dismissed | DomainStatus::LowRisk | DomainStatus::FetchFailed
                ))
                || (force_enqueue && can_requeue_status)
                || (existing_url.is_none()
                    && url_has_specific_path(&canon.url)
                    && matches!(
                        dom.status,
                        DomainStatus::Dismissed | DomainStatus::LowRisk | DomainStatus::FetchFailed
                    ));

            let cluster_size = if let Some(cid) = dom.cluster_id {
                let (cnt,): (i64,) =
                    sqlx::query_as("SELECT count(*) FROM domains WHERE cluster_id = $1")
                        .bind(cid)
                        .fetch_one(&mut *tx)
                        .await?;
                cnt
            } else {
                1
            };
            let new_priority =
                compute_review_priority(dom.risk_score.unwrap_or(0), new_sources_count, cluster_size);

            if should_refetch {
                sqlx::query(
                    "UPDATE domains
                     SET last_seen_at = now(), sources_count = $2, review_priority = $3,
                         status = 'queued', status_changed_at = now()
                     WHERE id = $1",
                )
                .bind(dom.id)
                .bind(new_sources_count)
                .bind(new_priority)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query(
                    "UPDATE domains
                     SET last_seen_at = now(), sources_count = $2, review_priority = $3
                     WHERE id = $1",
                )
                .bind(dom.id)
                .bind(new_sources_count)
                .bind(new_priority)
                .execute(&mut *tx)
                .await?;
            }
            (dom.id, false, should_refetch)
        }
    };

    let (url_id,): (i64,) = sqlx::query_as(
        "INSERT INTO urls (domain_id, url, url_hash)
         VALUES ($1, $2, $3)
         ON CONFLICT (url_hash) DO UPDATE SET url = urls.url
         RETURNING id",
    )
    .bind(domain_id)
    .bind(&canon.url)
    .bind(&canon.url_hash)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO discoveries (domain_id, url_id, source_id, run_id, matched_term, lexicon_version, context)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(domain_id)
    .bind(url_id)
    .bind(source_id)
    .bind(run_id)
    .bind(matched_term)
    .bind(lexicon_version)
    .bind(context)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(CandidateUpsertOutcome {
        domain_id,
        url_id,
        is_new_domain,
        should_enqueue_fetch,
    })
}

/// CAS claim `queued -> fetching` per PRD §8.3.
pub async fn claim_domain_for_fetch(pool: &PgPool, domain_id: i64) -> Result<Option<DomainRow>> {
    let row = sqlx::query_as::<_, DomainRow>(
        "UPDATE domains
         SET status = 'fetching', status_changed_at = now(), fetch_attempts = fetch_attempts + 1
         WHERE id = $1 AND status = 'queued'
         RETURNING id, site_key, host_display, is_shared_host, status, status_changed_at, liveness,
                   category, risk_score, verdict, review_priority, latest_analysis_id, latest_snapshot_id,
                   sources_count, fetch_attempts, first_seen_at, last_seen_at, last_fetched_at,
                   next_recheck_at, cluster_id",
    )
    .bind(domain_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn get_domain(pool: &PgPool, domain_id: i64) -> Result<Option<DomainRow>> {
    let row = sqlx::query_as::<_, DomainRow>(
        "SELECT id, site_key, host_display, is_shared_host, status, status_changed_at, liveness,
                category, risk_score, verdict, review_priority, latest_analysis_id, latest_snapshot_id,
                sources_count, fetch_attempts, first_seen_at, last_seen_at, last_fetched_at,
                next_recheck_at, cluster_id, is_cloaked, cloaking_summary, is_institutional, institution_kind
         FROM domains WHERE id = $1",
    )
    .bind(domain_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn get_latest_url_for_domain(pool: &PgPool, domain_id: i64) -> Result<Option<UrlRow>> {
    let row = sqlx::query_as::<_, UrlRow>(
        "SELECT id, domain_id, url, first_seen_at FROM urls WHERE domain_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(domain_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn get_url_by_id(pool: &PgPool, url_id: i64) -> Result<Option<UrlRow>> {
    let row = sqlx::query_as::<_, UrlRow>(
        "SELECT id, domain_id, url, first_seen_at FROM urls WHERE id = $1",
    )
    .bind(url_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn get_max_source_trust_for_domain(pool: &PgPool, domain_id: i64) -> Result<i16> {
    let (trust,): (Option<i16>,) = sqlx::query_as(
        "SELECT max(s.trust_level)
         FROM discoveries d JOIN sources s ON s.id = d.source_id
         WHERE d.domain_id = $1",
    )
    .bind(domain_id)
    .fetch_one(pool)
    .await?;
    Ok(trust.unwrap_or(1))
}

#[derive(Debug, Default)]
pub struct DomainFilter {
    pub status: Option<DomainStatus>,
    pub category: Option<ThreatCategory>,
    pub verdict: Option<Verdict>,
    pub min_score: Option<i16>,
    pub q: Option<String>,
    pub source_id: Option<i64>,
    pub cluster_id: Option<i64>,
    pub cloaked: Option<bool>,
    pub institutional: Option<bool>,
    pub cursor_id: Option<i64>,
    pub limit: i64,
}

pub async fn list_domains(pool: &PgPool, f: &DomainFilter) -> Result<Vec<DomainRow>> {
    let limit = f.limit.clamp(1, 100);
    let q_like = f
        .q
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{s}%"));

    let rows = sqlx::query_as::<_, DomainRow>(
        "SELECT d.id, d.site_key, d.host_display, d.is_shared_host, d.status, d.status_changed_at,
                d.liveness, d.category, d.risk_score, d.verdict, d.review_priority,
                d.latest_analysis_id, d.latest_snapshot_id, d.sources_count, d.fetch_attempts,
                d.first_seen_at, d.last_seen_at, d.last_fetched_at, d.next_recheck_at, d.cluster_id,
                d.is_cloaked, d.cloaking_summary, d.is_institutional, d.institution_kind
         FROM domains d
         WHERE ($1::domain_status IS NULL OR d.status = $1)
           AND ($2::threat_category IS NULL OR d.category = $2)
           AND ($3::verdict IS NULL OR d.verdict = $3)
           AND ($4::smallint IS NULL OR d.risk_score >= $4)
           AND ($5::text IS NULL OR d.site_key ILIKE $5 OR d.host_display ILIKE $5)
           AND ($6::bigint IS NULL OR EXISTS (SELECT 1 FROM discoveries disc WHERE disc.domain_id = d.id AND disc.source_id = $6))
           AND ($7::bigint IS NULL OR d.cluster_id = $7)
           AND ($8::bigint IS NULL OR d.id < $8)
           AND ($9::boolean IS NULL OR d.is_cloaked = $9)
           AND ($10::boolean IS NULL OR d.is_institutional = $10)
         ORDER BY d.id DESC
         LIMIT $11",
    )
    .bind(f.status)
    .bind(f.category)
    .bind(f.verdict)
    .bind(f.min_score)
    .bind(q_like)
    .bind(f.source_id)
    .bind(f.cluster_id)
    .bind(f.cursor_id)
    .bind(f.cloaked)
    .bind(f.institutional)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Priority-ordered review queue with keyset cursor `(review_priority, id)` per PRD §8.3.
pub async fn list_review_queue(
    pool: &PgPool,
    category: Option<ThreatCategory>,
    min_score: Option<i16>,
    cursor: Option<(i32, i64)>,
    limit: i64,
) -> Result<Vec<DomainRow>> {
    let lim = limit.clamp(1, 100);
    let rows = if let Some((c_prio, c_id)) = cursor {
        sqlx::query_as::<_, DomainRow>(
            "SELECT id, site_key, host_display, is_shared_host, status, status_changed_at, liveness,
                    category, risk_score, verdict, review_priority, latest_analysis_id, latest_snapshot_id,
                    sources_count, fetch_attempts, first_seen_at, last_seen_at, last_fetched_at,
                    next_recheck_at, cluster_id, is_cloaked, cloaking_summary, is_institutional, institution_kind
             FROM domains
             WHERE status = 'pending_review'
               AND ($1::threat_category IS NULL OR category = $1)
               AND ($2::smallint IS NULL OR risk_score >= $2)
               AND (review_priority, id) < ($3, $4)
             ORDER BY review_priority DESC, id DESC
             LIMIT $5",
        )
        .bind(category)
        .bind(min_score)
        .bind(c_prio)
        .bind(c_id)
        .bind(lim)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as::<_, DomainRow>(
            "SELECT id, site_key, host_display, is_shared_host, status, status_changed_at, liveness,
                    category, risk_score, verdict, review_priority, latest_analysis_id, latest_snapshot_id,
                    sources_count, fetch_attempts, first_seen_at, last_seen_at, last_fetched_at,
                    next_recheck_at, cluster_id, is_cloaked, cloaking_summary, is_institutional, institution_kind
             FROM domains
             WHERE status = 'pending_review'
               AND ($1::threat_category IS NULL OR category = $1)
               AND ($2::smallint IS NULL OR risk_score >= $2)
             ORDER BY review_priority DESC, id DESC
             LIMIT $3",
        )
        .bind(category)
        .bind(min_score)
        .bind(lim)
        .fetch_all(pool)
        .await?
    };
    Ok(rows)
}

pub async fn mark_domain_status(
    pool: &PgPool,
    domain_id: i64,
    status: DomainStatus,
    next_recheck_at: Option<DateTime<Utc>>,
) -> Result<()> {
    sqlx::query(
        "UPDATE domains
         SET status = $2, status_changed_at = now(), next_recheck_at = COALESCE($3, next_recheck_at)
         WHERE id = $1",
    )
    .bind(domain_id)
    .bind(status)
    .bind(next_recheck_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Find stuck domains for reconciler (PRD §8.3).
pub async fn find_stuck_domains(pool: &PgPool, minutes: i64, limit: i64) -> Result<Vec<(i64, DomainStatus)>> {
    let cutoff = Utc::now() - Duration::minutes(minutes);
    let rows = sqlx::query_as::<_, (i64, DomainStatus)>(
        "SELECT id, status FROM domains
         WHERE status IN ('queued','fetching','analyzing')
           AND status_changed_at < $1
         ORDER BY status_changed_at ASC
         LIMIT $2",
    )
    .bind(cutoff)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

// ----- Snapshots & Domain Intel -----

pub async fn insert_snapshot_and_advance(
    pool: &PgPool,
    snap: &NewSnapshot,
    next_status: DomainStatus,
) -> Result<i64> {
    let mut tx = pool.begin().await?;
    let (snap_id,): (i64,) = sqlx::query_as(
        "INSERT INTO snapshots (
            domain_id, url_id, method, profile, requested_url, final_url, http_status,
            error_code, redirect_chain, response_headers, title, text_content,
            text_sha256, html_sha256, html_object_key, screenshot_object_key, screenshot_sha256,
            dns, tls, bytes_downloaded, duration_ms
         ) VALUES (
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
         ) RETURNING id",
    )
    .bind(snap.domain_id)
    .bind(snap.url_id)
    .bind(snap.method)
    .bind(&snap.profile)
    .bind(&snap.requested_url)
    .bind(&snap.final_url)
    .bind(snap.http_status)
    .bind(&snap.error_code)
    .bind(&snap.redirect_chain)
    .bind(&snap.response_headers)
    .bind(&snap.title)
    .bind(&snap.text_content)
    .bind(&snap.text_sha256)
    .bind(&snap.html_sha256)
    .bind(&snap.html_object_key)
    .bind(&snap.screenshot_object_key)
    .bind(&snap.screenshot_sha256)
    .bind(&snap.dns)
    .bind(&snap.tls)
    .bind(snap.bytes_downloaded)
    .bind(snap.duration_ms)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE domains
         SET latest_snapshot_id = $2, last_fetched_at = now(),
             status = $3, status_changed_at = now()
         WHERE id = $1",
    )
    .bind(snap.domain_id)
    .bind(snap_id)
    .bind(next_status)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(snap_id)
}

/// Insert an auxiliary snapshot (e.g. `mobile_google_ref` cloaking probe) without overwriting domain status.
pub async fn insert_snapshot_only(pool: &PgPool, snap: &NewSnapshot) -> Result<i64> {
    let (snap_id,): (i64,) = sqlx::query_as(
        "INSERT INTO snapshots (
            domain_id, url_id, method, profile, requested_url, final_url, http_status,
            error_code, redirect_chain, response_headers, title, text_content,
            text_sha256, html_sha256, html_object_key, screenshot_object_key, screenshot_sha256,
            dns, tls, bytes_downloaded, duration_ms
         ) VALUES (
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
         ) RETURNING id",
    )
    .bind(snap.domain_id)
    .bind(snap.url_id)
    .bind(snap.method)
    .bind(&snap.profile)
    .bind(&snap.requested_url)
    .bind(&snap.final_url)
    .bind(snap.http_status)
    .bind(&snap.error_code)
    .bind(&snap.redirect_chain)
    .bind(&snap.response_headers)
    .bind(&snap.title)
    .bind(&snap.text_content)
    .bind(&snap.text_sha256)
    .bind(&snap.html_sha256)
    .bind(&snap.html_object_key)
    .bind(&snap.screenshot_object_key)
    .bind(&snap.screenshot_sha256)
    .bind(&snap.dns)
    .bind(&snap.tls)
    .bind(snap.bytes_downloaded)
    .bind(snap.duration_ms)
    .fetch_one(pool)
    .await?;
    Ok(snap_id)
}

pub async fn get_latest_snapshot_by_profile(
    pool: &PgPool,
    domain_id: i64,
    profile: &str,
) -> Result<Option<SnapshotRow>> {
    let row = sqlx::query_as::<_, SnapshotRow>(
        "SELECT id, domain_id, url_id, fetched_at, method, profile, requested_url, final_url,
                http_status, error_code, redirect_chain, response_headers, title, text_content,
                encode(text_sha256, 'hex') AS text_sha256_hex,
                encode(html_sha256, 'hex') AS html_sha256_hex,
                html_object_key, screenshot_object_key,
                encode(screenshot_sha256, 'hex') AS screenshot_sha256_hex,
                dns, tls, bytes_downloaded, duration_ms
         FROM snapshots
         WHERE domain_id = $1 AND profile = $2
         ORDER BY fetched_at DESC, id DESC
         LIMIT 1",
    )
    .bind(domain_id)
    .bind(profile)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn update_domain_cloaking_and_institution(
    pool: &PgPool,
    domain_id: i64,
    is_cloaked: bool,
    cloaking_summary: Option<&serde_json::Value>,
    is_institutional: bool,
    institution_kind: Option<&str>,
    promoted_snapshot_id: Option<i64>,
) -> Result<()> {
    sqlx::query(
        "UPDATE domains
         SET is_cloaked = $2,
             cloaking_summary = $3,
             is_institutional = $4,
             institution_kind = $5,
             latest_snapshot_id = COALESCE($6, latest_snapshot_id)
         WHERE id = $1",
    )
    .bind(domain_id)
    .bind(is_cloaked)
    .bind(cloaking_summary)
    .bind(is_institutional)
    .bind(institution_kind)
    .bind(promoted_snapshot_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_snapshot(pool: &PgPool, snapshot_id: i64) -> Result<Option<SnapshotRow>> {
    let row = sqlx::query_as::<_, SnapshotRow>(
        "SELECT id, domain_id, url_id, fetched_at, method, profile, requested_url, final_url,
                http_status, error_code, redirect_chain, response_headers, title, text_content,
                encode(text_sha256, 'hex') AS text_sha256_hex,
                encode(html_sha256, 'hex') AS html_sha256_hex,
                html_object_key, screenshot_object_key,
                encode(screenshot_sha256, 'hex') AS screenshot_sha256_hex,
                dns, tls, bytes_downloaded, duration_ms
         FROM snapshots WHERE id = $1",
    )
    .bind(snapshot_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_domain_snapshots(pool: &PgPool, domain_id: i64) -> Result<Vec<SnapshotRow>> {
    let rows = sqlx::query_as::<_, SnapshotRow>(
        "SELECT id, domain_id, url_id, fetched_at, method, profile, requested_url, final_url,
                http_status, error_code, redirect_chain, response_headers, title, text_content,
                encode(text_sha256, 'hex') AS text_sha256_hex,
                encode(html_sha256, 'hex') AS html_sha256_hex,
                html_object_key, screenshot_object_key,
                encode(screenshot_sha256, 'hex') AS screenshot_sha256_hex,
                dns, tls, bytes_downloaded, duration_ms
         FROM snapshots WHERE domain_id = $1 ORDER BY fetched_at DESC LIMIT 25",
    )
    .bind(domain_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn upsert_domain_intel(
    pool: &PgPool,
    domain_id: i64,
    registered_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    registrar: Option<&str>,
    nameservers: Option<&[String]>,
    rdap_raw: Option<serde_json::Value>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO domain_intel (domain_id, registered_at, expires_at, registrar, nameservers, rdap_raw)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (domain_id) DO UPDATE SET
           registered_at = COALESCE(EXCLUDED.registered_at, domain_intel.registered_at),
           expires_at = COALESCE(EXCLUDED.expires_at, domain_intel.expires_at),
           registrar = COALESCE(EXCLUDED.registrar, domain_intel.registrar),
           nameservers = COALESCE(EXCLUDED.nameservers, domain_intel.nameservers),
           rdap_raw = COALESCE(EXCLUDED.rdap_raw, domain_intel.rdap_raw),
           fetched_at = now()",
    )
    .bind(domain_id)
    .bind(registered_at)
    .bind(expires_at)
    .bind(registrar)
    .bind(nameservers)
    .bind(rdap_raw)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_domain_intel(pool: &PgPool, domain_id: i64) -> Result<Option<DomainIntelRow>> {
    let row = sqlx::query_as::<_, DomainIntelRow>(
        "SELECT domain_id, registered_at, expires_at, registrar, nameservers, rdap_raw, fetched_at
         FROM domain_intel WHERE domain_id = $1",
    )
    .bind(domain_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

// ----- Analyses -----

pub async fn find_cached_analysis_by_text_hash(
    pool: &PgPool,
    text_sha256: &[u8],
    prompt_version: &str,
    llm_model: &str,
) -> Result<Option<AnalysisRow>> {
    let row = sqlx::query_as::<_, AnalysisRow>(
        "SELECT a.id, a.domain_id, a.snapshot_id, a.heuristic_score, a.lexicon_version,
                a.llm_used, a.audit_sample, a.llm_provider, a.llm_model, a.prompt_version,
                a.llm_category, a.llm_risk, a.llm_confidence, a.final_category, a.final_score,
                a.verdict, a.summary, a.reasons, a.needs_attention, a.input_tokens, a.output_tokens,
                a.cost_usd::float8 AS cost_usd, a.latency_ms, a.fallback_reason, a.created_at
         FROM analyses a
         JOIN snapshots s ON s.id = a.snapshot_id
         WHERE s.text_sha256 = $1
           AND a.prompt_version = $2
           AND a.llm_model = $3
           AND a.llm_used = true
         ORDER BY a.created_at DESC
         LIMIT 1",
    )
    .bind(text_sha256)
    .bind(prompt_version)
    .bind(llm_model)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn save_analysis_and_route(
    pool: &PgPool,
    a: &NewAnalysis,
    target_status: DomainStatus,
) -> Result<i64> {
    let mut tx = pool.begin().await?;

    let (analysis_id,): (i64,) = sqlx::query_as(
        "INSERT INTO analyses (
            domain_id, snapshot_id, heuristic_score, lexicon_version, llm_used, audit_sample,
            llm_provider, llm_model, prompt_version, llm_category, llm_risk, llm_confidence,
            final_category, final_score, verdict, summary, reasons, needs_attention, llm_raw,
            input_tokens, output_tokens, cost_usd, latency_ms, fallback_reason
         ) VALUES (
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24
         )
         ON CONFLICT (snapshot_id, prompt_version, llm_model) DO UPDATE SET
            final_score = EXCLUDED.final_score,
            verdict = EXCLUDED.verdict,
            summary = EXCLUDED.summary,
            reasons = EXCLUDED.reasons
         RETURNING id",
    )
    .bind(a.domain_id)
    .bind(a.snapshot_id)
    .bind(a.heuristic_score)
    .bind(&a.lexicon_version)
    .bind(a.llm_used)
    .bind(a.audit_sample)
    .bind(&a.llm_provider)
    .bind(&a.llm_model)
    .bind(&a.prompt_version)
    .bind(a.llm_category)
    .bind(a.llm_risk)
    .bind(a.llm_confidence)
    .bind(a.final_category)
    .bind(a.final_score)
    .bind(a.verdict)
    .bind(&a.summary)
    .bind(&a.reasons)
    .bind(a.needs_attention)
    .bind(&a.llm_raw)
    .bind(a.input_tokens)
    .bind(a.output_tokens)
    .bind(a.cost_usd)
    .bind(a.latency_ms)
    .bind(&a.fallback_reason)
    .fetch_one(&mut *tx)
    .await?;

    let (sources_count, cluster_id): (i16, Option<i64>) =
        sqlx::query_as("SELECT sources_count, cluster_id FROM domains WHERE id = $1")
            .bind(a.domain_id)
            .fetch_one(&mut *tx)
            .await?;

    let cluster_size = if let Some(cid) = cluster_id {
        let (cnt,): (i64,) = sqlx::query_as("SELECT count(*) FROM domains WHERE cluster_id = $1")
            .bind(cid)
            .fetch_one(&mut *tx)
            .await?;
        cnt
    } else {
        1
    };

    let priority = compute_review_priority(a.final_score, sources_count, cluster_size);
    let next_recheck = if target_status == DomainStatus::LowRisk {
        next_recheck_schedule(DomainStatus::LowRisk, 0, Utc::now())
    } else {
        None
    };

    sqlx::query(
        "UPDATE domains
         SET latest_analysis_id = $2, category = $3, risk_score = $4, verdict = $5,
             review_priority = $6, status = $7, status_changed_at = now(),
             next_recheck_at = COALESCE($8, next_recheck_at)
         WHERE id = $1",
    )
    .bind(a.domain_id)
    .bind(analysis_id)
    .bind(a.final_category)
    .bind(a.final_score)
    .bind(a.verdict)
    .bind(priority)
    .bind(target_status)
    .bind(next_recheck)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(analysis_id)
}

pub async fn get_analysis(pool: &PgPool, analysis_id: i64) -> Result<Option<AnalysisRow>> {
    let row = sqlx::query_as::<_, AnalysisRow>(
        "SELECT id, domain_id, snapshot_id, heuristic_score, lexicon_version, llm_used, audit_sample,
                llm_provider, llm_model, prompt_version, llm_category, llm_risk, llm_confidence,
                final_category, final_score, verdict, summary, reasons, needs_attention,
                input_tokens, output_tokens, cost_usd::float8 AS cost_usd, latency_ms,
                fallback_reason, created_at
         FROM analyses WHERE id = $1",
    )
    .bind(analysis_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

// ----- Entities & Incremental Clustering (F8) -----

pub async fn link_entities_and_cluster(
    pool: &PgPool,
    domain_id: i64,
    snapshot_id: i64,
    category: ThreatCategory,
    entities: &[ExtractedEntity],
) -> Result<Option<i64>> {
    if entities.is_empty() {
        return Ok(None);
    }

    let mut tx = pool.begin().await?;
    let mut linked_entity_ids = Vec::new();

    for ent in entities {
        let (ent_id,): (i64,) = sqlx::query_as(
            "INSERT INTO entities (kind, provider, value, strength)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (kind, provider, value) DO UPDATE SET value = entities.value
             RETURNING id",
        )
        .bind(ent.kind)
        .bind(&ent.provider)
        .bind(&ent.value)
        .bind(ent.strength)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO domain_entities (domain_id, entity_id, snapshot_id)
             VALUES ($1, $2, $3)
             ON CONFLICT (domain_id, entity_id) DO UPDATE SET last_seen_at = now(), snapshot_id = EXCLUDED.snapshot_id",
        )
        .bind(domain_id)
        .bind(ent_id)
        .bind(snapshot_id)
        .execute(&mut *tx)
        .await?;

        // FR-8.3: downgrade shared infrastructure entities linked to > 200 distinct domains to strength = 0
        sqlx::query(
            "UPDATE entities SET strength = 0
             WHERE id = $1 AND strength > 0
               AND (SELECT count(DISTINCT domain_id) FROM domain_entities WHERE entity_id = $1) > 200",
        )
        .bind(ent_id)
        .execute(&mut *tx)
        .await?;

        linked_entity_ids.push(ent_id);
    }

    // Do not cluster benign or unknown domains (FR-8.2)
    if matches!(category, ThreatCategory::Benign | ThreatCategory::Unknown) {
        tx.commit().await?;
        return Ok(None);
    }

    // Find peer domains of the same non-benign category sharing >= 1 strong entity OR >= 2 medium entities
    let peer_rows: Vec<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT d.id, d.cluster_id
         FROM domains d
         JOIN domain_entities de ON de.domain_id = d.id
         JOIN entities e ON e.id = de.entity_id
         WHERE d.id <> $1
           AND d.category = $2
           AND e.is_known_legit = false
           AND e.strength > 0
           AND de.entity_id = ANY($3)
         GROUP BY d.id, d.cluster_id
         HAVING bool_or(e.strength = 2) OR count(DISTINCT CASE WHEN e.strength = 1 THEN e.id END) >= 2",
    )
    .bind(domain_id)
    .bind(category)
    .bind(&linked_entity_ids)
    .fetch_all(&mut *tx)
    .await?;

    if peer_rows.is_empty() {
        tx.commit().await?;
        return Ok(None);
    }

    let (current_cluster_id,): (Option<i64>,) =
        sqlx::query_as("SELECT cluster_id FROM domains WHERE id = $1")
            .bind(domain_id)
            .fetch_one(&mut *tx)
            .await?;

    let mut cluster_ids: Vec<i64> = peer_rows.iter().filter_map(|(_, c)| *c).collect();
    if let Some(cid) = current_cluster_id {
        cluster_ids.push(cid);
    }
    cluster_ids.sort_unstable();
    cluster_ids.dedup();

    let target_cluster = if let Some(&min_cid) = cluster_ids.first() {
        let others: Vec<i64> = cluster_ids.into_iter().skip(1).collect();
        if !others.is_empty() {
            sqlx::query("UPDATE domains SET cluster_id = $1 WHERE cluster_id = ANY($2)")
                .bind(min_cid)
                .bind(&others)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM clusters WHERE id = ANY($1)")
                .bind(&others)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("UPDATE clusters SET updated_at = now() WHERE id = $1")
            .bind(min_cid)
            .execute(&mut *tx)
            .await?;
        min_cid
    } else {
        let label = format!("Klaster {}", category.label_id());
        let (cid,): (i64,) =
            sqlx::query_as("INSERT INTO clusters (label) VALUES ($1) RETURNING id")
                .bind(label)
                .fetch_one(&mut *tx)
                .await?;
        cid
    };

    let mut member_ids: Vec<i64> = peer_rows.into_iter().map(|(id, _)| id).collect();
    member_ids.push(domain_id);
    sqlx::query("UPDATE domains SET cluster_id = $1 WHERE id = ANY($2)")
        .bind(target_cluster)
        .bind(&member_ids)
        .execute(&mut *tx)
        .await?;

    // Recompute review_priority for affected cluster members (FR-5.1)
    let (cluster_size,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM domains WHERE cluster_id = $1")
            .bind(target_cluster)
            .fetch_one(&mut *tx)
            .await?;
    let members: Vec<(i64, Option<i16>, i16)> = sqlx::query_as(
        "SELECT id, risk_score, sources_count FROM domains WHERE cluster_id = $1",
    )
    .bind(target_cluster)
    .fetch_all(&mut *tx)
    .await?;
    for (mid, rscore, scount) in members {
        let prio = compute_review_priority(rscore.unwrap_or(0), scount, cluster_size);
        sqlx::query("UPDATE domains SET review_priority = $2 WHERE id = $1")
            .bind(mid)
            .bind(prio)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    Ok(Some(target_cluster))
}

pub async fn list_domain_entities(pool: &PgPool, domain_id: i64) -> Result<Vec<EntityRow>> {
    let rows = sqlx::query_as::<_, EntityRow>(
        "SELECT e.id, e.kind, e.provider, e.value, e.strength, e.is_known_legit, e.first_seen_at,
                (SELECT count(DISTINCT de2.domain_id) FROM domain_entities de2 WHERE de2.entity_id = e.id) AS domain_count
         FROM entities e
         JOIN domain_entities de ON de.entity_id = e.id
         WHERE de.domain_id = $1
         ORDER BY e.strength DESC, e.kind ASC",
    )
    .bind(domain_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn list_entities(
    pool: &PgPool,
    kind: Option<EntityKind>,
    min_domains: i64,
    limit: i64,
) -> Result<Vec<EntityRow>> {
    let rows = sqlx::query_as::<_, EntityRow>(
        "SELECT e.id, e.kind, e.provider, e.value, e.strength, e.is_known_legit, e.first_seen_at,
                count(DISTINCT de.domain_id) AS domain_count
         FROM entities e
         JOIN domain_entities de ON de.entity_id = e.id
         WHERE ($1::entity_kind IS NULL OR e.kind = $1)
         GROUP BY e.id
         HAVING count(DISTINCT de.domain_id) >= $2
         ORDER BY domain_count DESC, e.strength DESC, e.id DESC
         LIMIT $3",
    )
    .bind(kind)
    .bind(min_domains.max(1))
    .bind(limit.clamp(1, 100))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn list_clusters(pool: &PgPool, limit: i64, offset: i64) -> Result<Vec<ClusterSummaryRow>> {
    let rows = sqlx::query_as::<_, ClusterSummaryRow>(
        "SELECT c.id, c.label,
                count(DISTINCT d.id) AS domain_count,
                max(d.risk_score) AS max_risk_score,
                count(DISTINCT de.entity_id) AS shared_entity_count,
                (SELECT d2.category FROM domains d2 WHERE d2.cluster_id = c.id GROUP BY d2.category ORDER BY count(*) DESC LIMIT 1) AS primary_category,
                c.created_at, c.updated_at
         FROM clusters c
         LEFT JOIN domains d ON d.cluster_id = c.id
         LEFT JOIN domain_entities de ON de.domain_id = d.id
         GROUP BY c.id
         HAVING count(DISTINCT d.id) > 0
         ORDER BY domain_count DESC, c.updated_at DESC
         LIMIT $1 OFFSET $2",
    )
    .bind(limit.clamp(1, 100))
    .bind(offset.max(0))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn get_cluster_detail(
    pool: &PgPool,
    cluster_id: i64,
) -> Result<Option<(ClusterSummaryRow, Vec<DomainRow>, Vec<EntityRow>, Vec<(i64, i64)>)>> {
    let summary = sqlx::query_as::<_, ClusterSummaryRow>(
        "SELECT c.id, c.label,
                count(DISTINCT d.id) AS domain_count,
                max(d.risk_score) AS max_risk_score,
                count(DISTINCT de.entity_id) AS shared_entity_count,
                (SELECT d2.category FROM domains d2 WHERE d2.cluster_id = c.id GROUP BY d2.category ORDER BY count(*) DESC LIMIT 1) AS primary_category,
                c.created_at, c.updated_at
         FROM clusters c
         LEFT JOIN domains d ON d.cluster_id = c.id
         LEFT JOIN domain_entities de ON de.domain_id = d.id
         WHERE c.id = $1
         GROUP BY c.id",
    )
    .bind(cluster_id)
    .fetch_optional(pool)
    .await?;

    let Some(summary) = summary else {
        return Ok(None);
    };

    let domains = sqlx::query_as::<_, DomainRow>(
        "SELECT id, site_key, host_display, is_shared_host, status, status_changed_at, liveness,
                category, risk_score, verdict, review_priority, latest_analysis_id, latest_snapshot_id,
                sources_count, fetch_attempts, first_seen_at, last_seen_at, last_fetched_at,
                next_recheck_at, cluster_id
         FROM domains WHERE cluster_id = $1 ORDER BY risk_score DESC NULLS LAST, id DESC",
    )
    .bind(cluster_id)
    .fetch_all(pool)
    .await?;

    let domain_ids: Vec<i64> = domains.iter().map(|d| d.id).collect();
    let entities = sqlx::query_as::<_, EntityRow>(
        "SELECT e.id, e.kind, e.provider, e.value, e.strength, e.is_known_legit, e.first_seen_at,
                count(DISTINCT de.domain_id) AS domain_count
         FROM entities e
         JOIN domain_entities de ON de.entity_id = e.id
         WHERE de.domain_id = ANY($1)
         GROUP BY e.id
         ORDER BY e.strength DESC, domain_count DESC",
    )
    .bind(&domain_ids)
    .fetch_all(pool)
    .await?;

    let edges: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT domain_id, entity_id FROM domain_entities WHERE domain_id = ANY($1)",
    )
    .bind(&domain_ids)
    .fetch_all(pool)
    .await?;

    Ok(Some((summary, domains, entities, edges)))
}

// ----- Reviews & Audit Log (F5) -----

pub async fn submit_review(
    pool: &PgPool,
    domain_id: i64,
    reviewer_id: i64,
    decision: ReviewDecision,
    corrected_category: Option<ThreatCategory>,
    notes: Option<&str>,
    add_to_allowlist: bool,
) -> Result<(DomainRow, i64)> {
    let mut tx = pool.begin().await?;

    let domain = sqlx::query_as::<_, DomainRow>(
        "SELECT id, site_key, host_display, is_shared_host, status, status_changed_at, liveness,
                category, risk_score, verdict, review_priority, latest_analysis_id, latest_snapshot_id,
                sources_count, fetch_attempts, first_seen_at, last_seen_at, last_fetched_at,
                next_recheck_at, cluster_id
         FROM domains WHERE id = $1 FOR UPDATE",
    )
    .bind(domain_id)
    .fetch_optional(&mut *tx)
    .await?
    .context("domain tidak ditemukan")?;

    let analysis_id = domain
        .latest_analysis_id
        .context("domain belum memiliki hasil analisis")?;

    let (review_id,): (i64,) = sqlx::query_as(
        "INSERT INTO reviews (domain_id, analysis_id, reviewer_id, decision, corrected_category, notes)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id",
    )
    .bind(domain_id)
    .bind(analysis_id)
    .bind(reviewer_id)
    .bind(decision)
    .bind(corrected_category)
    .bind(notes)
    .fetch_one(&mut *tx)
    .await?;

    let new_status = match decision {
        ReviewDecision::Confirm => DomainStatus::Confirmed,
        ReviewDecision::Reject => DomainStatus::Rejected,
        ReviewDecision::NeedInfo => DomainStatus::Queued,
    };

    let next_recheck = if new_status == DomainStatus::Confirmed {
        next_recheck_schedule(DomainStatus::Confirmed, 0, Utc::now())
    } else {
        None
    };

    let updated = sqlx::query_as::<_, DomainRow>(
        "UPDATE domains
         SET status = $2,
             status_changed_at = now(),
             category = COALESCE($3, category),
             next_recheck_at = COALESCE($4, next_recheck_at)
         WHERE id = $1
         RETURNING id, site_key, host_display, is_shared_host, status, status_changed_at, liveness,
                   category, risk_score, verdict, review_priority, latest_analysis_id, latest_snapshot_id,
                   sources_count, fetch_attempts, first_seen_at, last_seen_at, last_fetched_at,
                   next_recheck_at, cluster_id",
    )
    .bind(domain_id)
    .bind(new_status)
    .bind(corrected_category)
    .bind(next_recheck)
    .fetch_one(&mut *tx)
    .await?;

    if add_to_allowlist && decision == ReviewDecision::Reject {
        sqlx::query(
            "INSERT INTO allowlist (pattern, match_kind, reason, created_by)
             VALUES ($1, 'exact', $2, $3)
             ON CONFLICT (pattern) DO NOTHING",
        )
        .bind(&domain.site_key)
        .bind(notes.unwrap_or("Ditambahkan dari penolakan false positive oleh reviewer"))
        .bind(reviewer_id)
        .execute(&mut *tx)
        .await?;
    }

    write_audit_tx(
        &mut tx,
        Some(reviewer_id),
        "review.submitted",
        "domain",
        Some(domain_id),
        serde_json::json!({
            "review_id": review_id,
            "decision": decision,
            "corrected_category": corrected_category,
            "add_to_allowlist": add_to_allowlist
        }),
    )
    .await?;

    tx.commit().await?;
    Ok((updated, review_id))
}

pub async fn list_domain_reviews(pool: &PgPool, domain_id: i64) -> Result<Vec<ReviewRow>> {
    let rows = sqlx::query_as::<_, ReviewRow>(
        "SELECT r.id, r.domain_id, r.analysis_id, r.reviewer_id, u.display_name AS reviewer_name,
                r.decision, r.corrected_category, r.notes, r.created_at
         FROM reviews r
         JOIN users u ON u.id = r.reviewer_id
         WHERE r.domain_id = $1
         ORDER BY r.created_at DESC",
    )
    .bind(domain_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

// ----- Reports (F6) -----

pub async fn create_report(
    pool: &PgPool,
    title: &str,
    channel: ReportChannel,
    summary: &str,
    payload: serde_json::Value,
    created_by: i64,
    items: &[(i64, Option<i64>, i64, i64)],
) -> Result<ReportRow> {
    let mut tx = pool.begin().await?;
    let (seq_val,): (i64,) = sqlx::query_as("SELECT nextval('report_no_seq')")
        .fetch_one(&mut *tx)
        .await?;
    let report_no = format!("WS-{}-{:06}", Utc::now().format("%Y"), seq_val);

    let mut report = sqlx::query_as::<_, ReportRow>(
        "INSERT INTO reports (report_no, title, channel, status, summary, payload, created_by)
         VALUES ($1, $2, $3, 'draft', $4, $5, $6)
         RETURNING id, report_no, title, channel, status, summary, payload, pdf_object_key,
                   external_ref, created_by, created_at, submitted_at, closed_at, 0::bigint AS item_count",
    )
    .bind(&report_no)
    .bind(title)
    .bind(channel)
    .bind(summary)
    .bind(payload)
    .bind(created_by)
    .fetch_one(&mut *tx)
    .await?;

    for (domain_id, url_id, snapshot_id, analysis_id) in items {
        sqlx::query(
            "INSERT INTO report_items (report_id, domain_id, url_id, snapshot_id, analysis_id)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (report_id, domain_id) DO NOTHING",
        )
        .bind(report.id)
        .bind(domain_id)
        .bind(url_id)
        .bind(snapshot_id)
        .bind(analysis_id)
        .execute(&mut *tx)
        .await?;
    }
    report.item_count = items.len() as i64;

    sqlx::query(
        "INSERT INTO report_events (report_id, from_status, to_status, actor_id, note)
         VALUES ($1, NULL, 'draft', $2, 'Draft laporan dibuat')",
    )
    .bind(report.id)
    .bind(created_by)
    .execute(&mut *tx)
    .await?;

    write_audit_tx(
        &mut tx,
        Some(created_by),
        "report.created",
        "report",
        Some(report.id),
        serde_json::json!({ "report_no": report_no, "channel": channel, "items": items.len() }),
    )
    .await?;

    tx.commit().await?;
    Ok(report)
}

pub async fn add_report_item(
    pool: &PgPool,
    report_id: i64,
    domain_id: i64,
    url_id: Option<i64>,
    snapshot_id: i64,
    analysis_id: i64,
    actor_id: i64,
) -> Result<ReportRow> {
    let mut tx = pool.begin().await?;
    let cur = sqlx::query_as::<_, ReportRow>(
        "SELECT id, report_no, title, channel, status, summary, payload, pdf_object_key,
                external_ref, created_by, created_at, submitted_at, closed_at, 0::bigint AS item_count
         FROM reports WHERE id = $1 FOR UPDATE",
    )
    .bind(report_id)
    .fetch_optional(&mut *tx)
    .await?
    .context("laporan tidak ditemukan")?;

    if !matches!(cur.status, ReportStatus::Draft | ReportStatus::Ready) {
        anyhow::bail!("domain hanya dapat ditambahkan saat laporan berstatus draft atau ready");
    }

    sqlx::query(
        "INSERT INTO report_items (report_id, domain_id, url_id, snapshot_id, analysis_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (report_id, domain_id) DO UPDATE
           SET url_id = EXCLUDED.url_id,
               snapshot_id = EXCLUDED.snapshot_id,
               analysis_id = EXCLUDED.analysis_id",
    )
    .bind(report_id)
    .bind(domain_id)
    .bind(url_id)
    .bind(snapshot_id)
    .bind(analysis_id)
    .execute(&mut *tx)
    .await?;

    let updated = sqlx::query_as::<_, ReportRow>(
        "SELECT id, report_no, title, channel, status, summary, payload, pdf_object_key,
                external_ref, created_by, created_at, submitted_at, closed_at,
                (SELECT count(*) FROM report_items ri WHERE ri.report_id = reports.id) AS item_count
         FROM reports WHERE id = $1",
    )
    .bind(report_id)
    .fetch_one(&mut *tx)
    .await?;

    write_audit_tx(
        &mut tx,
        Some(actor_id),
        "report.item_added",
        "report",
        Some(report_id),
        serde_json::json!({ "domain_id": domain_id }),
    )
    .await?;

    tx.commit().await?;
    Ok(updated)
}

pub async fn list_reports(pool: &PgPool) -> Result<Vec<ReportRow>> {
    let rows = sqlx::query_as::<_, ReportRow>(
        "SELECT r.id, r.report_no, r.title, r.channel, r.status, r.summary, r.payload,
                r.pdf_object_key, r.external_ref, r.created_by, r.created_at, r.submitted_at, r.closed_at,
                (SELECT count(*) FROM report_items ri WHERE ri.report_id = r.id) AS item_count
         FROM reports r
         ORDER BY r.created_at DESC LIMIT 100",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn get_report(pool: &PgPool, report_id: i64) -> Result<Option<ReportRow>> {
    let row = sqlx::query_as::<_, ReportRow>(
        "SELECT r.id, r.report_no, r.title, r.channel, r.status, r.summary, r.payload,
                r.pdf_object_key, r.external_ref, r.created_by, r.created_at, r.submitted_at, r.closed_at,
                (SELECT count(*) FROM report_items ri WHERE ri.report_id = r.id) AS item_count
         FROM reports r WHERE r.id = $1",
    )
    .bind(report_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn update_report_draft(
    pool: &PgPool,
    report_id: i64,
    actor_id: i64,
    title: Option<&str>,
    summary: Option<&str>,
    payload: Option<serde_json::Value>,
) -> Result<Option<ReportRow>> {
    let mut tx = pool.begin().await?;
    let existing = sqlx::query_as::<_, ReportRow>(
        "SELECT id, report_no, title, channel, status, summary, payload, pdf_object_key,
                external_ref, created_by, created_at, submitted_at, closed_at, 0::bigint AS item_count
         FROM reports WHERE id = $1 FOR UPDATE",
    )
    .bind(report_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(cur) = existing else {
        return Ok(None);
    };
    if !matches!(cur.status, ReportStatus::Draft | ReportStatus::Ready) {
        anyhow::bail!("laporan hanya dapat disunting pada status draft atau ready");
    }

    let updated = sqlx::query_as::<_, ReportRow>(
        "UPDATE reports
         SET title = COALESCE($2, title),
             summary = COALESCE($3, summary),
             payload = COALESCE($4, payload)
         WHERE id = $1
         RETURNING id, report_no, title, channel, status, summary, payload, pdf_object_key,
                   external_ref, created_by, created_at, submitted_at, closed_at,
                   (SELECT count(*) FROM report_items ri WHERE ri.report_id = reports.id) AS item_count",
    )
    .bind(report_id)
    .bind(title)
    .bind(summary)
    .bind(payload)
    .fetch_one(&mut *tx)
    .await?;

    write_audit_tx(
        &mut tx,
        Some(actor_id),
        "report.updated",
        "report",
        Some(report_id),
        serde_json::json!({ "title_changed": title.is_some(), "summary_changed": summary.is_some() }),
    )
    .await?;

    tx.commit().await?;
    Ok(Some(updated))
}

pub async fn transition_report_status(
    pool: &PgPool,
    report_id: i64,
    to_status: ReportStatus,
    actor_id: i64,
    external_ref: Option<&str>,
    note: Option<&str>,
) -> Result<ReportRow> {
    let mut tx = pool.begin().await?;
    let cur = sqlx::query_as::<_, ReportRow>(
        "SELECT id, report_no, title, channel, status, summary, payload, pdf_object_key,
                external_ref, created_by, created_at, submitted_at, closed_at, 0::bigint AS item_count
         FROM reports WHERE id = $1 FOR UPDATE",
    )
    .bind(report_id)
    .fetch_optional(&mut *tx)
    .await?
    .context("laporan tidak ditemukan")?;

    if !can_transition_report(cur.status, to_status) {
        anyhow::bail!(
            "transisi status tidak sah dari {:?} ke {:?}",
            cur.status,
            to_status
        );
    }

    let updated = sqlx::query_as::<_, ReportRow>(
        "UPDATE reports
         SET status = $2,
             external_ref = COALESCE($3, external_ref),
             submitted_at = CASE WHEN $2 = 'submitted' AND submitted_at IS NULL THEN now() ELSE submitted_at END,
             closed_at = CASE WHEN $2 = 'closed' THEN now() ELSE closed_at END
         WHERE id = $1
         RETURNING id, report_no, title, channel, status, summary, payload, pdf_object_key,
                   external_ref, created_by, created_at, submitted_at, closed_at,
                   (SELECT count(*) FROM report_items ri WHERE ri.report_id = reports.id) AS item_count",
    )
    .bind(report_id)
    .bind(to_status)
    .bind(external_ref)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO report_events (report_id, from_status, to_status, actor_id, note)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(report_id)
    .bind(cur.status)
    .bind(to_status)
    .bind(actor_id)
    .bind(note)
    .execute(&mut *tx)
    .await?;

    // FR-6.7: mark included domains as `reported` when parent report first enters `submitted`
    if to_status == ReportStatus::Submitted {
        let next_rc = next_recheck_schedule(DomainStatus::Reported, 0, Utc::now());
        sqlx::query(
            "UPDATE domains d
             SET status = 'reported', status_changed_at = now(),
                 next_recheck_at = COALESCE(d.next_recheck_at, $2)
             FROM report_items ri
             WHERE ri.report_id = $1 AND ri.domain_id = d.id AND d.status = 'confirmed'",
        )
        .bind(report_id)
        .bind(next_rc)
        .execute(&mut *tx)
        .await?;
    }

    write_audit_tx(
        &mut tx,
        Some(actor_id),
        "report.transitioned",
        "report",
        Some(report_id),
        serde_json::json!({ "from": cur.status, "to": to_status, "external_ref": external_ref }),
    )
    .await?;

    tx.commit().await?;
    Ok(updated)
}

pub async fn list_report_events(pool: &PgPool, report_id: i64) -> Result<Vec<ReportEventRow>> {
    let rows = sqlx::query_as::<_, ReportEventRow>(
        "SELECT e.id, e.report_id, e.from_status, e.to_status, e.actor_id, u.display_name AS actor_name,
                e.note, e.created_at
         FROM report_events e
         JOIN users u ON u.id = e.actor_id
         WHERE e.report_id = $1
         ORDER BY e.created_at ASC",
    )
    .bind(report_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize, Deserialize, ToSchema)]
pub struct ReportItemDetail {
    pub domain_id: i64,
    pub site_key: String,
    pub host_display: String,
    pub is_shared_host: bool,
    pub url: Option<String>,
    pub category: ThreatCategory,
    pub risk_score: Option<i16>,
    pub verdict: Option<Verdict>,
    pub liveness: Liveness,
    pub cluster_id: Option<i64>,
    pub snapshot_id: i64,
    pub analysis_id: i64,
    pub html_sha256_hex: Option<String>,
    pub text_sha256_hex: Option<String>,
    pub screenshot_object_key: Option<String>,
    #[sqlx(default)]
    pub screenshot_sha256_hex: Option<String>,
    pub analysis_summary: Option<String>,
    pub reasons: serde_json::Value,
    pub first_seen_at: DateTime<Utc>,
    #[sqlx(default)]
    pub is_cloaked: bool,
    #[sqlx(default)]
    pub cloaking_summary: Option<serde_json::Value>,
    #[sqlx(default)]
    pub is_institutional: bool,
    #[sqlx(default)]
    pub institution_kind: Option<String>,
}

pub async fn list_report_items_detail(pool: &PgPool, report_id: i64) -> Result<Vec<ReportItemDetail>> {
    let rows = sqlx::query_as::<_, ReportItemDetail>(
        "SELECT d.id AS domain_id, d.site_key, d.host_display, d.is_shared_host,
                u.url, d.category, d.risk_score, d.verdict, d.liveness, d.cluster_id,
                ri.snapshot_id, ri.analysis_id,
                encode(s.html_sha256, 'hex') AS html_sha256_hex,
                encode(s.text_sha256, 'hex') AS text_sha256_hex,
                s.screenshot_object_key,
                encode(s.screenshot_sha256, 'hex') AS screenshot_sha256_hex,
                a.summary AS analysis_summary,
                a.reasons,
                d.first_seen_at,
                d.is_cloaked,
                d.cloaking_summary,
                d.is_institutional,
                d.institution_kind
         FROM report_items ri
         JOIN domains d ON d.id = ri.domain_id
         LEFT JOIN urls u ON u.id = ri.url_id
         JOIN snapshots s ON s.id = ri.snapshot_id
         JOIN analyses a ON a.id = ri.analysis_id
         WHERE ri.report_id = $1
         ORDER BY d.risk_score DESC NULLS LAST",
    )
    .bind(report_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

// ----- Recheck & Liveness (F9) -----

pub async fn claim_due_rechecks(pool: &PgPool, limit: i64) -> Result<Vec<DomainRow>> {
    let rows = sqlx::query_as::<_, DomainRow>(
        "UPDATE domains d
         SET next_recheck_at = now() + interval '1 hour'
         WHERE d.id IN (
           SELECT id FROM domains
           WHERE next_recheck_at IS NOT NULL
             AND next_recheck_at <= now()
             AND status IN ('confirmed','reported','low_risk')
           ORDER BY next_recheck_at ASC
           LIMIT $1
           FOR UPDATE SKIP LOCKED
         )
         RETURNING d.id, d.site_key, d.host_display, d.is_shared_host, d.status, d.status_changed_at,
                   d.liveness, d.category, d.risk_score, d.verdict, d.review_priority,
                   d.latest_analysis_id, d.latest_snapshot_id, d.sources_count, d.fetch_attempts,
                   d.first_seen_at, d.last_seen_at, d.last_fetched_at, d.next_recheck_at, d.cluster_id",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn record_liveness_check(
    pool: &PgPool,
    domain_id: i64,
    result: Liveness,
    http_status: Option<i16>,
    dns_resolves: Option<bool>,
    final_url: Option<&str>,
    simhash_distance: Option<i16>,
    snapshot_id: Option<i64>,
    vantage: &str,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO liveness_checks (domain_id, result, http_status, dns_resolves, final_url, simhash_distance, snapshot_id, vantage)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(domain_id)
    .bind(result)
    .bind(http_status)
    .bind(dns_resolves)
    .bind(final_url)
    .bind(simhash_distance)
    .bind(snapshot_id)
    .bind(vantage)
    .execute(&mut *tx)
    .await?;

    let (status,): (DomainStatus,) =
        sqlx::query_as("SELECT status FROM domains WHERE id = $1 FOR UPDATE")
            .bind(domain_id)
            .fetch_one(&mut *tx)
            .await?;

    let checks: Vec<(Liveness, DateTime<Utc>)> = sqlx::query_as(
        "SELECT result, checked_at FROM liveness_checks WHERE domain_id = $1 ORDER BY checked_at DESC LIMIT 20",
    )
    .bind(domain_id)
    .fetch_all(&mut *tx)
    .await?;

    // FR-9.4: resolved if 3 consecutive down/blocked_suspected checks spanning >= 72h
    let mut resolved = false;
    if status == DomainStatus::Reported && checks.len() >= 3 {
        let mut consecutive = Vec::new();
        for (res, ts) in &checks {
            if matches!(res, Liveness::Down | Liveness::BlockedSuspected) {
                consecutive.push(*ts);
            } else {
                break;
            }
        }
        if consecutive.len() >= 3 {
            let newest = consecutive[0];
            let oldest = *consecutive.last().unwrap();
            if newest - oldest >= Duration::hours(72) {
                resolved = true;
            }
        }
    }

    let next_rc = if resolved {
        None
    } else {
        next_recheck_schedule(status, checks.len(), Utc::now())
    };

    if resolved {
        sqlx::query(
            "UPDATE domains SET liveness = $2, status = 'resolved', status_changed_at = now(), next_recheck_at = NULL WHERE id = $1",
        )
        .bind(domain_id)
        .bind(result)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query("UPDATE domains SET liveness = $2, next_recheck_at = $3 WHERE id = $1")
            .bind(domain_id)
            .bind(result)
            .bind(next_rc)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    Ok(resolved)
}

pub async fn list_domain_liveness_checks(pool: &PgPool, domain_id: i64) -> Result<Vec<LivenessCheckRow>> {
    let rows = sqlx::query_as::<_, LivenessCheckRow>(
        "SELECT id, domain_id, checked_at, result, http_status, dns_resolves, final_url, simhash_distance, snapshot_id, vantage
         FROM liveness_checks WHERE domain_id = $1 ORDER BY checked_at DESC LIMIT 30",
    )
    .bind(domain_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

// ----- Dead Letters, Audit Log, System Events (SSE), Retention -----

pub async fn insert_dead_letter(
    pool: &PgPool,
    stream: &str,
    payload: serde_json::Value,
    error: &str,
    attempts: i16,
) -> Result<i64> {
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO dead_letters (stream, payload, error, attempts) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(stream)
    .bind(payload)
    .bind(error)
    .bind(attempts)
    .fetch_one(pool)
    .await?;
    Ok(id)
}

pub async fn list_dead_letters(pool: &PgPool) -> Result<Vec<DeadLetterRow>> {
    let rows = sqlx::query_as::<_, DeadLetterRow>(
        "SELECT id, stream, payload, error, attempts, created_at, requeued_at
         FROM dead_letters ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn mark_dead_letter_requeued(pool: &PgPool, id: i64) -> Result<Option<DeadLetterRow>> {
    let row = sqlx::query_as::<_, DeadLetterRow>(
        "UPDATE dead_letters SET requeued_at = now() WHERE id = $1
         RETURNING id, stream, payload, error, attempts, created_at, requeued_at",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn write_audit(
    pool: &PgPool,
    actor_id: Option<i64>,
    action: &str,
    entity_type: &str,
    entity_id: Option<i64>,
    meta: serde_json::Value,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_log (actor_id, action, entity_type, entity_id, meta) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(actor_id)
    .bind(action)
    .bind(entity_type)
    .bind(entity_id)
    .bind(meta)
    .execute(pool)
    .await?;
    Ok(())
}

async fn write_audit_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Option<i64>,
    action: &str,
    entity_type: &str,
    entity_id: Option<i64>,
    meta: serde_json::Value,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_log (actor_id, action, entity_type, entity_id, meta) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(actor_id)
    .bind(action)
    .bind(entity_type)
    .bind(entity_id)
    .bind(meta)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn record_system_event(
    pool: &PgPool,
    event_type: &str,
    domain_id: Option<i64>,
    site_key: Option<&str>,
    status: Option<&str>,
    verdict: Option<&str>,
    risk_score: Option<i16>,
    message: &str,
) -> Result<FindingEvent> {
    let row = sqlx::query_as::<_, SystemEventRow>(
        "INSERT INTO system_events (event_type, domain_id, site_key, status, verdict, risk_score, message)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, event_type, domain_id, site_key, status, verdict, risk_score, message, created_at",
    )
    .bind(event_type)
    .bind(domain_id)
    .bind(site_key)
    .bind(status)
    .bind(verdict)
    .bind(risk_score)
    .bind(message)
    .fetch_one(pool)
    .await?;

    Ok(FindingEvent {
        id: row.id.to_string(),
        event_type: row.event_type,
        domain_id: row.domain_id,
        site_key: row.site_key,
        status: row.status,
        verdict: row.verdict,
        risk_score: row.risk_score,
        message: row.message,
        created_at: row.created_at,
    })
}

pub async fn list_system_events_since(
    pool: &PgPool,
    last_id: Option<i64>,
    limit: i64,
) -> Result<Vec<FindingEvent>> {
    let rows = if let Some(lid) = last_id {
        sqlx::query_as::<_, SystemEventRow>(
            "SELECT id, event_type, domain_id, site_key, status, verdict, risk_score, message, created_at
             FROM system_events WHERE id > $1 ORDER BY id ASC LIMIT $2",
        )
        .bind(lid)
        .bind(limit.clamp(1, 100))
        .fetch_all(pool)
        .await?
    } else {
        let mut recent = sqlx::query_as::<_, SystemEventRow>(
            "SELECT id, event_type, domain_id, site_key, status, verdict, risk_score, message, created_at
             FROM system_events ORDER BY id DESC LIMIT $1",
        )
        .bind(limit.clamp(1, 50))
        .fetch_all(pool)
        .await?;
        recent.reverse();
        recent
    };

    Ok(rows
        .into_iter()
        .map(|row| FindingEvent {
            id: row.id.to_string(),
            event_type: row.event_type,
            domain_id: row.domain_id,
            site_key: row.site_key,
            status: row.status,
            verdict: row.verdict,
            risk_score: row.risk_score,
            message: row.message,
            created_at: row.created_at,
        })
        .collect())
}

// ----- Dashboard Statistics (F7) -----

pub async fn stats_overview(pool: &PgPool) -> Result<DashboardOverview> {
    let (new_24h, pending_review, confirmed, reported, resolved, total_domains): (i64, i64, i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT
               count(*) FILTER (WHERE first_seen_at >= now() - interval '24 hours'),
               count(*) FILTER (WHERE status = 'pending_review'),
               count(*) FILTER (WHERE status = 'confirmed'),
               count(*) FILTER (WHERE status = 'reported'),
               count(*) FILTER (WHERE status = 'resolved'),
               count(*)
             FROM domains",
        )
        .fetch_one(pool)
        .await?;

    let (total_clusters,): (i64,) = sqlx::query_as(
        "SELECT count(DISTINCT cluster_id) FROM domains WHERE cluster_id IS NOT NULL",
    )
    .fetch_one(pool)
    .await?;

    let (confirmed_reviews, rejected_reviews): (i64, i64) = sqlx::query_as(
        "SELECT
           count(*) FILTER (WHERE decision = 'confirm'),
           count(*) FILTER (WHERE decision = 'reject')
         FROM reviews",
    )
    .fetch_one(pool)
    .await?;

    let reviewer_precision = if confirmed_reviews + rejected_reviews > 0 {
        Some(confirmed_reviews as f64 / (confirmed_reviews + rejected_reviews) as f64)
    } else {
        None
    };

    let (reported_total, reported_down): (i64, i64) = sqlx::query_as(
        "SELECT
           count(*) FILTER (WHERE status IN ('reported','resolved')),
           count(*) FILTER (WHERE status IN ('reported','resolved') AND liveness IN ('down','blocked_suspected'))
         FROM domains",
    )
    .fetch_one(pool)
    .await?;

    let reported_down_rate = if reported_total > 0 {
        Some(reported_down as f64 / reported_total as f64)
    } else {
        None
    };

    let (analyses_total, llm_skipped): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE llm_used = false) FROM analyses",
    )
    .fetch_one(pool)
    .await?;

    let llm_avoided_rate = if analyses_total > 0 {
        Some(llm_skipped as f64 / analyses_total as f64)
    } else {
        None
    };

    let (dlq_open_count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM dead_letters WHERE requeued_at IS NULL")
            .fetch_one(pool)
            .await?;

    let (cloaked_count, institutional_count): (i64, i64) = sqlx::query_as(
        "SELECT
           count(*) FILTER (WHERE is_cloaked = true),
           count(*) FILTER (WHERE is_institutional = true)
         FROM domains",
    )
    .fetch_one(pool)
    .await?;

    Ok(DashboardOverview {
        new_24h,
        pending_review,
        confirmed,
        reported,
        resolved,
        total_domains,
        total_clusters,
        reviewer_precision,
        confirmed_reviews,
        rejected_reviews,
        reported_down_rate,
        llm_avoided_rate,
        dlq_open_count,
        cloaked_count,
        institutional_count,
    })
}

pub async fn stats_trends(pool: &PgPool, days: i32) -> Result<Vec<TrendPoint>> {
    let rows: Vec<(String, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT to_char(date_trunc('day', first_seen_at AT TIME ZONE 'Asia/Jakarta'), 'YYYY-MM-DD') AS day,
                count(*) FILTER (WHERE category = 'online_gambling'),
                count(*) FILTER (WHERE category = 'phishing'),
                count(*) FILTER (WHERE category = 'online_scam'),
                count(*) FILTER (WHERE category NOT IN ('online_gambling','phishing','online_scam','benign'))
         FROM domains
         WHERE first_seen_at >= now() - make_interval(days => $1)
         GROUP BY 1
         ORDER BY 1 ASC",
    )
    .bind(days.clamp(1, 90))
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|(day, online_gambling, phishing, online_scam, other)| TrendPoint {
            day,
            online_gambling,
            phishing,
            online_scam,
            other,
        })
        .collect())
}

pub async fn stats_sources(pool: &PgPool) -> Result<Vec<SourcePerfRow>> {
    let rows: Vec<(i64, String, SourceKind, bool, i32, i64, i64, i64)> = sqlx::query_as(
        "SELECT s.id, s.name, s.kind, s.is_enabled, s.consecutive_failures,
                count(DISTINCT d.id) AS candidates_seen,
                count(DISTINCT d.id) FILTER (WHERE d.status IN ('pending_review','confirmed','reported','resolved')) AS reached_review,
                count(DISTINCT d.id) FILTER (WHERE d.status IN ('confirmed','reported','resolved')) AS confirmed
         FROM sources s
         LEFT JOIN discoveries disc ON disc.source_id = s.id
         LEFT JOIN domains d ON d.id = disc.domain_id
         GROUP BY s.id
         ORDER BY candidates_seen DESC, s.id ASC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(source_id, name, kind, is_enabled, consecutive_failures, candidates_seen, reached_review, confirmed)| {
                SourcePerfRow {
                    source_id,
                    name,
                    kind,
                    is_enabled,
                    consecutive_failures,
                    candidates_seen,
                    reached_review,
                    confirmed,
                }
            },
        )
        .collect())
}

pub async fn stats_costs(pool: &PgPool, days: i32) -> Result<Vec<CostPoint>> {
    let rows: Vec<(String, i64, i64, i64, i64, f64)> = sqlx::query_as(
        "SELECT to_char(date_trunc('day', created_at AT TIME ZONE 'Asia/Jakarta'), 'YYYY-MM-DD') AS day,
                count(*) AS analyses_total,
                count(*) FILTER (WHERE llm_used = true) AS llm_used_count,
                COALESCE(sum(input_tokens), 0)::bigint AS input_tokens,
                COALESCE(sum(output_tokens), 0)::bigint AS output_tokens,
                COALESCE(sum(cost_usd), 0)::float8 AS cost_usd
         FROM analyses
         WHERE created_at >= now() - make_interval(days => $1)
         GROUP BY 1
         ORDER BY 1 ASC",
    )
    .bind(days.clamp(1, 90))
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(day, analyses_total, llm_used_count, input_tokens, output_tokens, cost_usd)| {
                CostPoint {
                    day,
                    analyses_total,
                    llm_used_count,
                    input_tokens,
                    output_tokens,
                    cost_usd,
                }
            },
        )
        .collect())
}

/// Suggest frequent bigrams from confirmed domains not yet in lexicon_terms (FR-1.8).
pub async fn suggest_lexicon_terms_from_confirmed(pool: &PgPool) -> Result<usize> {
    let rows: Vec<(String, ThreatCategory)> = sqlx::query_as(
        "SELECT COALESCE(s.title, '') || ' ' || COALESCE(s.text_content, ''), d.category
         FROM domains d
         JOIN snapshots s ON s.id = d.latest_snapshot_id
         WHERE d.status IN ('confirmed', 'reported', 'resolved')
           AND d.category = 'online_gambling'
         LIMIT 200",
    )
    .fetch_all(pool)
    .await?;

    let existing: HashSet<String> = list_lexicon_terms(pool, false)
        .await?
        .into_iter()
        .map(|t| t.term)
        .collect();

    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (text, _) in rows {
        let words: Vec<String> = text
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.len() >= 3 && w.len() <= 20)
            .map(String::from)
            .collect();
        let mut seen_in_doc = HashSet::new();
        for pair in words.windows(2) {
            let bigram = format!("{} {}", pair[0], pair[1]);
            if !existing.contains(&bigram) && seen_in_doc.insert(bigram.clone()) {
                *counts.entry(bigram).or_insert(0) += 1;
            }
        }
    }

    let mut inserted = 0usize;
    let mut ranked: Vec<(String, usize)> = counts.into_iter().filter(|(_, c)| *c >= 3).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1));
    for (term, freq) in ranked.into_iter().take(10) {
        let note = format!("Saran otomatis: muncul di {freq} domain terkonfirmasi");
        let res = sqlx::query(
            "INSERT INTO lexicon_terms (term, match_kind, tier, category, applies_to, is_active, origin, note)
             VALUES ($1, 'phrase', 2, 'online_gambling', ARRAY['content'], false, 'suggested', $2)
             ON CONFLICT (term, match_kind, category) DO NOTHING",
        )
        .bind(&term)
        .bind(&note)
        .execute(pool)
        .await?;
        if res.rows_affected() > 0 {
            inserted += 1;
        }
    }
    Ok(inserted)
}

/// Retention cleanup per FR-3.6: remove object keys for expired snapshots while retaining hashes & metadata.
pub async fn find_expired_evidence_objects(pool: &PgPool) -> Result<Vec<(i64, Option<String>, Option<String>)>> {
    let rows = sqlx::query_as::<_, (i64, Option<String>, Option<String>)>(
        "SELECT s.id, s.html_object_key, s.screenshot_object_key
         FROM snapshots s
         JOIN domains d ON d.id = s.domain_id
         WHERE (s.html_object_key IS NOT NULL OR s.screenshot_object_key IS NOT NULL)
           AND (
             (d.status IN ('dismissed','rejected') AND s.fetched_at < now() - interval '30 days')
             OR (d.status = 'low_risk' AND s.fetched_at < now() - interval '60 days')
             OR (d.status IN ('confirmed','reported','resolved') AND s.fetched_at < now() - interval '180 days')
           )
         LIMIT 200",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn clear_snapshot_object_keys(pool: &PgPool, snapshot_id: i64) -> Result<()> {
    sqlx::query(
        "UPDATE snapshots SET html_object_key = NULL, screenshot_object_key = NULL WHERE id = $1",
    )
    .bind(snapshot_id)
    .execute(pool)
    .await?;
    Ok(())
}

// ----- Runtime Crawler Settings & Source Helpers -----

pub async fn get_source_by_id(pool: &PgPool, id: i64) -> Result<Option<SourceRow>> {
    let row = sqlx::query_as::<_, SourceRow>(
        "SELECT id, name, kind, config, interval_secs, trust_level, is_enabled, next_run_at, last_run_at, consecutive_failures, created_at
         FROM sources WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_recent_discovery_runs(pool: &PgPool, limit: i64) -> Result<Vec<DiscoveryRunRow>> {
    let rows = sqlx::query_as::<_, DiscoveryRunRow>(
        "SELECT id, source_id, started_at, finished_at, status, candidates_seen, new_domains, error
         FROM discovery_runs ORDER BY started_at DESC LIMIT $1",
    )
    .bind(limit.clamp(1, 50))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn get_crawler_settings(pool: &PgPool) -> Result<CrawlerSettingsRow> {
    let row = sqlx::query_as::<_, CrawlerSettingsRow>(
        "SELECT id, is_paused, fetch_concurrency, per_host_min_interval_secs, connect_timeout_secs,
                total_timeout_secs, max_redirects, max_body_kb, refetch_after_days, max_attempts,
                enable_browser_screenshot, enable_rdap, enable_cloaking_probe, user_agent_contact, t_llm,
                llm_daily_budget_usd, updated_by, updated_at
         FROM crawler_settings WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;
    Ok(row)
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateCrawlerSettings {
    pub is_paused: Option<bool>,
    pub fetch_concurrency: Option<i32>,
    pub per_host_min_interval_secs: Option<i32>,
    pub connect_timeout_secs: Option<i32>,
    pub total_timeout_secs: Option<i32>,
    pub max_redirects: Option<i32>,
    pub max_body_kb: Option<i32>,
    pub refetch_after_days: Option<i32>,
    pub max_attempts: Option<i16>,
    pub enable_browser_screenshot: Option<bool>,
    pub enable_rdap: Option<bool>,
    pub enable_cloaking_probe: Option<bool>,
    pub user_agent_contact: Option<String>,
    pub t_llm: Option<i16>,
    pub llm_daily_budget_usd: Option<f64>,
}

pub async fn update_crawler_settings(
    pool: &PgPool,
    patch: &UpdateCrawlerSettings,
    actor_id: i64,
) -> Result<CrawlerSettingsRow> {
    let row = sqlx::query_as::<_, CrawlerSettingsRow>(
        "UPDATE crawler_settings
         SET is_paused = COALESCE($1, is_paused),
             fetch_concurrency = COALESCE($2, fetch_concurrency),
             per_host_min_interval_secs = COALESCE($3, per_host_min_interval_secs),
             connect_timeout_secs = COALESCE($4, connect_timeout_secs),
             total_timeout_secs = COALESCE($5, total_timeout_secs),
             max_redirects = COALESCE($6, max_redirects),
             max_body_kb = COALESCE($7, max_body_kb),
             refetch_after_days = COALESCE($8, refetch_after_days),
             max_attempts = COALESCE($9, max_attempts),
             enable_browser_screenshot = COALESCE($10, enable_browser_screenshot),
             enable_rdap = COALESCE($11, enable_rdap),
             enable_cloaking_probe = COALESCE($12, enable_cloaking_probe),
             user_agent_contact = COALESCE($13, user_agent_contact),
             t_llm = COALESCE($14, t_llm),
             llm_daily_budget_usd = COALESCE($15, llm_daily_budget_usd),
             updated_by = $16,
             updated_at = now()
         WHERE id = 1
         RETURNING id, is_paused, fetch_concurrency, per_host_min_interval_secs, connect_timeout_secs,
                   total_timeout_secs, max_redirects, max_body_kb, refetch_after_days, max_attempts,
                   enable_browser_screenshot, enable_rdap, enable_cloaking_probe, user_agent_contact, t_llm,
                   llm_daily_budget_usd, updated_by, updated_at",
    )
    .bind(patch.is_paused)
    .bind(patch.fetch_concurrency)
    .bind(patch.per_host_min_interval_secs)
    .bind(patch.connect_timeout_secs)
    .bind(patch.total_timeout_secs)
    .bind(patch.max_redirects)
    .bind(patch.max_body_kb)
    .bind(patch.refetch_after_days)
    .bind(patch.max_attempts)
    .bind(patch.enable_browser_screenshot)
    .bind(patch.enable_rdap)
    .bind(patch.enable_cloaking_probe)
    .bind(patch.user_agent_contact.as_deref())
    .bind(patch.t_llm)
    .bind(patch.llm_daily_budget_usd)
    .bind(actor_id)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn get_domain_forensics(
    pool: &PgPool,
    domain_id: i64,
) -> Result<Option<websentinel_core::DomainHackathonForensics>> {
    let row: Option<(serde_json::Value,)> =
        sqlx::query_as("SELECT forensics FROM domain_forensics WHERE domain_id = $1")
            .bind(domain_id)
            .fetch_optional(pool)
            .await?;
    Ok(row.and_then(|(v,)| serde_json::from_value(v).ok()))
}

pub async fn upsert_domain_forensics(
    pool: &PgPool,
    domain_id: i64,
    forensics: &websentinel_core::DomainHackathonForensics,
) -> Result<()> {
    let val = serde_json::to_value(forensics)?;
    sqlx::query(
        "INSERT INTO domain_forensics (domain_id, forensics, updated_at)
         VALUES ($1, $2, now())
         ON CONFLICT (domain_id) DO UPDATE SET forensics = EXCLUDED.forensics, updated_at = now()",
    )
    .bind(domain_id)
    .bind(val)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_hackathon_submission_by_domain(
    pool: &PgPool,
    domain_id: i64,
) -> Result<Option<HackathonSubmissionRow>> {
    let row = sqlx::query_as::<_, HackathonSubmissionRow>(
        "SELECT id, submission_id, domain_id, cluster_id, seed_domain, category_claim, found_at,
                claims_json, score_raw, score_capped, edit_count, submitted_at, created_at, updated_at
         FROM hackathon_submissions
         WHERE domain_id = $1
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(domain_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_hackathon_submissions(pool: &PgPool) -> Result<Vec<HackathonSubmissionRow>> {
    let rows = sqlx::query_as::<_, HackathonSubmissionRow>(
        "SELECT id, submission_id, domain_id, cluster_id, seed_domain, category_claim, found_at,
                claims_json, score_raw, score_capped, edit_count, submitted_at, created_at, updated_at
         FROM hackathon_submissions
         ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn save_hackathon_submission(
    pool: &PgPool,
    domain_id: i64,
    cluster_id: Option<i64>,
    claims: &websentinel_core::HackathonClaimsJson,
    found_at: DateTime<Utc>,
    score_raw: i32,
    score_capped: i32,
    mark_submitted: bool,
) -> Result<HackathonSubmissionRow> {
    let existing = get_hackathon_submission_by_domain(pool, domain_id).await?;
    let claims_val = serde_json::to_value(claims)?;
    if let Some(prev) = existing {
        let row = sqlx::query_as::<_, HackathonSubmissionRow>(
            "UPDATE hackathon_submissions
             SET cluster_id = $2,
                 seed_domain = $3,
                 category_claim = $4,
                 found_at = $5,
                 claims_json = $6,
                 score_raw = $7,
                 score_capped = $8,
                 edit_count = edit_count + 1,
                 submitted_at = COALESCE(submitted_at, CASE WHEN $9 THEN now() ELSE NULL END),
                 updated_at = now()
             WHERE id = $1
             RETURNING id, submission_id, domain_id, cluster_id, seed_domain, category_claim, found_at,
                       claims_json, score_raw, score_capped, edit_count, submitted_at, created_at, updated_at",
        )
        .bind(prev.id)
        .bind(cluster_id)
        .bind(&claims.seed_domain)
        .bind(&claims.category_claim)
        .bind(found_at)
        .bind(claims_val)
        .bind(score_raw)
        .bind(score_capped)
        .bind(mark_submitted)
        .fetch_one(pool)
        .await?;
        return Ok(row);
    }

    let (seq,): (i64,) = sqlx::query_as("SELECT nextval('hackathon_sub_seq')")
        .fetch_one(pool)
        .await?;
    let sub_id = if claims.submission_id.trim().is_empty() || claims.submission_id == "AUTO" {
        format!("SUB-{seq:06}")
    } else {
        claims.submission_id.clone()
    };

    let row = sqlx::query_as::<_, HackathonSubmissionRow>(
        "INSERT INTO hackathon_submissions
            (submission_id, domain_id, cluster_id, seed_domain, category_claim, found_at,
             claims_json, score_raw, score_capped, submitted_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $10 THEN now() ELSE NULL END)
         RETURNING id, submission_id, domain_id, cluster_id, seed_domain, category_claim, found_at,
                   claims_json, score_raw, score_capped, edit_count, submitted_at, created_at, updated_at",
    )
    .bind(sub_id)
    .bind(domain_id)
    .bind(cluster_id)
    .bind(&claims.seed_domain)
    .bind(&claims.category_claim)
    .bind(found_at)
    .bind(claims_val)
    .bind(score_raw)
    .bind(score_capped)
    .bind(mark_submitted)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn next_hackathon_submission_id_preview(pool: &PgPool) -> Result<String> {
    let (cnt,): (i64,) = sqlx::query_as("SELECT count(*) + 1 FROM hackathon_submissions")
        .fetch_one(pool)
        .await?;
    Ok(format!("SUB-{cnt:06}"))
}
