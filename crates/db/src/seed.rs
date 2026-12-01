use anyhow::{Context, Result};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHasher};
use rand::rngs::OsRng;
use serde::Deserialize;
use sqlx::PgPool;
use std::path::Path;
use websentinel_core::config::{DecodedLexiconEntry, parse_lexicon_yaml, resolve_lexicon_path};
use websentinel_core::{AppConfig, SourceKind, UserRole};

#[derive(Debug, Deserialize)]
struct AllowlistSeedFile {
    entries: Vec<AllowlistSeedItem>,
}

#[derive(Debug, Deserialize)]
struct AllowlistSeedItem {
    pattern: String,
    match_kind: String,
    reason: String,
}

pub fn hash_password(plain: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2 hash failed: {e}"))?
        .to_string();
    Ok(hash)
}

pub async fn seed_all(pool: &PgPool, cfg: &AppConfig) -> Result<()> {
    seed_users(pool, cfg).await?;
    seed_allowlist(pool, &cfg.config_dir.join("allowlist.seed.yaml")).await?;
    let lexicon_entries = seed_lexicon(pool, &resolve_lexicon_path(&cfg.config_dir)).await?;
    seed_sources(pool, &lexicon_entries).await?;
    seed_crawler_settings(pool, cfg).await?;
    Ok(())
}

async fn seed_crawler_settings(pool: &PgPool, cfg: &AppConfig) -> Result<()> {
    // Only populate initial env defaults if never updated by an admin
    sqlx::query(
        "INSERT INTO crawler_settings (
            id, fetch_concurrency, per_host_min_interval_secs, refetch_after_days,
            max_attempts, user_agent_contact, t_llm, llm_daily_budget_usd
         ) VALUES (1, $1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (id) DO UPDATE SET
            fetch_concurrency = CASE WHEN crawler_settings.updated_by IS NULL THEN EXCLUDED.fetch_concurrency ELSE crawler_settings.fetch_concurrency END,
            per_host_min_interval_secs = CASE WHEN crawler_settings.updated_by IS NULL THEN EXCLUDED.per_host_min_interval_secs ELSE crawler_settings.per_host_min_interval_secs END,
            refetch_after_days = CASE WHEN crawler_settings.updated_by IS NULL THEN EXCLUDED.refetch_after_days ELSE crawler_settings.refetch_after_days END,
            max_attempts = CASE WHEN crawler_settings.updated_by IS NULL THEN EXCLUDED.max_attempts ELSE crawler_settings.max_attempts END,
            user_agent_contact = CASE WHEN crawler_settings.updated_by IS NULL THEN EXCLUDED.user_agent_contact ELSE crawler_settings.user_agent_contact END,
            t_llm = CASE WHEN crawler_settings.updated_by IS NULL THEN EXCLUDED.t_llm ELSE crawler_settings.t_llm END,
            llm_daily_budget_usd = CASE WHEN crawler_settings.updated_by IS NULL THEN EXCLUDED.llm_daily_budget_usd ELSE crawler_settings.llm_daily_budget_usd END",
    )
    .bind(cfg.fetch_concurrency as i32)
    .bind(cfg.per_host_min_interval_secs as i32)
    .bind(cfg.refetch_after_days as i32)
    .bind(cfg.max_attempts)
    .bind(&cfg.user_agent_contact)
    .bind(cfg.t_llm as i16)
    .bind(cfg.llm_daily_budget_usd)
    .execute(pool)
    .await?;
    Ok(())
}

async fn seed_users(pool: &PgPool, cfg: &AppConfig) -> Result<()> {
    let accounts = [(
        &cfg.seed_admin_email,
        "Administrator WebSentinel",
        &cfg.seed_admin_password,
        UserRole::Admin,
    )];

    for (email, name, pass, role) in accounts {
        let existing: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM users WHERE email = $1")
                .bind(email)
                .fetch_optional(pool)
                .await?;
        if existing.is_none() {
            let hash = hash_password(pass)?;
            sqlx::query(
                "INSERT INTO users (email, display_name, password_hash, role) VALUES ($1, $2, $3, $4)",
            )
            .bind(email)
            .bind(name)
            .bind(hash)
            .bind(role)
            .execute(pool)
            .await?;
            tracing::info!(email = %email, role = ?role, "Seeded initial user");
        }
    }
    Ok(())
}

async fn seed_allowlist(pool: &PgPool, path: &Path) -> Result<()> {
    if !path.exists() {
        tracing::warn!(path = %path.display(), "Allowlist seed file not found, skipping");
        return Ok(());
    }
    let raw = std::fs::read_to_string(path).context("read allowlist.seed.yaml")?;
    let parsed: AllowlistSeedFile = serde_yaml::from_str(&raw).context("parse allowlist.seed.yaml")?;
    for item in parsed.entries {
        sqlx::query(
            "INSERT INTO allowlist (pattern, match_kind, reason)
             VALUES ($1, $2, $3)
             ON CONFLICT (pattern) DO NOTHING",
        )
        .bind(item.pattern.to_lowercase())
        .bind(item.match_kind)
        .bind(item.reason)
        .execute(pool)
        .await?;
    }
    Ok(())
}

async fn seed_lexicon(pool: &PgPool, path: &Path) -> Result<Vec<DecodedLexiconEntry>> {
    if !path.exists() {
        tracing::warn!(path = %path.display(), "Lexicon seed file not found, skipping");
        return Ok(vec![]);
    }
    let (_version, entries) = parse_lexicon_yaml(path).context("parse lexicon yaml")?;
    for item in &entries {
        sqlx::query(
            "INSERT INTO lexicon_terms (term, match_kind, tier, category, applies_to, is_active, origin)
             VALUES ($1, $2, $3, $4, $5, true, 'seed')
             ON CONFLICT (term, match_kind, category) DO NOTHING",
        )
        .bind(item.term.to_lowercase())
        .bind(item.match_kind)
        .bind(item.tier)
        .bind(item.category)
        .bind(&item.applies_to)
        .execute(pool)
        .await?;
    }
    Ok(entries)
}

async fn seed_sources(pool: &PgPool, lexicon_entries: &[DecodedLexiconEntry]) -> Result<()> {
    let ct_patterns: Vec<String> = lexicon_entries
        .iter()
        .filter(|e| e.applies_to.iter().any(|a| a == "host") && !e.term.contains(' '))
        .take(5)
        .map(|e| format!("%{}%", e.term.to_lowercase()))
        .collect();

    let defaults = [
        (
            "CT Log Monitor (crt.sh)",
            SourceKind::CtStream,
            serde_json::json!({
                "mode": "crt_sh",
                "patterns": ct_patterns,
                "daily_quota": 500
            }),
            900,
            1i16,
            true,
        ),
        (
            "CertStream Realtime",
            SourceKind::CtStream,
            serde_json::json!({
                "mode": "certstream",
                "ws_url": "wss://certstream.calidog.io",
                "min_score": 2,
                "daily_quota": 2000
            }),
            3600,
            0i16,
            false,
        ),
        (
            "Search API Indonesia",
            SourceKind::SearchApi,
            serde_json::json!({
                "country": "id",
                "hl": "id",
                "daily_quota": 200
            }),
            1800,
            1i16,
            true,
        ),
        (
            "Diffbot Search (Knowledge Graph DQL)",
            SourceKind::SearchApi,
            serde_json::json!({
                "provider": "diffbot",
                "mode": "both",
                "dql_type": "Article",
                "daily_quota": 250
            }),
            1800,
            1i16,
            true,
        ),
        (
            "Outbound Link Miner (Jejaring Mirror)",
            SourceKind::LinkMining,
            serde_json::json!({
                "daily_quota": 500
            }),
            3600,
            2i16,
            true,
        ),
        (
            "Threat Feed (URLhaus & OpenPhish)",
            SourceKind::ThreatFeed,
            serde_json::json!({
                "feeds": ["urlhaus_recent", "openphish"],
                "daily_quota": 1000
            }),
            1800,
            2i16,
            true,
        ),
        (
            "Submit Manual Analis",
            SourceKind::Manual,
            serde_json::json!({ "daily_quota": 1000 }),
            3600,
            1i16,
            true,
        ),
        (
            "Domain Pindahan (Recheck Redirect)",
            SourceKind::Redirect,
            serde_json::json!({ "daily_quota": 1000 }),
            3600,
            2i16,
            true,
        ),
    ];

    for (name, kind, config, interval_secs, trust_level, is_enabled) in defaults {
        sqlx::query(
            "INSERT INTO sources (name, kind, config, interval_secs, trust_level, is_enabled)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(name)
        .bind(kind)
        .bind(config)
        .bind(interval_secs)
        .bind(trust_level)
        .bind(is_enabled)
        .execute(pool)
        .await?;
    }
    Ok(())
}
