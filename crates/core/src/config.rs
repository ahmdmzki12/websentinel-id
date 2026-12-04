use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub public_url: Option<String>,
    pub screenshots_only: bool,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub database_url: String,
    pub redis_url: String,
    pub api_bind: String,
    pub cors_origins: Vec<String>,
    pub session_secret: String,
    pub cookie_secure: bool,
    pub user_agent_contact: String,
    pub evidence_dir: PathBuf,
    pub s3: Option<S3Config>,
    pub config_dir: PathBuf,
    pub fixtures_dir: PathBuf,

    // LLM settings (OpenAI-compatible endpoint, including Netra Runtime)
    pub llm_api_base_url: String,
    pub llm_api_key: String,
    pub llm_model: String,
    pub llm_rpm_limit: u32,
    pub llm_daily_budget_usd: f64,
    pub llm_input_cost_per_1m: f64,
    pub llm_output_cost_per_1m: f64,

    // Hackathon 303 metadata
    pub hackathon_team_name: String,
    pub hackathon_contact_email: String,

    // Scoring & thresholds
    pub w_llm: f64,
    pub w_heur: f64,
    pub t_llm: u8,
    pub t_low: u8,
    pub t_review: u8,
    pub t_likely: u8,
    pub audit_sample_rate: f64,

    // Pipeline & fetcher
    pub refetch_after_days: i64,
    pub fetch_concurrency: usize,
    pub per_host_min_interval_secs: u64,
    pub max_attempts: i16,
    pub chromium_bin: Option<String>,
    pub chromium_ws_url: Option<String>,
    pub dns_servers: Vec<String>,
    pub dns_doh_url: Option<String>,

    // External discovery & extraction keys
    pub search_api_provider: String,
    pub search_api_key: Option<String>,
    pub search_api_cx: Option<String>,
    pub diffbot_token: Option<String>,
    pub certstream_ws_url: Option<String>,
    pub ct_min_score: u8,
    pub ct_stream_daily_quota: i64,
    pub phishtank_api_key: Option<String>,
    pub urlhaus_auth_key: Option<String>,

    // Seed accounts
    pub seed_admin_email: String,
    pub seed_admin_password: String,
    pub seed_reviewer_email: String,
    pub seed_reviewer_password: String,
    pub seed_viewer_email: String,
    pub seed_viewer_password: String,

    // Modes
    pub replay_mode: bool,
    pub eval_mode: bool,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let env_str = |k: &str, default: &str| env::var(k).unwrap_or_else(|_| default.to_string());
        let env_opt = |k: &str| {
            env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let env_f64 = |k: &str, default: f64| {
            env::var(k)
                .ok()
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(default)
        };
        let env_u8 = |k: &str, default: u8| {
            env::var(k)
                .ok()
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(default)
        };
        let env_bool = |k: &str, default: bool| {
            env::var(k)
                .ok()
                .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(default)
        };

        let llm_api_base_url = env_opt("API_BASE_URL")
            .or_else(|| env_opt("LLM_API_BASE_URL"))
            .unwrap_or_else(|| "https://api.netra.sh/v1".to_string());
        let llm_api_key = env_opt("API_KEY")
            .or_else(|| env_opt("LLM_API_KEY"))
            .unwrap_or_default();
        let llm_model = env_opt("MODEL")
            .or_else(|| env_opt("LLM_MODEL"))
            .unwrap_or_else(|| "deepseek/deepseek-v4.1-flash:uncensored".to_string());
        let llm_rpm_limit = env::var("LLM_RPM_LIMIT")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .map(|v| v.clamp(1, 300))
            .unwrap_or(30);
        let seed_admin_email = env_str("SEED_ADMIN_EMAIL", "admin@websentinel.id");
        let hackathon_team_name = env_str("HACKATHON_TEAM_NAME", "WebSentinel ID");
        let hackathon_contact_email = env_opt("HACKATHON_CONTACT_EMAIL")
            .unwrap_or_else(|| seed_admin_email.clone());

        let cors_origins = env_str("CORS_ORIGINS", "http://localhost:5173,http://localhost:3000")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let s3 = match (
            env_opt("S3_ENDPOINT"),
            env_opt("S3_BUCKET"),
            env_opt("S3_KEY"),
            env_opt("S3_SECRET"),
        ) {
            (Some(endpoint), Some(bucket), Some(access_key), Some(secret_key)) => Some(S3Config {
                endpoint: endpoint.trim_end_matches('/').to_string(),
                bucket,
                region: env_str("S3_REGION", "auto"),
                access_key,
                secret_key,
                public_url: env_opt("S3_PUBLIC_URL").map(|u| u.trim_end_matches('/').to_string()),
                screenshots_only: env_bool("S3_SCREENSHOTS_ONLY", true),
            }),
            _ => None,
        };

        Self {
            database_url: env_str(
                "DATABASE_URL",
                "postgres://postgres:postgres@localhost:5432/websentinel",
            ),
            redis_url: env_str("REDIS_URL", "redis://localhost:6379"),
            api_bind: env_str("API_BIND", "0.0.0.0:8080"),
            cors_origins,
            session_secret: env_str("SESSION_SECRET", "dev-insecure-session-secret-change-me"),
            cookie_secure: env_bool("COOKIE_SECURE", false),
            user_agent_contact: env_str("USER_AGENT_CONTACT", "https://websentinel.id/bot"),
            evidence_dir: PathBuf::from(env_str("EVIDENCE_DIR", "./evidence")),
            s3,
            config_dir: PathBuf::from(env_str("CONFIG_DIR", "./config")),
            fixtures_dir: PathBuf::from(env_str("FIXTURES_DIR", "./fixtures")),

            llm_api_base_url,
            llm_api_key,
            llm_model,
            llm_rpm_limit,
            llm_daily_budget_usd: env_f64("LLM_DAILY_BUDGET_USD", 5.0),
            llm_input_cost_per_1m: env_f64("LLM_INPUT_COST_PER_1M", 0.15),
            llm_output_cost_per_1m: env_f64("LLM_OUTPUT_COST_PER_1M", 0.60),

            hackathon_team_name,
            hackathon_contact_email,

            w_llm: env_f64("W_LLM", 0.7),
            w_heur: env_f64("W_HEUR", 0.3),
            t_llm: env_u8("T_LLM", 20),
            t_low: env_u8("T_LOW", 30),
            t_review: env_u8("T_REVIEW", 60),
            t_likely: env_u8("T_LIKELY", 85),
            audit_sample_rate: env_f64("AUDIT_SAMPLE_RATE", 0.05),

            refetch_after_days: env::var("REFETCH_AFTER_DAYS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(7),
            fetch_concurrency: env::var("FETCH_CONCURRENCY")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(50),
            per_host_min_interval_secs: env::var("PER_HOST_MIN_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
            max_attempts: env::var("MAX_ATTEMPTS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(4),
            chromium_bin: env_opt("CHROMIUM_BIN"),
            chromium_ws_url: env_opt("CHROMIUM_WS_URL"),
            dns_servers: env_str("DNS_SERVERS", "1.1.1.1,8.8.8.8")
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            dns_doh_url: env_opt("DNS_DOH_URL"),

            search_api_provider: env_str("SEARCH_API_PROVIDER", "serper"),
            search_api_key: env_opt("SEARCH_API_KEY"),
            search_api_cx: env_opt("SEARCH_API_CX"),
            diffbot_token: env_opt("DIFFBOT_TOKEN"),
            certstream_ws_url: env_opt("CERTSTREAM_WS_URL"),
            ct_min_score: env::var("CT_MIN_SCORE")
                .ok()
                .and_then(|v| v.parse::<u8>().ok())
                .map(|v| v.clamp(1, 5))
                .unwrap_or(2),
            ct_stream_daily_quota: env::var("CT_STREAM_DAILY_QUOTA")
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .map(|v| v.clamp(10, 100_000))
                .unwrap_or(2000),
            phishtank_api_key: env_opt("PHISHTANK_API_KEY"),
            urlhaus_auth_key: env_opt("URLHAUS_AUTH_KEY"),

            seed_admin_email,
            seed_admin_password: env_str("SEED_ADMIN_PASSWORD", "ChangeMeAdmin123!"),
            seed_reviewer_email: env_str("SEED_REVIEWER_EMAIL", "reviewer@websentinel.id"),
            seed_reviewer_password: env_str("SEED_REVIEWER_PASSWORD", "ChangeMeReviewer123!"),
            seed_viewer_email: env_str("SEED_VIEWER_EMAIL", "viewer@websentinel.id"),
            seed_viewer_password: env_str("SEED_VIEWER_PASSWORD", "ChangeMeViewer123!"),

            replay_mode: env_bool("REPLAY_MODE", false),
            eval_mode: env_bool("EVAL_MODE", false),
        }
    }

    pub fn has_llm_credentials(&self) -> bool {
        !self.llm_api_base_url.trim().is_empty()
            && !self.llm_api_key.trim().is_empty()
            && !self.llm_model.trim().is_empty()
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

/// Shared lexicon YAML entry supporting plain `term` or base64-encoded `term_b64`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct RawLexiconEntry {
    #[serde(default)]
    pub term: Option<String>,
    #[serde(default)]
    pub term_b64: Option<String>,
    pub match_kind: crate::LexiconMatch,
    pub tier: i16,
    pub category: crate::ThreatCategory,
    pub applies_to: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DecodedLexiconEntry {
    pub term: String,
    pub match_kind: crate::LexiconMatch,
    pub tier: i16,
    pub category: crate::ThreatCategory,
    pub applies_to: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
struct RawLexiconFile {
    #[serde(default)]
    version: Option<String>,
    terms: Vec<RawLexiconEntry>,
}

/// Resolve `lexicon.local.yaml` if present, otherwise fall back to `lexicon.id.yaml`.
pub fn resolve_lexicon_path(config_dir: &std::path::Path) -> PathBuf {
    let local = config_dir.join("lexicon.local.yaml");
    if local.exists() {
        local
    } else {
        config_dir.join("lexicon.id.yaml")
    }
}

/// Parse a lexicon YAML file, decoding any base64-encoded `term_b64` entries.
pub fn parse_lexicon_yaml(path: &std::path::Path) -> anyhow::Result<(String, Vec<DecodedLexiconEntry>)> {
    use anyhow::Context as _;
    use base64::Engine as _;

    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read lexicon yaml {}", path.display()))?;
    let parsed: RawLexiconFile = serde_yaml::from_str(&raw)
        .with_context(|| format!("parse lexicon yaml {}", path.display()))?;
    let mut out = Vec::with_capacity(parsed.terms.len());
    for entry in parsed.terms {
        let term = if let Some(b64) = entry.term_b64.as_deref() {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.trim().as_bytes())
                .context("decode term_b64 in lexicon yaml")?;
            String::from_utf8(bytes).context("utf8 term_b64 in lexicon yaml")?
        } else if let Some(plain) = entry.term {
            plain
        } else {
            anyhow::bail!("lexicon entry missing both `term` and `term_b64`");
        };
        out.push(DecodedLexiconEntry {
            term,
            match_kind: entry.match_kind,
            tier: entry.tier,
            category: entry.category,
            applies_to: entry.applies_to,
        });
    }
    Ok((parsed.version.unwrap_or_else(|| "seed-v1".into()), out))
}
