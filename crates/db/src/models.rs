use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;
use websentinel_core::{
    DomainStatus, EntityKind, FetchMethod, LexiconMatch, Liveness, ReportChannel, ReportStatus,
    ReviewDecision, SourceKind, ThreatCategory, UserRole, Verdict,
};

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct UserRow {
    pub id: i64,
    pub email: String,
    pub display_name: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: UserRole,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct SourceRow {
    pub id: i64,
    pub name: String,
    pub kind: SourceKind,
    pub config: serde_json::Value,
    pub interval_secs: i32,
    pub trust_level: i16,
    pub is_enabled: bool,
    pub next_run_at: DateTime<Utc>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub consecutive_failures: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct DiscoveryRunRow {
    pub id: i64,
    pub source_id: i64,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub status: String,
    pub candidates_seen: i32,
    pub new_domains: i32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct LexiconTermRow {
    pub id: i64,
    pub term: String,
    pub match_kind: LexiconMatch,
    pub tier: i16,
    pub category: ThreatCategory,
    pub applies_to: Vec<String>,
    pub is_active: bool,
    pub origin: String,
    pub note: Option<String>,
    pub created_by: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct DomainRow {
    pub id: i64,
    pub site_key: String,
    pub host_display: String,
    pub is_shared_host: bool,
    pub status: DomainStatus,
    pub status_changed_at: DateTime<Utc>,
    pub liveness: Liveness,
    pub category: ThreatCategory,
    pub risk_score: Option<i16>,
    pub verdict: Option<Verdict>,
    pub review_priority: i32,
    pub latest_analysis_id: Option<i64>,
    pub latest_snapshot_id: Option<i64>,
    pub sources_count: i16,
    pub fetch_attempts: i16,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub last_fetched_at: Option<DateTime<Utc>>,
    pub next_recheck_at: Option<DateTime<Utc>>,
    pub cluster_id: Option<i64>,
    #[sqlx(default)]
    pub is_cloaked: bool,
    #[sqlx(default)]
    pub cloaking_summary: Option<serde_json::Value>,
    #[sqlx(default)]
    pub is_institutional: bool,
    #[sqlx(default)]
    pub institution_kind: Option<String>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct UrlRow {
    pub id: i64,
    pub domain_id: i64,
    pub url: String,
    pub first_seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct SnapshotRow {
    pub id: i64,
    pub domain_id: i64,
    pub url_id: Option<i64>,
    pub fetched_at: DateTime<Utc>,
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
    pub text_sha256_hex: Option<String>,
    pub html_sha256_hex: Option<String>,
    pub html_object_key: Option<String>,
    pub screenshot_object_key: Option<String>,
    pub screenshot_sha256_hex: Option<String>,
    pub dns: Option<serde_json::Value>,
    pub tls: Option<serde_json::Value>,
    pub bytes_downloaded: Option<i32>,
    pub duration_ms: Option<i32>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct DomainIntelRow {
    pub domain_id: i64,
    pub registered_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub registrar: Option<String>,
    pub nameservers: Option<Vec<String>>,
    pub rdap_raw: Option<serde_json::Value>,
    pub fetched_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct AnalysisRow {
    pub id: i64,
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
    pub input_tokens: Option<i32>,
    pub output_tokens: Option<i32>,
    pub cost_usd: Option<f64>,
    pub latency_ms: Option<i32>,
    pub fallback_reason: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct EntityRow {
    pub id: i64,
    pub kind: EntityKind,
    pub provider: String,
    pub value: String,
    pub strength: i16,
    pub is_known_legit: bool,
    pub first_seen_at: DateTime<Utc>,
    #[sqlx(default)]
    pub domain_count: i64,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct ClusterSummaryRow {
    pub id: i64,
    pub label: Option<String>,
    pub domain_count: i64,
    pub max_risk_score: Option<i16>,
    pub shared_entity_count: i64,
    pub primary_category: Option<ThreatCategory>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct ReviewRow {
    pub id: i64,
    pub domain_id: i64,
    pub analysis_id: i64,
    pub reviewer_id: i64,
    pub reviewer_name: String,
    pub decision: ReviewDecision,
    pub corrected_category: Option<ThreatCategory>,
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct ReportRow {
    pub id: i64,
    pub report_no: String,
    pub title: String,
    pub channel: ReportChannel,
    pub status: ReportStatus,
    pub summary: String,
    pub payload: serde_json::Value,
    pub pdf_object_key: Option<String>,
    pub external_ref: Option<String>,
    pub created_by: i64,
    pub created_at: DateTime<Utc>,
    pub submitted_at: Option<DateTime<Utc>>,
    pub closed_at: Option<DateTime<Utc>>,
    #[sqlx(default)]
    pub item_count: i64,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct ReportEventRow {
    pub id: i64,
    pub report_id: i64,
    pub from_status: Option<ReportStatus>,
    pub to_status: ReportStatus,
    pub actor_id: i64,
    pub actor_name: String,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct LivenessCheckRow {
    pub id: i64,
    pub domain_id: i64,
    pub checked_at: DateTime<Utc>,
    pub result: Liveness,
    pub http_status: Option<i16>,
    pub dns_resolves: Option<bool>,
    pub final_url: Option<String>,
    pub simhash_distance: Option<i16>,
    pub snapshot_id: Option<i64>,
    pub vantage: String,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct AllowlistRow {
    pub id: i64,
    pub pattern: String,
    pub match_kind: String,
    pub reason: String,
    pub created_by: Option<i64>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct DeadLetterRow {
    pub id: i64,
    pub stream: String,
    pub payload: serde_json::Value,
    pub error: String,
    pub attempts: i16,
    pub created_at: DateTime<Utc>,
    pub requeued_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct SystemEventRow {
    pub id: i64,
    pub event_type: String,
    pub domain_id: Option<i64>,
    pub site_key: Option<String>,
    pub status: Option<String>,
    pub verdict: Option<String>,
    pub risk_score: Option<i16>,
    pub message: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct CrawlerSettingsRow {
    pub id: i16,
    pub is_paused: bool,
    pub fetch_concurrency: i32,
    pub per_host_min_interval_secs: i32,
    pub connect_timeout_secs: i32,
    pub total_timeout_secs: i32,
    pub max_redirects: i32,
    pub max_body_kb: i32,
    pub refetch_after_days: i32,
    pub max_attempts: i16,
    pub enable_browser_screenshot: bool,
    pub enable_rdap: bool,
    #[sqlx(default)]
    pub enable_cloaking_probe: bool,
    pub user_agent_contact: String,
    pub t_llm: i16,
    pub llm_daily_budget_usd: f64,
    pub updated_by: Option<i64>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct DomainForensicsRow {
    pub domain_id: i64,
    pub forensics: serde_json::Value,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize, ToSchema)]
pub struct HackathonSubmissionRow {
    pub id: i64,
    pub submission_id: String,
    pub domain_id: i64,
    pub cluster_id: Option<i64>,
    pub seed_domain: String,
    pub category_claim: String,
    pub found_at: DateTime<Utc>,
    pub claims_json: serde_json::Value,
    pub score_raw: i32,
    pub score_capped: i32,
    pub edit_count: i32,
    pub submitted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
