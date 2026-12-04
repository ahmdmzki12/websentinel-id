use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "source_kind", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    CtStream,
    SearchApi,
    ThreatFeed,
    LinkMining,
    Manual,
    Redirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "domain_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    Discovered,
    Queued,
    Fetching,
    FetchFailed,
    Analyzing,
    Dismissed,
    LowRisk,
    PendingReview,
    Confirmed,
    Rejected,
    Reported,
    Resolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "liveness", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum Liveness {
    Unknown,
    Up,
    Down,
    BlockedSuspected,
    Moved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "threat_category", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    OnlineGambling,
    Phishing,
    OnlineScam,
    IllegalLending,
    IllegalInvestment,
    OtherIllegal,
    Benign,
    Unknown,
}

impl ThreatCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OnlineGambling => "online_gambling",
            Self::Phishing => "phishing",
            Self::OnlineScam => "online_scam",
            Self::IllegalLending => "illegal_lending",
            Self::IllegalInvestment => "illegal_investment",
            Self::OtherIllegal => "other_illegal",
            Self::Benign => "benign",
            Self::Unknown => "unknown",
        }
    }

    pub fn label_id(&self) -> &'static str {
        match self {
            Self::OnlineGambling => "Diduga Judi Daring",
            Self::Phishing => "Diduga Phishing",
            Self::OnlineScam => "Diduga Penipuan Daring",
            Self::IllegalLending => "Diduga Pinjaman Daring Ilegal",
            Self::IllegalInvestment => "Diduga Investasi Ilegal",
            Self::OtherIllegal => "Diduga Konten Ilegal Lainnya",
            Self::Benign => "Jinak / Bukan Pelanggaran",
            Self::Unknown => "Belum Terklasifikasi",
        }
    }

    /// Official Hackathon 303 `category_claim` mapping (Handbook Section 5.1).
    pub fn hackathon_category_claim(&self) -> &'static str {
        match self {
            Self::OnlineGambling => "judol",
            Self::Phishing | Self::OnlineScam | Self::IllegalLending | Self::IllegalInvestment => {
                "penipuan"
            }
            Self::OtherIllegal => "ilegal_lain",
            Self::Benign | Self::Unknown => "tidak_yakin",
        }
    }

    pub fn from_hackathon_claim(claim: &str) -> Self {
        match claim.trim().to_ascii_lowercase().as_str() {
            "judol" => Self::OnlineGambling,
            "penipuan" => Self::OnlineScam,
            "ilegal_lain" => Self::OtherIllegal,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "verdict", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Likely,
    Suspected,
    Low,
    Benign,
}

impl Verdict {
    pub fn label_id(&self) -> &'static str {
        match self {
            Self::Likely => "Diduga Kuat",
            Self::Suspected => "Terindikasi",
            Self::Low => "Risiko Rendah",
            Self::Benign => "Jinak",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "fetch_method", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum FetchMethod {
    Http,
    Browser,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "entity_kind", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    BankAccount,
    Ewallet,
    Qris,
    Phone,
    Whatsapp,
    Telegram,
    Email,
    CryptoAddress,
    AnalyticsId,
    FaviconHash,
    Ip,
    Nameserver,
}

impl EntityKind {
    /// Clustering strength per FR-8.1: 2 = strong, 1 = medium, 0 = weak.
    pub fn default_strength(&self) -> i16 {
        match self {
            Self::BankAccount | Self::Ewallet | Self::CryptoAddress => 2,
            Self::Phone | Self::Whatsapp | Self::Telegram | Self::AnalyticsId | Self::FaviconHash => 1,
            Self::Qris | Self::Email | Self::Ip | Self::Nameserver => 0,
        }
    }

    pub fn is_payment(&self) -> bool {
        matches!(self, Self::BankAccount | Self::Ewallet | Self::Qris | Self::CryptoAddress)
    }

    pub fn is_sensitive_for_viewer(&self) -> bool {
        matches!(
            self,
            Self::BankAccount
                | Self::Ewallet
                | Self::Phone
                | Self::Whatsapp
                | Self::Telegram
                | Self::Email
                | Self::CryptoAddress
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "review_decision", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecision {
    Confirm,
    Reject,
    NeedInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "report_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    Draft,
    Ready,
    Submitted,
    Acknowledged,
    Actioned,
    Rejected,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "report_channel", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ReportChannel {
    AduankontenWeb,
    AduankontenWa,
    StopJudolWa,
    Aduannomor,
    SatgasPasti,
    CsirtNotice,
    Other,
}

impl ReportChannel {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::AduankontenWeb => "AduanKonten.id (Web Komdigi)",
            Self::AduankontenWa => "WhatsApp Aduan Konten (0811-9224-545)",
            Self::StopJudolWa => "Chatbot Stop Judi Online (0811-1001-5080)",
            Self::Aduannomor => "AduanNomor.id (Komdigi)",
            Self::SatgasPasti => "Satgas PASTI OJK (Pinjol/Investasi Ilegal)",
            Self::CsirtNotice => "Notifikasi Insiden CSIRT / Pengelola IT",
            Self::Other => "Kanal Lainnya",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FetchProfile {
    Desktop,
    Mobile,
    MobileGoogleRef,
}

impl FetchProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Mobile => "mobile",
            Self::MobileGoogleRef => "mobile_google_ref",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CloakingSummary {
    pub is_cloaked: bool,
    pub trigger_reasons: Vec<String>,
    pub desktop_snapshot_id: Option<i64>,
    pub mobile_snapshot_id: Option<i64>,
    pub desktop_http_status: Option<i16>,
    pub mobile_http_status: Option<i16>,
    pub desktop_final_url: Option<String>,
    pub mobile_final_url: Option<String>,
    pub desktop_score: Option<i16>,
    pub mobile_score: Option<i16>,
    pub simhash_distance: Option<i16>,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "user_role", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    Admin,
    Reviewer,
    Viewer,
}

impl UserRole {
    pub fn can_review(&self) -> bool {
        matches!(self, Self::Admin | Self::Reviewer)
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, Self::Admin)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "lexicon_match", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum LexiconMatch {
    Phrase,
    Token,
    Regex,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Reason {
    pub signal: String,
    pub excerpt: String,
    pub source: String,
    pub weight: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_number: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub char_offset: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dom_selector: Option<String>,
    #[serde(default)]
    pub verified_in_snapshot: bool,
}

impl Reason {
    pub fn new(
        signal: impl Into<String>,
        excerpt: impl Into<String>,
        source: impl Into<String>,
        weight: i32,
    ) -> Self {
        Self {
            signal: signal.into(),
            excerpt: excerpt.into(),
            source: source.into(),
            weight,
            line_number: None,
            char_offset: None,
            dom_selector: None,
            verified_in_snapshot: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CtaLink {
    pub anchor_text: String,
    pub href: String,
    pub resolved_url: String,
    pub category_hint: String,
    pub is_external: bool,
    pub line_number: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct ExtractedEntity {
    pub kind: EntityKind,
    pub provider: String,
    pub value: String,
    pub strength: i16,
    pub context_excerpt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LlmSignal {
    pub name: String,
    pub excerpt: String,
    pub weight: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LlmPaymentMention {
    pub kind: String,
    pub provider: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LlmAnalysisOutput {
    pub category: ThreatCategory,
    pub risk_score: u8,
    pub confidence: f32,
    pub summary_id: String,
    pub signals: Vec<LlmSignal>,
    pub payment_mentions: Vec<LlmPaymentMention>,
    pub brand_impersonated: Option<String>,
    pub language: String,
    pub needs_human_attention: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionUser {
    pub id: i64,
    pub email: String,
    pub display_name: String,
    pub role: UserRole,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FindingEvent {
    pub id: String,
    pub event_type: String,
    pub domain_id: Option<i64>,
    pub site_key: Option<String>,
    pub status: Option<String>,
    pub verdict: Option<String>,
    pub risk_score: Option<i16>,
    pub message: String,
    pub created_at: DateTime<Utc>,
}
