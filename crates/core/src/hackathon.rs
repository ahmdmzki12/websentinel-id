use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use utoipa::ToSchema;

/// Verification class per Hackathon 303 Handbook Section 6.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum VerificationClass {
    Auto,
    Semi,
    Juri,
}

impl VerificationClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "AUTO",
            Self::Semi => "SEMI",
            Self::Juri => "JURI",
        }
    }
}

/// Independent signal classes per Hackathon 303 Handbook Section 6.3 & Section 14.
/// Weak infrastructure signals (NS pair / shared IP / ASN) cannot stand alone as cluster proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignalClass {
    ContentTracker,
    Certificate,
    Infrastructure,
}

impl SignalClass {
    pub fn label_id(&self) -> &'static str {
        match self {
            Self::ContentTracker => "konten/pelacak",
            Self::Certificate => "sertifikat",
            Self::Infrastructure => "infra",
        }
    }
}

/// Official Hackathon 303 `item_code` values (Handbook Appendix A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[allow(non_camel_case_types)]
pub enum HackathonItemCode {
    // A.1 Bukti dasar
    EVID_BASIC,
    EVID_ACTIVE,
    EVID_KEYWORD,
    EVID_FINGERPRINT,
    LINK_ALT,
    // A.2 Klaster
    KLASTER_SIG1,
    KLASTER_SIG2,
    KLASTER_3,
    KLASTER_10,
    KLASTER_DOSSIER,
    // A.3 Akses lebih dalam
    DEEP_DIRLIST,
    DEEP_SOURCEMAP,
    DEEP_GIT,
    DEEP_LOG,
    DEEP_ENV,
    DEEP_PMA,
    DEEP_SQL,
    DEEP_SOURCE,
    DEEP_DATA,
    DEEP_WRITE,
    // A.4 Uang dan legal
    LEGAL_CLAIM,
    LEGAL_INCONSISTENT,
    ADS_NETWORK,
    ADS_REDIRECT,
    ADS_AUDIT,
    ADS_STORE,
    PAY_BANK,
    PAY_EWALLET,
    PAY_QRIS,
    PAY_VA,
    PAY_MAP,
    PAY_DOSSIER,
    // A.5 Tindakan terverifikasi (milestone, diambil tertinggi)
    ACT_TICKET,
    ACT_ADUAN,
    ACT_ACK,
    ACT_AD,
    ACT_NXDOMAIN,
    ACT_BLOCK,
    ACT_MULTIRAIL,
    ACT_FULL,
}

impl HackathonItemCode {
    pub const ALL: &'static [Self] = &[
        Self::EVID_BASIC,
        Self::EVID_ACTIVE,
        Self::EVID_KEYWORD,
        Self::EVID_FINGERPRINT,
        Self::LINK_ALT,
        Self::KLASTER_SIG1,
        Self::KLASTER_SIG2,
        Self::KLASTER_3,
        Self::KLASTER_10,
        Self::KLASTER_DOSSIER,
        Self::DEEP_DIRLIST,
        Self::DEEP_SOURCEMAP,
        Self::DEEP_GIT,
        Self::DEEP_LOG,
        Self::DEEP_ENV,
        Self::DEEP_PMA,
        Self::DEEP_SQL,
        Self::DEEP_SOURCE,
        Self::DEEP_DATA,
        Self::DEEP_WRITE,
        Self::LEGAL_CLAIM,
        Self::LEGAL_INCONSISTENT,
        Self::ADS_NETWORK,
        Self::ADS_REDIRECT,
        Self::ADS_AUDIT,
        Self::ADS_STORE,
        Self::PAY_BANK,
        Self::PAY_EWALLET,
        Self::PAY_QRIS,
        Self::PAY_VA,
        Self::PAY_MAP,
        Self::PAY_DOSSIER,
        Self::ACT_TICKET,
        Self::ACT_ADUAN,
        Self::ACT_ACK,
        Self::ACT_AD,
        Self::ACT_NXDOMAIN,
        Self::ACT_BLOCK,
        Self::ACT_MULTIRAIL,
        Self::ACT_FULL,
    ];

    pub fn code(&self) -> &'static str {
        match self {
            Self::EVID_BASIC => "EVID_BASIC",
            Self::EVID_ACTIVE => "EVID_ACTIVE",
            Self::EVID_KEYWORD => "EVID_KEYWORD",
            Self::EVID_FINGERPRINT => "EVID_FINGERPRINT",
            Self::LINK_ALT => "LINK_ALT",
            Self::KLASTER_SIG1 => "KLASTER_SIG1",
            Self::KLASTER_SIG2 => "KLASTER_SIG2",
            Self::KLASTER_3 => "KLASTER_3",
            Self::KLASTER_10 => "KLASTER_10",
            Self::KLASTER_DOSSIER => "KLASTER_DOSSIER",
            Self::DEEP_DIRLIST => "DEEP_DIRLIST",
            Self::DEEP_SOURCEMAP => "DEEP_SOURCEMAP",
            Self::DEEP_GIT => "DEEP_GIT",
            Self::DEEP_LOG => "DEEP_LOG",
            Self::DEEP_ENV => "DEEP_ENV",
            Self::DEEP_PMA => "DEEP_PMA",
            Self::DEEP_SQL => "DEEP_SQL",
            Self::DEEP_SOURCE => "DEEP_SOURCE",
            Self::DEEP_DATA => "DEEP_DATA",
            Self::DEEP_WRITE => "DEEP_WRITE",
            Self::LEGAL_CLAIM => "LEGAL_CLAIM",
            Self::LEGAL_INCONSISTENT => "LEGAL_INCONSISTENT",
            Self::ADS_NETWORK => "ADS_NETWORK",
            Self::ADS_REDIRECT => "ADS_REDIRECT",
            Self::ADS_AUDIT => "ADS_AUDIT",
            Self::ADS_STORE => "ADS_STORE",
            Self::PAY_BANK => "PAY_BANK",
            Self::PAY_EWALLET => "PAY_EWALLET",
            Self::PAY_QRIS => "PAY_QRIS",
            Self::PAY_VA => "PAY_VA",
            Self::PAY_MAP => "PAY_MAP",
            Self::PAY_DOSSIER => "PAY_DOSSIER",
            Self::ACT_TICKET => "ACT_TICKET",
            Self::ACT_ADUAN => "ACT_ADUAN",
            Self::ACT_ACK => "ACT_ACK",
            Self::ACT_AD => "ACT_AD",
            Self::ACT_NXDOMAIN => "ACT_NXDOMAIN",
            Self::ACT_BLOCK => "ACT_BLOCK",
            Self::ACT_MULTIRAIL => "ACT_MULTIRAIL",
            Self::ACT_FULL => "ACT_FULL",
        }
    }

    pub fn points(&self) -> u16 {
        match self {
            Self::EVID_BASIC
            | Self::EVID_ACTIVE
            | Self::EVID_KEYWORD
            | Self::EVID_FINGERPRINT
            | Self::KLASTER_SIG1 => 1,
            Self::LINK_ALT
            | Self::KLASTER_SIG2
            | Self::DEEP_DIRLIST
            | Self::DEEP_SOURCEMAP
            | Self::LEGAL_CLAIM => 2,
            Self::KLASTER_3
            | Self::KLASTER_10
            | Self::KLASTER_DOSSIER
            | Self::DEEP_GIT
            | Self::DEEP_LOG
            | Self::DEEP_ENV
            | Self::DEEP_PMA
            | Self::DEEP_SQL
            | Self::DEEP_SOURCE
            | Self::LEGAL_INCONSISTENT
            | Self::ADS_NETWORK
            | Self::ADS_REDIRECT
            | Self::ADS_AUDIT
            | Self::ADS_STORE
            | Self::ACT_TICKET
            | Self::ACT_ADUAN => 3,
            Self::DEEP_DATA
            | Self::DEEP_WRITE
            | Self::PAY_BANK
            | Self::PAY_EWALLET
            | Self::PAY_QRIS
            | Self::PAY_VA
            | Self::PAY_MAP
            | Self::PAY_DOSSIER
            | Self::ACT_ACK => 4,
            Self::ACT_AD
            | Self::ACT_NXDOMAIN
            | Self::ACT_BLOCK
            | Self::ACT_MULTIRAIL
            | Self::ACT_FULL => 5,
        }
    }

    pub fn verification_class(&self) -> VerificationClass {
        match self {
            Self::EVID_BASIC
            | Self::EVID_ACTIVE
            | Self::EVID_KEYWORD
            | Self::EVID_FINGERPRINT
            | Self::LINK_ALT
            | Self::KLASTER_SIG1
            | Self::KLASTER_SIG2
            | Self::KLASTER_3
            | Self::KLASTER_10
            | Self::DEEP_DIRLIST
            | Self::DEEP_SOURCEMAP
            | Self::DEEP_GIT
            | Self::DEEP_LOG
            | Self::DEEP_ENV
            | Self::DEEP_SQL
            | Self::LEGAL_CLAIM
            | Self::ADS_NETWORK
            | Self::ADS_REDIRECT
            | Self::ADS_AUDIT
            | Self::ADS_STORE
            | Self::PAY_VA
            | Self::ACT_NXDOMAIN
            | Self::ACT_BLOCK => VerificationClass::Auto,

            Self::KLASTER_DOSSIER
            | Self::DEEP_PMA
            | Self::DEEP_SOURCE
            | Self::DEEP_DATA
            | Self::DEEP_WRITE
            | Self::LEGAL_INCONSISTENT
            | Self::PAY_BANK
            | Self::PAY_EWALLET
            | Self::PAY_QRIS
            | Self::PAY_MAP
            | Self::ACT_TICKET
            | Self::ACT_ADUAN
            | Self::ACT_ACK
            | Self::ACT_MULTIRAIL => VerificationClass::Semi,

            Self::PAY_DOSSIER | Self::ACT_AD | Self::ACT_FULL => VerificationClass::Juri,
        }
    }

    pub fn is_action_milestone(&self) -> bool {
        matches!(
            self,
            Self::ACT_TICKET
                | Self::ACT_ADUAN
                | Self::ACT_ACK
                | Self::ACT_AD
                | Self::ACT_NXDOMAIN
                | Self::ACT_BLOCK
                | Self::ACT_MULTIRAIL
                | Self::ACT_FULL
        )
    }

    pub fn summary_id(&self) -> &'static str {
        match self {
            Self::EVID_BASIC => "Domain aktif + screenshot ber-timestamp + ringkasan",
            Self::EVID_ACTIVE => "Bukti aktif saat diperiksa: header, IP, ASN, permalink arsip",
            Self::EVID_KEYWORD => "Elemen judol terverifikasi: kata kunci, RTP, deposit/WD, pasaran",
            Self::EVID_FINGERPRINT => "Framework, tema/vendor, hosting, registrar, CDN",
            Self::LINK_ALT => "Halaman link alternatif dengan >=2 mirror",
            Self::KLASTER_SIG1 => "Satu sinyal klaster teridentifikasi",
            Self::KLASTER_SIG2 => ">=2 sinyal dari >=2 kelas independen",
            Self::KLASTER_3 => ">=3 domain dengan >=2 kelas sinyal independen, dedup rapi",
            Self::KLASTER_10 => ">=10 domain terverifikasi",
            Self::KLASTER_DOSSIER => "Timeline rotasi domain, peta jaringan, arsip lengkap",
            Self::DEEP_DIRLIST => "Directory listing atau bucket CDN terbuka",
            Self::DEEP_SOURCEMAP => "Sourcemap atau JS bundle terbaca",
            Self::DEEP_GIT => ".git terbuka (config, HEAD)",
            Self::DEEP_LOG => "Log viewer / /telescope / /horizon / laravel.log terbaca",
            Self::DEEP_ENV => ".env dapat dibaca (nama dan nilai variabel dilampirkan)",
            Self::DEEP_PMA => "phpMyAdmin/Adminer terbuka (read-only)",
            Self::DEEP_SQL => "Backup .sql atau .zip terbaca",
            Self::DEEP_SOURCE => "Source direkonstruksi dari .git, diarsipkan dengan hash",
            Self::DEEP_DATA => "Isi data terbaca (tabel user/bet/transaksi)",
            Self::DEEP_WRITE => "Write access terbukti, before-after, sudah dikembalikan",
            Self::LEGAL_CLAIM => "Klaim lisensi, ToS, badge 18+, kontak resmi didokumentasikan",
            Self::LEGAL_INCONSISTENT => "Inkonsistensi klaim terbukti (lisensi palsu, entitas/alamat fiktif)",
            Self::ADS_NETWORK => "Ad network / AdSense / Meta ad teridentifikasi",
            Self::ADS_REDIRECT => "Rantai redirect iklan ke mirror terdokumentasi (<=5 hop)",
            Self::ADS_AUDIT => "Audit pelacak lengkap: GA/GTM/Pixel/affiliate/sponsored",
            Self::ADS_STORE => "APK atau Play Store listing teridentifikasi",
            Self::PAY_BANK => "Rekening bank deposit: bank, nomor, nama terpampang",
            Self::PAY_EWALLET => "E-wallet deposit dan nama terpampang",
            Self::PAY_QRIS => "QRIS merchant / NMID terdaftar",
            Self::PAY_VA => "Prefix VA menandakan payment gateway",
            Self::PAY_MAP => "Peta pembayaran lengkap: instrumen, PG, minimum, jam",
            Self::PAY_DOSSIER => "Paket pembayaran siap kirim ke PG atau bank",
            Self::ACT_TICKET => "Laporan abuse terkirim dan punya nomor tiket",
            Self::ACT_ADUAN => "Aduan Komdigi/TrustPositif terkirim dan punya nomor aduan",
            Self::ACT_ACK => "Abuse desk membalas secara resmi",
            Self::ACT_AD => "Iklan dicabut, app di-remove, atau PG suspend",
            Self::ACT_NXDOMAIN => "Domain NXDOMAIN atau 5xx permanen setelah tindakan",
            Self::ACT_BLOCK => "Blokir terverifikasi dari jejaring Indonesia",
            Self::ACT_MULTIRAIL => ">=2 jalur tindakan aktif sekaligus",
            Self::ACT_FULL => "Klaster >=10 + payment rail + >=2 takedown + dossier reproducible",
        }
    }
}

impl FromStr for HackathonItemCode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_uppercase();
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.code() == norm)
            .ok_or_else(|| format!("item_code tidak dikenal: {s}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HackathonClaimEntry {
    pub item_code: HackathonItemCode,
    pub evidence_page: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    #[serde(default, skip_serializing)]
    pub basis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HackathonClaimsJson {
    pub submission_id: String,
    pub team: String,
    pub seed_domain: String,
    pub category_claim: String,
    pub found_at: String,
    pub claims: Vec<HackathonClaimEntry>,
    pub cluster_claim: Vec<String>,
    pub tools_used: Vec<String>,
    pub ai_used: Vec<String>,
    pub contact: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HackathonScoreBreakdown {
    pub raw_total: u16,
    pub capped_total: u16,
    pub auto_items: usize,
    pub semi_items: usize,
    pub juri_items: usize,
    pub highest_action: Option<HackathonItemCode>,
    pub has_valid_auto_ticket: bool,
    pub has_valid_non_five_item: bool,
    pub warnings: Vec<String>,
}

/// Compute official Hackathon 303 score per Section 6.1 rules:
/// - Cap 20 points per cluster
/// - Milestone ACT_* items are NOT summed; highest milestone wins
/// - JURI items are ignored if no valid AUTO item exists
/// - 5-point items require at least one valid 1-4 point item
pub fn score_hackathon_claims(claims: &[HackathonClaimEntry]) -> HackathonScoreBreakdown {
    let mut seen = std::collections::HashSet::new();
    let mut non_action_raw: u16 = 0;
    let mut highest_action: Option<HackathonItemCode> = None;
    let mut auto_items = 0usize;
    let mut semi_items = 0usize;
    let mut juri_items = 0usize;
    let mut warnings = Vec::new();

    for entry in claims {
        if !seen.insert(entry.item_code) {
            warnings.push(format!("Duplikat item_code {} diabaikan", entry.item_code.code()));
            continue;
        }
        match entry.item_code.verification_class() {
            VerificationClass::Auto => auto_items += 1,
            VerificationClass::Semi => semi_items += 1,
            VerificationClass::Juri => juri_items += 1,
        }
        if entry.item_code.is_action_milestone() {
            let replace = match highest_action {
                None => true,
                Some(prev) => entry.item_code.points() > prev.points(),
            };
            if replace {
                highest_action = Some(entry.item_code);
            }
        }
    }

    let has_valid_auto_ticket = auto_items > 0;
    let mut valid_non_five = false;
    seen.clear();

    for entry in claims {
        if !seen.insert(entry.item_code) {
            continue;
        }
        if entry.item_code.is_action_milestone() {
            continue;
        }
        if entry.item_code.verification_class() == VerificationClass::Juri && !has_valid_auto_ticket {
            warnings.push(format!(
                "{} (JURI) tidak dihitung karena belum ada item AUTO yang valid",
                entry.item_code.code()
            ));
            continue;
        }
        let pts = entry.item_code.points();
        if (1..=4).contains(&pts) {
            valid_non_five = true;
        }
        non_action_raw += pts;
    }

    let mut action_pts = 0u16;
    if let Some(act) = highest_action {
        if act.verification_class() == VerificationClass::Juri && !has_valid_auto_ticket {
            warnings.push(format!(
                "{} (JURI) tidak dihitung karena belum ada item AUTO yang valid",
                act.code()
            ));
        } else if act.points() == 5 && !valid_non_five {
            warnings.push(format!(
                "{} (poin 5) belum sah tanpa minimal 1 item poin 1-4 yang valid",
                act.code()
            ));
        } else {
            action_pts = act.points();
        }
    }

    let raw_total = non_action_raw + action_pts;
    let capped_total = raw_total.min(20);

    HackathonScoreBreakdown {
        raw_total,
        capped_total,
        auto_items,
        semi_items,
        juri_items,
        highest_action,
        has_valid_auto_ticket,
        has_valid_non_five_item: valid_non_five,
        warnings,
    }
}

/// Read-only deep exposure probe result (Appendix A.3).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeepProbeResult {
    pub path: String,
    pub url: String,
    pub http_status: Option<i16>,
    pub item_code: Option<HackathonItemCode>,
    pub matched: bool,
    pub snippet: Option<String>,
    pub note: String,
    pub sha256_hex: Option<String>,
    pub checked_at: DateTime<Utc>,
}

/// Read-only captured subpage (/deposit, /rtp, /link-alternatif, /terms, /promosi).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SubpageCapture {
    pub path: String,
    pub url: String,
    pub http_status: Option<i16>,
    pub title: Option<String>,
    pub excerpt: Option<String>,
    pub html_sha256_hex: Option<String>,
    pub discovered_mirrors: Vec<String>,
    pub fetched_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PaymentInstrument {
    pub method: String,
    pub provider: String,
    pub detail: String,
    pub account_name: Option<String>,
    pub va_prefix: Option<String>,
    pub payment_gateway: Option<String>,
    pub min_deposit: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct LegalClaimEvidence {
    pub license_claim: Option<String>,
    pub badges: Vec<String>,
    pub tos_url: Option<String>,
    pub entity_name: Option<String>,
    pub inconsistency_note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct AdsAuditEvidence {
    pub adsense_ids: Vec<String>,
    pub ga_ids: Vec<String>,
    pub gtm_ids: Vec<String>,
    pub meta_pixel_ids: Vec<String>,
    pub affiliate_params: Vec<String>,
    pub has_sponsored_rel: bool,
    pub redirect_chain: Vec<String>,
    pub apk_packages: Vec<String>,
    pub play_store_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AbuseTicketRecord {
    pub channel: String,
    pub destination: String,
    pub ref_id: String,
    pub status: String,
    pub item_code: HackathonItemCode,
    pub sent_at: DateTime<Utc>,
    pub ack_note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct BaselineStatus {
    pub safe_browsing: String,
    pub google_index_count: Option<i64>,
    pub google_index_query: Option<String>,
    pub dns_active: Option<bool>,
    pub play_store_status: Option<String>,
    pub recorded_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct DomainHackathonForensics {
    pub favicon_mmh3: Option<i32>,
    pub favicon_sha256: Option<String>,
    pub origin_ip_leak: Option<String>,
    pub stack_framework: Option<String>,
    pub cdn_provider: Option<String>,
    pub archive_permalink: Option<String>,
    pub promotion_keywords: Vec<String>,
    pub rtp_providers: Vec<String>,
    pub togel_markets: Vec<String>,
    pub min_deposit: Option<String>,
    pub min_withdraw: Option<String>,
    pub operating_hours: Option<String>,
    pub payment_instruments: Vec<PaymentInstrument>,
    pub legal_claims: LegalClaimEvidence,
    pub ads_audit: AdsAuditEvidence,
    pub subpages: Vec<SubpageCapture>,
    pub deep_probes: Vec<DeepProbeResult>,
    pub abuse_tickets: Vec<AbuseTicketRecord>,
    pub baseline: BaselineStatus,
    pub write_rollback_note: Option<String>,
}
