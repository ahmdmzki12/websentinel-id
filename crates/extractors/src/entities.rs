use crate::normalize_text::truncate_chars;
use regex::Regex;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;
use websentinel_core::{EntityKind, ExtractedEntity, LlmPaymentMention};

#[derive(Debug, Clone, Deserialize)]
pub struct BanksConfig {
    pub banks: Vec<BankSpec>,
    pub ewallets: Vec<EwalletSpec>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BankSpec {
    pub provider: String,
    pub aliases: Vec<String>,
    pub min_digits: usize,
    pub max_digits: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EwalletSpec {
    pub provider: String,
    pub aliases: Vec<String>,
}

impl BanksConfig {
    pub fn from_yaml_file(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&raw)?)
    }

    pub fn builtin_default() -> Self {
        Self {
            banks: vec![
                BankSpec { provider: "BCA".into(), aliases: vec!["bca".into(), "bank central asia".into()], min_digits: 10, max_digits: 10 },
                BankSpec { provider: "BRI".into(), aliases: vec!["bri".into(), "bank rakyat indonesia".into(), "briva".into()], min_digits: 12, max_digits: 15 },
                BankSpec { provider: "BNI".into(), aliases: vec!["bni".into(), "bank negara indonesia".into()], min_digits: 10, max_digits: 10 },
                BankSpec { provider: "MANDIRI".into(), aliases: vec!["mandiri".into(), "bank mandiri".into()], min_digits: 13, max_digits: 13 },
                BankSpec { provider: "BSI".into(), aliases: vec!["bsi".into(), "bank syariah indonesia".into()], min_digits: 10, max_digits: 10 },
                BankSpec { provider: "CIMB".into(), aliases: vec!["cimb".into(), "cimb niaga".into()], min_digits: 12, max_digits: 14 },
                BankSpec { provider: "SEABANK".into(), aliases: vec!["seabank".into(), "sea bank".into()], min_digits: 10, max_digits: 12 },
            ],
            ewallets: vec![
                EwalletSpec { provider: "DANA".into(), aliases: vec!["dana".into()] },
                EwalletSpec { provider: "OVO".into(), aliases: vec!["ovo".into()] },
                EwalletSpec { provider: "GOPAY".into(), aliases: vec!["gopay".into(), "go-pay".into(), "go pay".into()] },
                EwalletSpec { provider: "LINKAJA".into(), aliases: vec!["linkaja".into(), "link aja".into()] },
                EwalletSpec { provider: "SHOPEEPAY".into(), aliases: vec!["shopeepay".into(), "shopee pay".into()] },
            ],
        }
    }
}

struct EntityRegexes {
    acct_candidate: Regex,
    id_mobile: Regex,
    crypto_evm: Regex,
    crypto_tron: Regex,
    crypto_btc_bech32: Regex,
    crypto_btc_legacy: Regex,
    wa_link: Regex,
    tel_link: Regex,
    tg_link: Regex,
    analytics_ga4: Regex,
    analytics_ua: Regex,
    analytics_gtm: Regex,
    analytics_adsense: Regex,
    fb_pixel: Regex,
    qris_nmid: Regex,
    email: Regex,
}

fn regexes() -> &'static EntityRegexes {
    static RE: OnceLock<EntityRegexes> = OnceLock::new();
    RE.get_or_init(|| EntityRegexes {
        acct_candidate: Regex::new(r"\b(\d[\d\s\-]{7,19}\d)\b").unwrap(),
        id_mobile: Regex::new(r"\b((?:\+?62[\s\-]?|0)8[\d\s\-]{8,13})\b").unwrap(),
        crypto_evm: Regex::new(r"\b(0x[a-fA-F0-9]{40})\b").unwrap(),
        crypto_tron: Regex::new(r"\b(T[1-9A-HJ-NP-Za-km-z]{33})\b").unwrap(),
        crypto_btc_bech32: Regex::new(r"(?i)\b(bc1[ac-hj-np-z02-9]{25,60})\b").unwrap(),
        crypto_btc_legacy: Regex::new(r"\b([13][1-9A-HJ-NP-Za-km-z]{25,34})\b").unwrap(),
        wa_link: Regex::new(r"(?i)(?:wa\.me/|api\.whatsapp\.com/send\?phone=)(\+?\d{9,15})").unwrap(),
        tel_link: Regex::new(r"(?i)tel:(\+?\d[\d\-\s]{7,16})").unwrap(),
        tg_link: Regex::new(r"(?i)(?:t\.me|telegram\.me)/(?:s/)?([a-zA-Z0-9_]{4,32})").unwrap(),
        analytics_ga4: Regex::new(r"\b(G-[A-Z0-9]{8,12})\b").unwrap(),
        analytics_ua: Regex::new(r"\b(UA-\d{4,10}-\d{1,4})\b").unwrap(),
        analytics_gtm: Regex::new(r"\b(GTM-[A-Z0-9]{5,10})\b").unwrap(),
        analytics_adsense: Regex::new(r"\b(ca-pub-\d{10,20})\b").unwrap(),
        fb_pixel: Regex::new(r#"fbq\(\s*['"]init['"]\s*,\s*['"](\d{12,18})['"]"#).unwrap(),
        qris_nmid: Regex::new(r"\b(ID\d{12,18})\b").unwrap(),
        email: Regex::new(r"(?i)\b([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,10})\b").unwrap(),
    })
}

const CRYPTO_GENERAL_CUES: &[&str] = &[
    "crypto",
    "kripto",
    "wallet",
    "dompet kripto",
    "usdt",
    "tether",
    "btc",
    "bitcoin",
    "eth",
    "ethereum",
    "erc20",
    "erc-20",
    "bep20",
    "bep-20",
    "trc20",
    "trc-20",
    "tron",
    "trx",
    "bsc",
    "binance",
    "indodax",
    "tokocrypto",
    "deposit",
    "withdraw",
];

fn has_any_word(window: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| contains_word(window, n))
}

fn infer_evm_provider(window: &str) -> String {
    if contains_word(window, "bep20") || contains_word(window, "bep-20") || contains_word(window, "bsc") {
        return "BSC".into();
    }
    if contains_word(window, "polygon") || contains_word(window, "matic") {
        return "POLYGON".into();
    }
    if contains_word(window, "erc20")
        || contains_word(window, "erc-20")
        || contains_word(window, "eth")
        || contains_word(window, "ethereum")
    {
        return "ETH".into();
    }
    if contains_word(window, "usdt") || contains_word(window, "tether") {
        return "USDT-ERC20".into();
    }
    "ETH".into()
}

/// Deterministic extraction of public payment, contact, and tracking entities per §F4.
pub fn extract_entities(
    text: &str,
    raw_html: &str,
    banks_cfg: &BanksConfig,
) -> (Vec<ExtractedEntity>, bool) {
    let re = regexes();
    let mut results = Vec::new();
    let mut dedup: HashSet<(EntityKind, String, String)> = HashSet::new();

    let mut push_entity = |kind: EntityKind, provider: String, value: String, excerpt: Option<String>| {
        if value.is_empty() {
            return;
        }
        let key = (kind, provider.clone(), value.clone());
        if dedup.insert(key) {
            results.push(ExtractedEntity {
                kind,
                provider,
                value,
                strength: kind.default_strength(),
                context_excerpt: excerpt,
            });
        }
    };

    let lower_text = text.to_lowercase();

    // 1. Bank accounts: 8-16 digits within +/- 60 chars of a bank alias (prefer nearest bank alias)
    let acct_spans: Vec<(usize, usize)> = re
        .acct_candidate
        .captures_iter(text)
        .filter_map(|c| c.get(1).map(|m| (m.start(), m.end())))
        .collect();
    for cap in re.acct_candidate.captures_iter(text) {
        let m = cap.get(1).unwrap();
        let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() < 8 || digits.len() > 16 {
            continue;
        }
        // Skip obvious Indonesian mobile numbers starting with 08 or 628 here (handled by ewallet/phone)
        if digits.starts_with("08") || digits.starts_with("628") {
            continue;
        }

        let win_start = floor_char(&lower_text, m.start().saturating_sub(60));
        let win_end = ceil_char(&lower_text, (m.end() + 60).min(lower_text.len()));
        let window = &lower_text[win_start..win_end];
        let orig_window = &text[floor_char(text, m.start().saturating_sub(60))..ceil_char(text, (m.end() + 60).min(text.len()))];
        let target_rel = (m.start() - win_start, m.end() - win_start);
        let other_accts: Vec<(usize, usize)> = acct_spans
            .iter()
            .filter(|&&(s, e)| !(s == m.start() && e == m.end()) && e > win_start && s < win_end)
            .map(|&(s, e)| (s.saturating_sub(win_start), (e - win_start).min(window.len())))
            .collect();

        let mut matched_banks: Vec<((u8, usize), &BankSpec)> = Vec::new();
        for bank in &banks_cfg.banks {
            if digits.len() < bank.min_digits || digits.len() > bank.max_digits {
                continue;
            }
            if let Some(rank) = best_alias_rank(window, &bank.aliases, target_rel, &other_accts) {
                matched_banks.push((rank, bank));
            }
        }
        for bank in filter_nearest_providers(matched_banks) {
            push_entity(
                EntityKind::BankAccount,
                bank.provider.clone(),
                digits.clone(),
                Some(truncate_chars(orig_window.trim(), 200)),
            );
        }
    }

    // 2. E-wallets: DANA/OVO/GoPay/LinkAja/ShopeePay + 08/628 number (10-13 digits) -> +62
    let mobile_spans: Vec<(usize, usize)> = re
        .id_mobile
        .captures_iter(text)
        .filter_map(|c| c.get(1).map(|m| (m.start(), m.end())))
        .collect();
    for cap in re.id_mobile.captures_iter(text) {
        let m = cap.get(1).unwrap();
        let Some(norm_phone) = normalize_id_phone(m.as_str()) else {
            continue;
        };
        let win_start = floor_char(&lower_text, m.start().saturating_sub(60));
        let win_end = ceil_char(&lower_text, (m.end() + 60).min(lower_text.len()));
        let window = &lower_text[win_start..win_end];
        let orig_window = &text[floor_char(text, m.start().saturating_sub(60))..ceil_char(text, (m.end() + 60).min(text.len()))];
        let target_rel = (m.start() - win_start, m.end() - win_start);
        let other_mobiles: Vec<(usize, usize)> = mobile_spans
            .iter()
            .filter(|&&(s, e)| !(s == m.start() && e == m.end()) && e > win_start && s < win_end)
            .map(|&(s, e)| (s.saturating_sub(win_start), (e - win_start).min(window.len())))
            .collect();

        let mut matched_ew: Vec<((u8, usize), &EwalletSpec)> = Vec::new();
        for ew in &banks_cfg.ewallets {
            if let Some(rank) = best_alias_rank(window, &ew.aliases, target_rel, &other_mobiles) {
                matched_ew.push((rank, ew));
            }
        }
        for ew in filter_nearest_providers(matched_ew) {
            push_entity(
                EntityKind::Ewallet,
                ew.provider.clone(),
                norm_phone.clone(),
                Some(truncate_chars(orig_window.trim(), 200)),
            );
        }
    }

    // 2b. Crypto wallets (EVM 0x..., TRON/USDT-TRC20 T..., BTC bc1.../legacy) with crypto context
    for cap in re.crypto_evm.captures_iter(text) {
        let m = cap.get(1).unwrap();
        let win_start = floor_char(&lower_text, m.start().saturating_sub(80));
        let win_end = ceil_char(&lower_text, (m.end() + 80).min(lower_text.len()));
        let window = &lower_text[win_start..win_end];
        if has_any_word(window, CRYPTO_GENERAL_CUES) {
            let orig_window = &text[floor_char(text, m.start().saturating_sub(60))..ceil_char(text, (m.end() + 60).min(text.len()))];
            push_entity(
                EntityKind::CryptoAddress,
                infer_evm_provider(window),
                m.as_str().to_ascii_lowercase(),
                Some(truncate_chars(orig_window.trim(), 200)),
            );
        }
    }
    for cap in re.crypto_tron.captures_iter(text) {
        let m = cap.get(1).unwrap();
        let win_start = floor_char(&lower_text, m.start().saturating_sub(80));
        let win_end = ceil_char(&lower_text, (m.end() + 80).min(lower_text.len()));
        let window = &lower_text[win_start..win_end];
        if has_any_word(window, &["trc20", "trc-20", "tron", "trx", "usdt", "tether", "crypto", "kripto", "wallet"]) {
            let orig_window = &text[floor_char(text, m.start().saturating_sub(60))..ceil_char(text, (m.end() + 60).min(text.len()))];
            let provider = if contains_word(window, "usdt") || contains_word(window, "trc20") || contains_word(window, "trc-20") {
                "USDT-TRC20"
            } else {
                "TRON"
            };
            push_entity(
                EntityKind::CryptoAddress,
                provider.into(),
                m.as_str().to_string(),
                Some(truncate_chars(orig_window.trim(), 200)),
            );
        }
    }
    for cap in re.crypto_btc_bech32.captures_iter(text) {
        let m = cap.get(1).unwrap();
        let win_start = floor_char(&lower_text, m.start().saturating_sub(80));
        let win_end = ceil_char(&lower_text, (m.end() + 80).min(lower_text.len()));
        let window = &lower_text[win_start..win_end];
        if has_any_word(window, CRYPTO_GENERAL_CUES) {
            let orig_window = &text[floor_char(text, m.start().saturating_sub(60))..ceil_char(text, (m.end() + 60).min(text.len()))];
            push_entity(
                EntityKind::CryptoAddress,
                "BTC".into(),
                m.as_str().to_ascii_lowercase(),
                Some(truncate_chars(orig_window.trim(), 200)),
            );
        }
    }
    for cap in re.crypto_btc_legacy.captures_iter(text) {
        let m = cap.get(1).unwrap();
        let win_start = floor_char(&lower_text, m.start().saturating_sub(80));
        let win_end = ceil_char(&lower_text, (m.end() + 80).min(lower_text.len()));
        let window = &lower_text[win_start..win_end];
        if has_any_word(window, &["btc", "bitcoin", "crypto", "kripto", "wallet"]) {
            let orig_window = &text[floor_char(text, m.start().saturating_sub(60))..ceil_char(text, (m.end() + 60).min(text.len()))];
            push_entity(
                EntityKind::CryptoAddress,
                "BTC".into(),
                m.as_str().to_string(),
                Some(truncate_chars(orig_window.trim(), 200)),
            );
        }
    }

    // 3. WhatsApp links (`wa.me/`, `api.whatsapp.com/send?phone=`)
    for cap in re.wa_link.captures_iter(raw_html) {
        let raw_num = cap.get(1).unwrap().as_str();
        if let Some(norm) = normalize_e164(raw_num) {
            push_entity(
                EntityKind::Whatsapp,
                "WHATSAPP".into(),
                norm,
                Some(truncate_chars(cap.get(0).unwrap().as_str(), 120)),
            );
        }
    }

    // 4. tel: links
    for cap in re.tel_link.captures_iter(raw_html) {
        let raw_num = cap.get(1).unwrap().as_str();
        if let Some(norm) = normalize_e164(raw_num) {
            push_entity(
                EntityKind::Phone,
                String::new(),
                norm,
                Some(truncate_chars(cap.get(0).unwrap().as_str(), 120)),
            );
        }
    }

    // 5. Telegram handles
    for cap in re.tg_link.captures_iter(raw_html) {
        let handle = cap.get(1).unwrap().as_str().to_ascii_lowercase();
        if !matches!(handle.as_str(), "share" | "joinchat" | "addstickers" | "proxy" | "socks") {
            push_entity(
                EntityKind::Telegram,
                "TELEGRAM".into(),
                handle,
                Some(truncate_chars(cap.get(0).unwrap().as_str(), 120)),
            );
        }
    }

    // 6. Analytics & Pixel IDs (scan raw HTML so inline scripts are included)
    for cap in re.analytics_ga4.captures_iter(raw_html) {
        push_entity(EntityKind::AnalyticsId, "GA4".into(), cap[1].to_string(), None);
    }
    for cap in re.analytics_ua.captures_iter(raw_html) {
        push_entity(EntityKind::AnalyticsId, "UA".into(), cap[1].to_string(), None);
    }
    for cap in re.analytics_gtm.captures_iter(raw_html) {
        push_entity(EntityKind::AnalyticsId, "GTM".into(), cap[1].to_string(), None);
    }
    for cap in re.analytics_adsense.captures_iter(raw_html) {
        push_entity(EntityKind::AnalyticsId, "ADSENSE".into(), cap[1].to_string(), None);
    }
    for cap in re.fb_pixel.captures_iter(raw_html) {
        push_entity(EntityKind::AnalyticsId, "META_PIXEL".into(), cap[1].to_string(), None);
    }

    // 6b. QRIS NMID (e.g., ID2024339812001)
    let mentions_qris = lower_text.contains("qris")
        || lower_text.contains("nmid")
        || raw_html.to_lowercase().contains("qris");
    if mentions_qris {
        for cap in re.qris_nmid.captures_iter(text) {
            push_entity(EntityKind::Qris, "QRIS".into(), cap[1].to_string(), None);
        }
    }

    // 7. Public email
    for cap in re.email.captures_iter(text) {
        let email = cap[1].to_ascii_lowercase();
        if !email.ends_with(".png") && !email.ends_with(".jpg") {
            push_entity(EntityKind::Email, String::new(), email, None);
        }
    }

    (results, mentions_qris)
}

/// Deterministically validate an LLM-proposed payment mention before accepting it (FR-4.3).
pub fn validate_llm_payment_mention(
    mention: &LlmPaymentMention,
    page_text: &str,
    banks_cfg: &BanksConfig,
) -> Option<ExtractedEntity> {
    let digits: String = mention.value.chars().filter(|c| c.is_ascii_digit()).collect();
    let page_digits_present = |d: &str| {
        if d.len() < 8 {
            return false;
        }
        let compact_page: String = page_text.chars().filter(|c| c.is_ascii_digit()).collect();
        compact_page.contains(d)
    };

    match mention.kind.as_str() {
        "bank_account" => {
            if !page_digits_present(&digits) {
                return None;
            }
            let prov_low = mention.provider.to_lowercase();
            let bank = banks_cfg.banks.iter().find(|b| {
                b.provider.eq_ignore_ascii_case(&mention.provider)
                    || b.aliases.iter().any(|a| prov_low.contains(a))
            })?;
            if digits.len() >= bank.min_digits && digits.len() <= bank.max_digits {
                Some(ExtractedEntity {
                    kind: EntityKind::BankAccount,
                    provider: bank.provider.clone(),
                    value: digits,
                    strength: 2,
                    context_excerpt: None,
                })
            } else {
                None
            }
        }
        "ewallet" => {
            let norm = normalize_id_phone(&mention.value)?;
            let raw_no_plus = norm.trim_start_matches('+');
            let local_08 = format!("0{}", raw_no_plus.trim_start_matches("62"));
            if !page_digits_present(raw_no_plus) && !page_digits_present(&local_08) {
                return None;
            }
            let prov_low = mention.provider.to_lowercase();
            let ew = banks_cfg.ewallets.iter().find(|e| {
                e.provider.eq_ignore_ascii_case(&mention.provider)
                    || e.aliases.iter().any(|a| prov_low.contains(a))
            })?;
            Some(ExtractedEntity {
                kind: EntityKind::Ewallet,
                provider: ew.provider.clone(),
                value: norm,
                strength: 2,
                context_excerpt: None,
            })
        }
        "whatsapp" | "phone" => {
            let norm = normalize_e164(&mention.value)?;
            let tail = &norm[norm.len().saturating_sub(8)..];
            if !page_digits_present(tail) {
                return None;
            }
            let kind = if mention.kind == "whatsapp" {
                EntityKind::Whatsapp
            } else {
                EntityKind::Phone
            };
            Some(ExtractedEntity {
                kind,
                provider: if kind == EntityKind::Whatsapp {
                    "WHATSAPP".into()
                } else {
                    String::new()
                },
                value: norm,
                strength: 1,
                context_excerpt: None,
            })
        }
        "telegram" => {
            let handle = mention.value.trim_start_matches('@').to_ascii_lowercase();
            if handle.len() >= 4 && page_text.to_lowercase().contains(&handle) {
                Some(ExtractedEntity {
                    kind: EntityKind::Telegram,
                    provider: "TELEGRAM".into(),
                    value: handle,
                    strength: 1,
                    context_excerpt: None,
                })
            } else {
                None
            }
        }
        "crypto_address" => {
            let raw_val = mention.value.trim();
            let re = regexes();
            let (norm_val, default_prov, case_insensitive) = if re.crypto_evm.is_match(raw_val) && raw_val.len() == 42 {
                (raw_val.to_ascii_lowercase(), infer_evm_provider(&mention.provider.to_lowercase()), true)
            } else if re.crypto_btc_bech32.is_match(raw_val) && raw_val.to_ascii_lowercase().starts_with("bc1") {
                (raw_val.to_ascii_lowercase(), "BTC".into(), true)
            } else if (re.crypto_tron.is_match(raw_val) && raw_val.len() == 34)
                || (re.crypto_btc_legacy.is_match(raw_val) && (26..=35).contains(&raw_val.len()))
            {
                let prov = if raw_val.starts_with('T') { "USDT-TRC20" } else { "BTC" };
                (raw_val.to_string(), prov.into(), false)
            } else {
                return None;
            };
            let grounded = if case_insensitive {
                page_text.to_ascii_lowercase().contains(&norm_val)
            } else {
                page_text.contains(&norm_val)
            };
            if !grounded {
                return None;
            }
            let prov = if mention.provider.trim().is_empty() {
                default_prov
            } else {
                mention.provider.trim().to_ascii_uppercase()
            };
            Some(ExtractedEntity {
                kind: EntityKind::CryptoAddress,
                provider: prov,
                value: norm_val,
                strength: 2,
                context_excerpt: None,
            })
        }
        _ => None,
    }
}

pub fn normalize_id_phone(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.starts_with("08") && (10..=13).contains(&digits.len()) {
        Some(format!("+62{}", &digits[1..]))
    } else if digits.starts_with("628") && (11..=14).contains(&digits.len()) {
        Some(format!("+{digits}"))
    } else {
        None
    }
}

pub fn normalize_e164(raw: &str) -> Option<String> {
    if let Some(id_num) = normalize_id_phone(raw) {
        return Some(id_num);
    }
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if (9..=15).contains(&digits.len()) {
        if digits.starts_with('0') {
            Some(format!("+62{}", &digits[1..]))
        } else {
            Some(format!("+{digits}"))
        }
    } else {
        None
    }
}

fn span_distance(a: (usize, usize), b: (usize, usize)) -> usize {
    if a.1 <= b.0 {
        b.0 - a.1
    } else if b.1 <= a.0 {
        a.0 - b.1
    } else {
        0
    }
}

/// Rank `(side_priority, char_distance)` for matching a provider alias to `target_rel` inside `window`.
/// `side_priority = 0` when the alias precedes the number (`DANA 0812...`), `1` when it follows (`0812... (DANA)`).
fn best_alias_rank(
    window: &str,
    aliases: &[String],
    target_rel: (usize, usize),
    other_spans: &[(usize, usize)],
) -> Option<(u8, usize)> {
    let mut best: Option<(u8, usize)> = None;
    for alias in aliases {
        for (pos, _) in window.match_indices(alias.as_str()) {
            let end = pos + alias.len();
            if !is_word_boundary(window, pos, end) {
                continue;
            }
            let alias_span = (pos, end);
            let dist = span_distance(alias_span, target_rel);
            let blocked_by_other = other_spans.iter().any(|&other| {
                let between = (end <= other.0 && other.1 <= target_rel.0)
                    || (target_rel.1 <= other.0 && other.1 <= pos);
                let closer_to_other = span_distance(alias_span, other) < dist;
                between || closer_to_other
            });
            if blocked_by_other {
                continue;
            }
            let side = if end <= target_rel.0 { 0u8 } else { 1u8 };
            let candidate = (side, dist);
            if best.map_or(true, |b| candidate < b) {
                best = Some(candidate);
            }
        }
    }
    best
}

fn filter_nearest_providers<T>(mut matched: Vec<((u8, usize), T)>) -> Vec<T> {
    matched.sort_by_key(|(rank, _)| *rank);
    let Some(&((best_side, best_dist), _)) = matched.first() else {
        return Vec::new();
    };
    matched
        .into_iter()
        .filter(|((side, dist), _)| *side == best_side && *dist <= best_dist + 20)
        .map(|(_, item)| item)
        .collect()
}

fn is_word_boundary(haystack: &str, start: usize, end: usize) -> bool {
    let before_ok = start == 0
        || !haystack[..start]
            .chars()
            .next_back()
            .map(|c| c.is_alphanumeric())
            .unwrap_or(false);
    let after_ok = end == haystack.len()
        || !haystack[end..]
            .chars()
            .next()
            .map(|c| c.is_alphanumeric())
            .unwrap_or(false);
    before_ok && after_ok
}

pub(crate) fn contains_word(haystack: &str, needle: &str) -> bool {
    haystack
        .match_indices(needle)
        .any(|(pos, _)| is_word_boundary(haystack, pos, pos + needle.len()))
}

fn floor_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_bank_ewallet_whatsapp_telegram_analytics() {
        let cfg = BanksConfig::builtin_default();
        let text = "Silakan deposit ke rekening BCA 1234-5678-90 a.n. Admin atau DANA 0812-3456-7890. Hubungi CS.";
        let html = r#"<html><head><script>gtag('config','G-AB12CD34EF');</script></head>
            <body><a href="https://wa.me/6281399887766">WA</a><a href="https://t.me/cs_slot88">TG</a></body></html>"#;

        let (ents, _) = extract_entities(text, html, &cfg);
        assert!(ents.iter().any(|e| e.kind == EntityKind::BankAccount && e.provider == "BCA" && e.value == "1234567890"));
        assert!(ents.iter().any(|e| e.kind == EntityKind::Ewallet && e.provider == "DANA" && e.value == "+6281234567890"));
        assert!(ents.iter().any(|e| e.kind == EntityKind::Whatsapp && e.value == "+6281399887766"));
        assert!(ents.iter().any(|e| e.kind == EntityKind::Telegram && e.value == "cs_slot88"));
        assert!(ents.iter().any(|e| e.kind == EntityKind::AnalyticsId && e.value == "G-AB12CD34EF"));
    }

    #[test]
    fn handles_spaced_plus62_and_avoids_ewallet_cross_match() {
        let cfg = BanksConfig::builtin_default();
        let text = "Deposit via DANA +62 812-1111-2222 atau OVO 0857-3333-4444. Bisa juga GoPay/LinkAja: 0813-9999-0000.";
        let (ents, _) = extract_entities(text, "", &cfg);
        assert!(ents.iter().any(|e| e.kind == EntityKind::Ewallet && e.provider == "DANA" && e.value == "+6281211112222"));
        assert!(!ents.iter().any(|e| e.kind == EntityKind::Ewallet && e.provider == "OVO" && e.value == "+6281211112222"));
        assert!(ents.iter().any(|e| e.kind == EntityKind::Ewallet && e.provider == "OVO" && e.value == "+6285733334444"));
        assert!(!ents.iter().any(|e| e.kind == EntityKind::Ewallet && e.provider == "DANA" && e.value == "+6285733334444"));
        assert!(ents.iter().any(|e| e.kind == EntityKind::Ewallet && e.provider == "GOPAY" && e.value == "+6281399990000"));
        assert!(ents.iter().any(|e| e.kind == EntityKind::Ewallet && e.provider == "LINKAJA" && e.value == "+6281399990000"));
    }

    #[test]
    fn extracts_and_validates_crypto_wallets_with_context() {
        let cfg = BanksConfig::builtin_default();
        let text = "Deposit crypto USDT TRC20 wallet: TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE atau ERC20 0x742d35Cc6634C0532925a3b844Bc454e4438f44e dan BTC bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.";
        let (ents, _) = extract_entities(text, "", &cfg);
        assert!(ents.iter().any(|e| e.kind == EntityKind::CryptoAddress && e.provider == "USDT-TRC20" && e.value == "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE" && e.strength == 2));
        assert!(ents.iter().any(|e| e.kind == EntityKind::CryptoAddress && e.provider == "ETH" && e.value == "0x742d35cc6634c0532925a3b844bc454e4438f44e"));
        assert!(ents.iter().any(|e| e.kind == EntityKind::CryptoAddress && e.provider == "BTC" && e.value == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));

        let (no_crypto, _) = extract_entities("Commit hash 0x1234567890abcdef1234567890abcdef12345678 merged into main.", "", &cfg);
        assert!(no_crypto.is_empty());

        let llm_ok = validate_llm_payment_mention(
            &LlmPaymentMention {
                kind: "crypto_address".into(),
                provider: "USDT-TRC20".into(),
                value: "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE".into(),
            },
            text,
            &cfg,
        );
        assert!(matches!(llm_ok, Some(e) if e.kind == EntityKind::CryptoAddress && e.strength == 2));
    }
}
