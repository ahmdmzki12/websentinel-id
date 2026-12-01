use crate::html::ParsedHtml;
use crate::lexicon::LexiconEngine;
use crate::normalize_text::{extract_excerpt_distinct, truncate_chars};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;
use websentinel_core::{ExtractedEntity, Reason, ThreatCategory};

const HIGH_RISK_TLDS: &[&str] = &[".xyz", ".site", ".online", ".top", ".click", ".vip"];

const GAME_PROVIDERS: &[&str] = &[
    "pragmatic play",
    "pg soft",
    "habanero",
    "spadegaming",
    "joker gaming",
    "microgaming",
    "cq9",
    "jili",
    "nolimit city",
    "hacksaw gaming",
    "relax gaming",
    "spribe",
    "evoplay",
    "playtech",
];

const NEWS_EDU_CUES: &[&str] = &[
    "bahaya judi online",
    "komdigi blokir",
    "kominfo blokir",
    "edukasi anti judi",
    "berantas judi online",
    "polri tangkap",
    "dampak negatif judi",
    "aduankonten.id",
    "berita terkini",
    "jurnalisme",
];

const PHISHING_URGENCY_CUES: &[&str] = &[
    "verifikasi akun",
    "akun anda diblokir",
    "konfirmasi segera",
    "klaim hadiah",
    "selamat anda menang",
    "paket tertahan",
    "cek resi",
    "e-tilang",
];

const SCAM_CUES: &[&str] = &[
    "investasi profit harian",
    "robot trading",
    "lowongan kerja tanpa modal",
    "tugas like",
    "pinjaman cepat tanpa bi checking",
];

#[derive(Debug, Clone, Deserialize)]
pub struct BrandsConfig {
    pub brands: Vec<BrandSpec>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrandSpec {
    pub name: String,
    pub tokens: Vec<String>,
    pub official_domains: Vec<String>,
}

impl BrandsConfig {
    pub fn from_yaml_file(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&raw)?)
    }

    pub fn builtin_default() -> Self {
        Self {
            brands: vec![
                BrandSpec {
                    name: "BCA".into(),
                    tokens: vec!["bca".into(), "klikbca".into(), "mybca".into()],
                    official_domains: vec!["bca.co.id".into(), "klikbca.com".into()],
                },
                BrandSpec {
                    name: "BRI".into(),
                    tokens: vec!["bri".into(), "brimo".into(), "bank rakyat indonesia".into()],
                    official_domains: vec!["bri.co.id".into()],
                },
                BrandSpec {
                    name: "DANA".into(),
                    tokens: vec!["dana kaget".into(), "dompet digital dana".into()],
                    official_domains: vec!["dana.id".into()],
                },
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub struct HeuristicContext<'a> {
    pub site_key: &'a str,
    pub host_ascii: &'a str,
    pub idn_mixed_script: bool,
    pub domain_age_days: Option<i64>,
    pub parsed: &'a ParsedHtml,
    pub entities: &'a [ExtractedEntity],
    pub mentions_qris: bool,
    pub allowlisted: bool,
}

#[derive(Debug, Clone)]
pub struct HeuristicResult {
    pub score: u8,
    pub category: ThreatCategory,
    pub reasons: Vec<Reason>,
}

/// Compute heuristic score H (0..=100) and explainable reasons per PRD Appendix A.2 & A.3.
pub fn score_heuristics(
    ctx: &HeuristicContext<'_>,
    lexicon: &LexiconEngine,
    brands_cfg: &BrandsConfig,
) -> HeuristicResult {
    if ctx.allowlisted {
        return HeuristicResult {
            score: 0,
            category: ThreatCategory::Benign,
            reasons: vec![Reason::new(
                "N3:allowlist",
                format!("Domain {} terdaftar pada allowlist resmi.", ctx.site_key),
                "heuristic",
                0,
            )],
        };
    }

    let combined = format!(
        "{} {} {}",
        ctx.parsed.title, ctx.parsed.meta_description, ctx.parsed.text_content
    );
    let lower_combined = combined.to_lowercase();
    let mut used_offsets: Vec<usize> = Vec::new();

    let mut gambling_score: i32 = 0;
    let mut phishing_score: i32 = 0;
    let mut scam_score: i32 = 0;
    let mut reasons = Vec::new();

    // J1: Lexicon matching with FR-4.9 Tier 3 gating
    let hits = lexicon.match_content(&combined);
    let t1_gamble: Vec<_> = hits
        .iter()
        .filter(|h| h.category == ThreatCategory::OnlineGambling && h.tier == 1)
        .collect();
    let t2_gamble: Vec<_> = hits
        .iter()
        .filter(|h| h.category == ThreatCategory::OnlineGambling && h.tier == 2)
        .collect();
    let t3_gamble: Vec<_> = hits
        .iter()
        .filter(|h| h.category == ThreatCategory::OnlineGambling && h.tier == 3)
        .collect();

    let t1_weight = ((t1_gamble.len() as i32) * 8).min(32);
    let t2_weight = ((t2_gamble.len() as i32) * 5).min(20);
    let has_payment_entity = ctx.entities.iter().any(|e| e.kind.is_payment());
    let has_payment_or_form =
        has_payment_entity || (ctx.parsed.has_login_register_form && ctx.parsed.has_deposit_withdraw_cue);

    // FR-4.9: Tier 3 is ONLY counted if >= 1 Tier 1/2 hit OR payment form/entity is present
    let t3_weight = if !t1_gamble.is_empty() || !t2_gamble.is_empty() || has_payment_or_form {
        (t3_gamble.len() as i32).min(4)
    } else {
        0
    };

    if t1_weight > 0 {
        gambling_score += t1_weight;
        let sample_terms: Vec<&str> = t1_gamble.iter().take(5).map(|h| h.term.as_str()).collect();
        reasons.push(Reason::new(
            format!("J1:lexicon_tier1 ({})", sample_terms.join(", ")),
            extract_excerpt_distinct(&combined, sample_terms[0], &mut used_offsets),
            "heuristic",
            t1_weight,
        ));
    }
    if t2_weight > 0 {
        gambling_score += t2_weight;
        let sample_terms: Vec<&str> = t2_gamble.iter().take(5).map(|h| h.term.as_str()).collect();
        reasons.push(Reason::new(
            format!("J1:lexicon_tier2 ({})", sample_terms.join(", ")),
            extract_excerpt_distinct(&combined, sample_terms[0], &mut used_offsets),
            "heuristic",
            t2_weight,
        ));
    }
    if t3_weight > 0 {
        gambling_score += t3_weight;
        let sample_terms: Vec<&str> = t3_gamble.iter().take(4).map(|h| h.term.as_str()).collect();
        reasons.push(Reason::new(
            format!("J1:lexicon_tier3 ({})", sample_terms.join(", ")),
            extract_excerpt_distinct(&combined, sample_terms[0], &mut used_offsets),
            "heuristic",
            t3_weight,
        ));
    }

    // J2: Login/daftar form AND deposit/withdraw cue
    if ctx.parsed.has_login_register_form && ctx.parsed.has_deposit_withdraw_cue {
        gambling_score += 15;
        reasons.push(Reason::new(
            "J2:login_and_deposit_form",
            extract_excerpt_distinct(&combined, "deposit", &mut used_offsets),
            "heuristic",
            15,
        ));
    }

    // J3: Validated payment identifier with deposit/rekening/transfer context (+20) and QRIS (+5)
    let has_payment_context = lower_combined.contains("deposit")
        || lower_combined.contains("rekening")
        || lower_combined.contains("transfer")
        || lower_combined.contains("depo");
    if has_payment_entity && has_payment_context {
        gambling_score += 20;
        let pay = ctx.entities.iter().find(|e| e.kind.is_payment()).unwrap();
        reasons.push(Reason::new(
            format!("J3:payment_identifier ({} {})", pay.provider, pay.value),
            pay.context_excerpt
                .clone()
                .unwrap_or_else(|| format!("{} {}", pay.provider, pay.value)),
            "heuristic",
            20,
        ));
    }
    if ctx.mentions_qris && (!t1_gamble.is_empty() || !t2_gamble.is_empty() || has_payment_context) {
        gambling_score += 5;
        reasons.push(Reason::new(
            "J3:qris_mention",
            extract_excerpt_distinct(&combined, "qris", &mut used_offsets),
            "heuristic",
            5,
        ));
    }

    // J4: >= 2 distinct game providers
    let providers_found: Vec<&str> = GAME_PROVIDERS
        .iter()
        .copied()
        .filter(|p| lower_combined.contains(p))
        .collect();
    if providers_found.len() >= 2 {
        gambling_score += 10;
        reasons.push(Reason::new(
            format!("J4:game_providers ({})", providers_found.join(", ")),
            extract_excerpt_distinct(&combined, providers_found[0], &mut used_offsets),
            "heuristic",
            10,
        ));
    }

    // J5: Host term match
    if let Some(host_hit) = lexicon.match_host(ctx.host_ascii) {
        gambling_score += 10;
        reasons.push(Reason::new(
            format!("J5:host_pattern ({host_hit})"),
            format!("Hostname {} cocok dengan pola '{}'.", ctx.host_ascii, host_hit),
            "heuristic",
            10,
        ));
    }

    // J6: Domain age < 30 days
    if let Some(age) = ctx.domain_age_days {
        if age < 30 {
            gambling_score += 10;
            reasons.push(Reason::new(
                format!("J6:young_domain ({age} hari)"),
                format!("Domain terdaftar baru ({age} hari)."),
                "heuristic",
                10,
            ));
        }
    }

    // J7: High-risk TLD
    if HIGH_RISK_TLDS.iter().any(|tld| ctx.site_key.ends_with(tld)) {
        gambling_score += 5;
        reasons.push(Reason::new(
            "J7:high_risk_tld",
            format!("Domain {} menggunakan TLD berisiko tinggi.", ctx.site_key),
            "heuristic",
            5,
        ));
    }

    // J8: >= 3 outbound links to sister domains or "link alternatif"
    if ctx.parsed.outbound_hosts.len() >= 3 && lower_combined.contains("link alternatif") {
        gambling_score += 10;
        reasons.push(Reason::new(
            "J8:outbound_link_alternatif",
            extract_excerpt_distinct(&combined, "link alternatif", &mut used_offsets),
            "heuristic",
            10,
        ));
    }

    // J9: Title/meta contains Tier 1/2 terms
    let title_meta = format!("{} {}", ctx.parsed.title, ctx.parsed.meta_description);
    let tm_hits = lexicon.match_content(&title_meta);
    if let Some(tm_hit) = tm_hits
        .iter()
        .find(|h| h.category == ThreatCategory::OnlineGambling && h.tier <= 2)
    {
        gambling_score += 10;
        let mut r = Reason::new(
            format!("J9:title_meta_term ({})", tm_hit.term),
            truncate_chars(title_meta.trim(), 200),
            "heuristic",
            10,
        );
        r.dom_selector = Some(if !ctx.parsed.title.is_empty() {
            "title".into()
        } else {
            "meta[content]".into()
        });
        reasons.push(r);
    }

    // Structural DOM CTA targets evidence (Login / Daftar / Link Alternatif / WA / APK)
    let action_ctas: Vec<_> = ctx
        .parsed
        .cta_links
        .iter()
        .filter(|c| c.category_hint != "Tautan Eksternal")
        .take(3)
        .collect();
    if !action_ctas.is_empty() && gambling_score > 0 {
        let preview = action_ctas
            .iter()
            .map(|c| format!("[{}] -> {}", c.anchor_text, c.href))
            .collect::<Vec<_>>()
            .join(" ; ");
        let mut r = Reason::new(
            format!("DOM:cta_targets ({} tombol/tautan)", action_ctas.len()),
            truncate_chars(&preview, 200),
            "heuristic",
            0,
        );
        r.line_number = action_ctas[0].line_number;
        r.dom_selector = Some("a[href]".into());
        r.verified_in_snapshot = action_ctas[0].line_number.is_some();
        reasons.push(r);
    }

    // ----- Phishing & Scam (Appendix A.3) -----
    let mut matched_brand: Option<&BrandSpec> = None;
    for brand in &brands_cfg.brands {
        let is_official = brand.official_domains.iter().any(|d| {
            ctx.site_key == *d || ctx.site_key.ends_with(&format!(".{d}"))
        });
        if is_official {
            continue;
        }
        let brand_in_page = brand.tokens.iter().any(|t| lower_combined.contains(t));
        if brand_in_page {
            matched_brand = Some(brand);
            break;
        }
    }

    // P1: password input + brand token on unofficial site_key
    if ctx.parsed.has_password_input {
        if let Some(brand) = matched_brand {
            phishing_score += 40;
            reasons.push(Reason::new(
                format!("P1:password_with_brand_impersonation ({})", brand.name),
                extract_excerpt_distinct(&combined, &brand.tokens[0], &mut used_offsets),
                "heuristic",
                40,
            ));
        }
    }

    // P2: form action points to external site_key
    if !ctx.parsed.external_form_targets.is_empty() && ctx.parsed.has_password_input {
        phishing_score += 20;
        reasons.push(Reason::new(
            "P2:external_form_action",
            format!(
                "Form mengirimkan data ke domain berbeda: {}.",
                ctx.parsed.external_form_targets[0]
            ),
            "heuristic",
            20,
        ));
    }

    // P3: Brand lookalike (Levenshtein <= 2, homoglyph, brand in subdomain)
    for brand in &brands_cfg.brands {
        let is_official = brand.official_domains.iter().any(|d| {
            ctx.site_key == *d || ctx.site_key.ends_with(&format!(".{d}"))
        });
        if is_official {
            continue;
        }
        let host_label = ctx.site_key.split('.').next().unwrap_or("");
        let sub_contains_brand = ctx.host_ascii.split('.').any(|lbl| {
            brand
                .tokens
                .iter()
                .any(|t| t.len() >= 3 && !t.contains(' ') && lbl.contains(t))
        });
        let close_domain = brand.official_domains.iter().any(|od| {
            let od_label = od.split('.').next().unwrap_or("");
            od_label.len() >= 3 && levenshtein(host_label, od_label) <= 2 && host_label != od_label
        });
        if sub_contains_brand || close_domain || ctx.idn_mixed_script {
            phishing_score += 25;
            reasons.push(Reason::new(
                format!("P3:brand_lookalike_or_homograph ({})", brand.name),
                format!("Domain {} menyerupai merek resmi {}.", ctx.host_ascii, brand.name),
                "heuristic",
                25,
            ));
            break;
        }
    }

    // P4: Domain age < 14 days
    if let Some(age) = ctx.domain_age_days {
        if age < 14 && (phishing_score > 0 || matched_brand.is_some()) {
            phishing_score += 10;
            reasons.push(Reason::new(
                format!("P4:very_new_domain ({age} hari)"),
                format!("Umur domain sangat baru ({age} hari)."),
                "heuristic",
                10,
            ));
        }
    }

    // P5: Urgency / prize lexicon
    if let Some(cue) = PHISHING_URGENCY_CUES
        .iter()
        .copied()
        .find(|c| lower_combined.contains(c))
    {
        if matched_brand.is_some() || ctx.parsed.has_password_input || !ctx.parsed.apk_links.is_empty() {
            phishing_score += 10;
            reasons.push(Reason::new(
                format!("P5:urgency_lexicon ({cue})"),
                extract_excerpt_distinct(&combined, cue, &mut used_offsets),
                "heuristic",
                10,
            ));
        }
    }

    // S1: Scam / illegal investment / illegal lending lexicon + transfer/WA contact
    let has_wa_or_payment = ctx
        .entities
        .iter()
        .any(|e| e.kind.is_payment() || e.kind == websentinel_core::EntityKind::Whatsapp);
    if let Some(cue) = SCAM_CUES.iter().copied().find(|c| lower_combined.contains(c)) {
        let w = if has_wa_or_payment || lower_combined.contains("transfer") || lower_combined.contains("whatsapp") {
            30
        } else {
            15
        };
        scam_score += w;
        reasons.push(Reason::new(
            format!("S1:scam_lexicon ({cue})"),
            extract_excerpt_distinct(&combined, cue, &mut used_offsets),
            "heuristic",
            w,
        ));
        if has_payment_entity {
            scam_score += 20;
            reasons.push(Reason::new(
                "S1:payment_identifier_with_scam",
                extract_excerpt_distinct(&combined, "transfer", &mut used_offsets),
                "heuristic",
                20,
            ));
        }
        if let Some(age) = ctx.domain_age_days {
            if age < 30 {
                scam_score += 10;
            }
        }
        if HIGH_RISK_TLDS.iter().any(|tld| ctx.site_key.ends_with(tld)) {
            scam_score += 5;
        }
    }

    // S2: Off-store .apk download link (never downloaded)
    if !ctx.parsed.apk_links.is_empty() {
        let w = 15;
        phishing_score += w;
        scam_score += w;
        reasons.push(Reason::new(
            "S2:external_apk_link",
            truncate_chars(&format!("Tautan APK eksternal: {}", ctx.parsed.apk_links[0]), 200),
            "heuristic",
            w,
        ));
    }

    // ----- Negative dampening signals (N1, N2) -----
    let is_news_or_edu = NEWS_EDU_CUES.iter().any(|c| lower_combined.contains(c));
    if is_news_or_edu && !has_payment_or_form && !ctx.parsed.has_password_input {
        gambling_score -= 25;
        phishing_score -= 25;
        reasons.push(Reason::new(
            "N1:news_or_education_context",
            "Konten memuat konteks berita/edukasi tanpa form login/pembayaran.",
            "heuristic",
            -25,
        ));
    }

    if let Some(age) = ctx.domain_age_days {
        if age > 365 * 3 {
            gambling_score -= 10;
            phishing_score -= 10;
            scam_score -= 10;
            reasons.push(Reason::new(
                "N2:established_domain_age",
                format!("Umur domain lebih dari 3 tahun ({age} hari)."),
                "heuristic",
                -10,
            ));
        }
    }

    // Choose dominant category & clamp score to 0..=100
    let (raw_score, mut category) = if phishing_score >= gambling_score && phishing_score >= scam_score && phishing_score > 0 {
        (phishing_score, ThreatCategory::Phishing)
    } else if scam_score > gambling_score && scam_score > 0 {
        let cat = if lower_combined.contains("pinjaman cepat") {
            ThreatCategory::IllegalLending
        } else if lower_combined.contains("investasi") || lower_combined.contains("robot trading") {
            ThreatCategory::IllegalInvestment
        } else {
            ThreatCategory::OnlineScam
        };
        (scam_score, cat)
    } else if gambling_score > 0 {
        (gambling_score, ThreatCategory::OnlineGambling)
    } else {
        (0, ThreatCategory::Benign)
    };

    let clamped = raw_score.clamp(0, 100) as u8;
    if clamped < 15 {
        category = ThreatCategory::Benign;
    }

    // Deduplicate reasons by signal
    let mut seen_sig = HashSet::new();
    reasons.retain(|r| seen_sig.insert(r.signal.clone()));

    HeuristicResult {
        score: clamped,
        category,
        reasons,
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::{BanksConfig, extract_entities};
    use crate::html::parse_html;
    use crate::lexicon::LexiconTerm;
    use websentinel_core::LexiconMatch;

    fn test_lexicon() -> LexiconEngine {
        LexiconEngine::build(
            "v1".into(),
            vec![
                LexiconTerm { term: "slot gacor".into(), match_kind: LexiconMatch::Phrase, tier: 1, category: ThreatCategory::OnlineGambling, applies_to: vec!["content".into()] },
                LexiconTerm { term: "rtp live".into(), match_kind: LexiconMatch::Phrase, tier: 1, category: ThreatCategory::OnlineGambling, applies_to: vec!["content".into()] },
                LexiconTerm { term: "mahjong ways".into(), match_kind: LexiconMatch::Phrase, tier: 2, category: ThreatCategory::OnlineGambling, applies_to: vec!["content".into()] },
                LexiconTerm { term: "bandar".into(), match_kind: LexiconMatch::Token, tier: 3, category: ThreatCategory::OnlineGambling, applies_to: vec!["content".into()] },
                LexiconTerm { term: "slot".into(), match_kind: LexiconMatch::Token, tier: 3, category: ThreatCategory::OnlineGambling, applies_to: vec!["content".into()] },
                LexiconTerm { term: "toto".into(), match_kind: LexiconMatch::Token, tier: 3, category: ThreatCategory::OnlineGambling, applies_to: vec!["content".into()] },
            ],
        )
    }

    #[test]
    fn hard_negatives_stay_benign_due_to_tier3_gating_and_n1() {
        let lex = test_lexicon();
        let brands = BrandsConfig::builtin_default();
        let html = "<html><head><title>Bandar Udara Internasional & Jadwal Slot Parkir</title></head>
            <body><p>Berita terkini tentang bahaya judi online serta fasilitas sanitair TOTO di bandar udara Bandar Lampung.</p></body></html>";
        let parsed = parse_html(html, Some("https://portal-berita.co.id/artikel"), "portal-berita.co.id");
        let (ents, qris) = extract_entities(&parsed.text_content, html, &BanksConfig::builtin_default());
        let res = score_heuristics(
            &HeuristicContext {
                site_key: "portal-berita.co.id",
                host_ascii: "portal-berita.co.id",
                idn_mixed_script: false,
                domain_age_days: Some(2000),
                parsed: &parsed,
                entities: &ents,
                mentions_qris: qris,
                allowlisted: false,
            },
            &lex,
            &brands,
        );
        assert_eq!(res.score, 0);
        assert_eq!(res.category, ThreatCategory::Benign);
    }

    #[test]
    fn real_gambling_page_scores_high() {
        let lex = test_lexicon();
        let brands = BrandsConfig::builtin_default();
        let html = "<html><head><title>Daftar Slot Gacor Maxwin RTP Live</title></head>
            <body><form><input name='user'><input type='password'></form>
            <p>Main Mahjong Ways dari Pragmatic Play dan PG Soft. Deposit cepat via BCA 1234567890 atau QRIS, withdraw kilat.</p></body></html>";
        let parsed = parse_html(html, Some("https://slot88gacor.xyz/"), "slot88gacor.xyz");
        let (ents, qris) = extract_entities(&parsed.text_content, html, &BanksConfig::builtin_default());
        let res = score_heuristics(
            &HeuristicContext {
                site_key: "slot88gacor.xyz",
                host_ascii: "slot88gacor.xyz",
                idn_mixed_script: false,
                domain_age_days: Some(10),
                parsed: &parsed,
                entities: &ents,
                mentions_qris: qris,
                allowlisted: false,
            },
            &lex,
            &brands,
        );
        assert!(res.score >= 70, "expected high gambling score, got {}", res.score);
        assert_eq!(res.category, ThreatCategory::OnlineGambling);
    }
}
