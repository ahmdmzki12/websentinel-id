use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use websentinel_core::{
    DomainHackathonForensics, EntityKind, ExtractedEntity, PaymentInstrument,
};

struct HackathonRegexes {
    va_number: Regex,
    owner_name: Regex,
    min_amount: Regex,
    affiliate_param: Regex,
    play_store: Regex,
    apk_pkg: Regex,
    pagcor: Regex,
    rng_cert: Regex,
}

fn h_regexes() -> &'static HackathonRegexes {
    static RE: OnceLock<HackathonRegexes> = OnceLock::new();
    RE.get_or_init(|| HackathonRegexes {
        va_number: Regex::new(r"(?i)(?:va|virtual\s*account)\D{0,24}((?:3901|8808|70001|78001|80008|8200|1008|1111)\d{6,14})").unwrap(),
        owner_name: Regex::new(r"(?i)(?:a/n|atas\s*nama)\s*:?\s*([A-Za-z0-9 .,'\-]{3,60})").unwrap(),
        min_amount: Regex::new(r"(?i)(?:minimal|min\.?)\s*(?:deposit|depo|wd|withdraw)\s*:?\s*(rp\.?\s*[\d.,]+)").unwrap(),
        affiliate_param: Regex::new(r"(?i)[?&](ref|clickid|utm_source|aff_id|subid)=([A-Za-z0-9_\-\.]+)").unwrap(),
        play_store: Regex::new(r"(?i)https?://play\.google\.com/store/apps/details\?id=([a-zA-Z0-9_.]+)").unwrap(),
        apk_pkg: Regex::new(r"(?i)\b(com\.[a-z0-9_]+(?:\.[a-z0-9_]+)+)\b").unwrap(),
        pagcor: Regex::new(r"(?i)(?:berlisensi|lisensi|licensed\s+by)\s+(?:resmi\s+)?(pagcor|bmm|curacao|isle of man|mga)").unwrap(),
        rng_cert: Regex::new(r"(?i)(certified\s+rng|itech\s*labs|bmm\s*testlabs|gli\s*certified)").unwrap(),
    })
}

/// Extract Hackathon 303 forensic signals from combined HTML/text/headers/entities.
pub fn extract_hackathon_forensics(
    text: &str,
    raw_html: &str,
    response_headers: &HashMap<String, String>,
    redirect_chain: &[String],
    entities: &[ExtractedEntity],
    apk_links: &[String],
) -> DomainHackathonForensics {
    let re = h_regexes();
    let lower_text = text.to_ascii_lowercase();
    let lower_html = raw_html.to_ascii_lowercase();

    let mut out = DomainHackathonForensics::default();

    // CDN & Stack fingerprint
    if let Some(srv) = response_headers.get("server") {
        let s = srv.to_ascii_lowercase();
        if s.contains("cloudflare") || response_headers.contains_key("cf-ray") {
            out.cdn_provider = Some("Cloudflare".into());
        } else {
            out.stack_framework = Some(srv.clone());
        }
    } else if response_headers.contains_key("cf-ray") {
        out.cdn_provider = Some("Cloudflare".into());
    }
    if lower_html.contains("wp-content") || lower_html.contains("wp-includes") {
        out.stack_framework = Some("WordPress".into());
    } else if lower_html.contains("__next_data__") || lower_html.contains("_next/static") {
        out.stack_framework = Some("Next.js / React".into());
    } else if lower_html.contains("csrf-token") || lower_html.contains("laravel") {
        out.stack_framework = Some("Laravel".into());
    }

    // Gambling keywords, RTP providers, togel markets
    for kw in [
        "slot gacor",
        "bonus new member",
        "wd cepat",
        "deposit pulsa",
        "maxwin",
        "scatter",
        "rtp live",
        "judi online",
        "togel online",
    ] {
        if lower_text.contains(kw) {
            out.promotion_keywords.push(kw.to_string());
        }
    }
    for prov in [
        "pragmatic",
        "pg soft",
        "habanero",
        "joker123",
        "spadegaming",
        "microgaming",
        "slot88",
        "idn play",
    ] {
        if lower_text.contains(prov) {
            out.rtp_providers.push(prov.to_string());
        }
    }
    for mkt in ["singapore", "hongkong", "sydney", "macau", "cambodia", "taiwan"] {
        if lower_text.contains(mkt) && (lower_text.contains("togel") || lower_text.contains("pasaran")) {
            out.togel_markets.push(mkt.to_string());
        }
    }
    if lower_text.contains("live chat") || lower_text.contains("24 jam") {
        out.operating_hours = Some("Live chat 24 jam".into());
    }

    // Min deposit / withdraw
    for cap in re.min_amount.captures_iter(text) {
        let full = cap[0].to_ascii_lowercase();
        let val = cap[1].trim().to_string();
        if (full.contains("withdraw") || full.contains("wd")) && out.min_withdraw.is_none() {
            out.min_withdraw = Some(val);
        } else if out.min_deposit.is_none() {
            out.min_deposit = Some(val);
        }
    }

    // Payment instruments from deterministic entities + owner names + VA prefixes
    let first_owner = re
        .owner_name
        .captures(text)
        .map(|c| c[1].trim().to_string());

    for ent in entities {
        match ent.kind {
            EntityKind::BankAccount => {
                let owner = ent
                    .context_excerpt
                    .as_deref()
                    .and_then(|ex| re.owner_name.captures(ex).map(|c| c[1].trim().to_string()))
                    .or_else(|| first_owner.clone());
                out.payment_instruments.push(PaymentInstrument {
                    method: "Bank".into(),
                    provider: ent.provider.clone(),
                    detail: format!("{} {}", ent.provider, ent.value),
                    account_name: owner,
                    va_prefix: None,
                    payment_gateway: None,
                    min_deposit: out.min_deposit.clone(),
                    note: Some("Terpampang publik".into()),
                });
            }
            EntityKind::Ewallet => {
                out.payment_instruments.push(PaymentInstrument {
                    method: "E-wallet".into(),
                    provider: ent.provider.clone(),
                    detail: format!("{} {}", ent.provider, ent.value),
                    account_name: first_owner.clone(),
                    va_prefix: None,
                    payment_gateway: None,
                    min_deposit: out.min_deposit.clone(),
                    note: Some("Terpampang publik".into()),
                });
            }
            EntityKind::Qris => {
                out.payment_instruments.push(PaymentInstrument {
                    method: "QRIS".into(),
                    provider: "QRIS".into(),
                    detail: format!("NMID {}", ent.value),
                    account_name: first_owner.clone(),
                    va_prefix: None,
                    payment_gateway: None,
                    min_deposit: out.min_deposit.clone(),
                    note: Some("QR/NMID terbaca".into()),
                });
            }
            EntityKind::AnalyticsId => match ent.provider.as_str() {
                "ADSENSE" => out.ads_audit.adsense_ids.push(ent.value.clone()),
                "GA4" | "UA" => out.ads_audit.ga_ids.push(ent.value.clone()),
                "GTM" => out.ads_audit.gtm_ids.push(ent.value.clone()),
                "META_PIXEL" => out.ads_audit.meta_pixel_ids.push(ent.value.clone()),
                _ => {}
            },
            _ => {}
        }
    }

    // Virtual Account prefix detection
    let mut seen_va = HashSet::new();
    for cap in re.va_number.captures_iter(text) {
        let va = cap[1].to_string();
        if seen_va.insert(va.clone()) {
            let prefix = va.chars().take(4).collect::<String>();
            out.payment_instruments.push(PaymentInstrument {
                method: "VA".into(),
                provider: format!("VA_{prefix}"),
                detail: va,
                account_name: first_owner.clone(),
                va_prefix: Some(prefix.clone()),
                payment_gateway: Some(format!("Gateway teridentifikasi dari prefix {prefix} (perlu verifikasi SEMI)")),
                min_deposit: out.min_deposit.clone(),
                note: Some(format!("Prefix {prefix}")),
            });
        }
    }

    // Ads & affiliate audit
    let mut seen_aff = HashSet::new();
    for cap in re.affiliate_param.captures_iter(raw_html) {
        let param = cap[1].to_ascii_lowercase();
        if seen_aff.insert(param.clone()) {
            out.ads_audit.affiliate_params.push(format!("?{param}="));
        }
    }
    out.ads_audit.has_sponsored_rel =
        lower_html.contains("rel=\"sponsored") || lower_html.contains("rel='sponsored");
    if redirect_chain.len() > 1 {
        out.ads_audit.redirect_chain = redirect_chain.to_vec();
    }
    for cap in re.play_store.captures_iter(raw_html) {
        let url = cap[0].to_string();
        let pkg = cap[1].to_string();
        if !out.ads_audit.play_store_urls.contains(&url) {
            out.ads_audit.play_store_urls.push(url);
        }
        if !out.ads_audit.apk_packages.contains(&pkg) {
            out.ads_audit.apk_packages.push(pkg);
        }
    }
    for link in apk_links {
        if !out.ads_audit.apk_packages.contains(link) {
            out.ads_audit.apk_packages.push(link.clone());
        }
    }
    for cap in re.apk_pkg.captures_iter(text) {
        let pkg = cap[1].to_string();
        if !out.ads_audit.apk_packages.contains(&pkg) {
            out.ads_audit.apk_packages.push(pkg);
        }
    }

    // Legal claims
    if let Some(cap) = re.pagcor.captures(text) {
        out.legal_claims.license_claim = Some(cap[0].trim().to_string());
        out.legal_claims.inconsistency_note = Some(
            "Klaim lisensi tidak menyertakan nomor lisensi terverifikasi; ditandai sebagai klaim untuk verifikasi.".into(),
        );
    }
    if lower_text.contains("18+") {
        out.legal_claims.badges.push("18+".into());
    }
    for cap in re.rng_cert.captures_iter(text) {
        let b = cap[1].trim().to_string();
        if !out.legal_claims.badges.contains(&b) {
            out.legal_claims.badges.push(b);
        }
    }
    if lower_html.contains("/terms") || lower_html.contains("syarat & ketentuan") || lower_html.contains("terms of service") {
        out.legal_claims.tos_url = Some("/terms".into());
    }
    if let Some(owner) = first_owner {
        out.legal_claims.entity_name = Some(owner);
    }

    out
}

/// Merge newly captured subpage forensics (e.g., `/deposit`, `/link-alternatif`, `/rtp`) into an existing struct.
pub fn merge_hackathon_forensics(
    base: &mut DomainHackathonForensics,
    extra: DomainHackathonForensics,
) {
    for kw in extra.promotion_keywords {
        if !base.promotion_keywords.contains(&kw) {
            base.promotion_keywords.push(kw);
        }
    }
    for p in extra.rtp_providers {
        if !base.rtp_providers.contains(&p) {
            base.rtp_providers.push(p);
        }
    }
    for m in extra.togel_markets {
        if !base.togel_markets.contains(&m) {
            base.togel_markets.push(m);
        }
    }
    if base.min_deposit.is_none() {
        base.min_deposit = extra.min_deposit;
    }
    if base.min_withdraw.is_none() {
        base.min_withdraw = extra.min_withdraw;
    }
    if base.operating_hours.is_none() {
        base.operating_hours = extra.operating_hours;
    }
    for inst in extra.payment_instruments {
        if !base
            .payment_instruments
            .iter()
            .any(|x| x.method == inst.method && x.detail == inst.detail)
        {
            base.payment_instruments.push(inst);
        }
    }
    if base.legal_claims.license_claim.is_none() {
        base.legal_claims = extra.legal_claims;
    } else {
        for b in extra.legal_claims.badges {
            if !base.legal_claims.badges.contains(&b) {
                base.legal_claims.badges.push(b);
            }
        }
    }
    for id in extra.ads_audit.adsense_ids {
        if !base.ads_audit.adsense_ids.contains(&id) {
            base.ads_audit.adsense_ids.push(id);
        }
    }
    for id in extra.ads_audit.ga_ids {
        if !base.ads_audit.ga_ids.contains(&id) {
            base.ads_audit.ga_ids.push(id);
        }
    }
    for id in extra.ads_audit.gtm_ids {
        if !base.ads_audit.gtm_ids.contains(&id) {
            base.ads_audit.gtm_ids.push(id);
        }
    }
    for id in extra.ads_audit.meta_pixel_ids {
        if !base.ads_audit.meta_pixel_ids.contains(&id) {
            base.ads_audit.meta_pixel_ids.push(id);
        }
    }
    for p in extra.ads_audit.affiliate_params {
        if !base.ads_audit.affiliate_params.contains(&p) {
            base.ads_audit.affiliate_params.push(p);
        }
    }
    base.ads_audit.has_sponsored_rel |= extra.ads_audit.has_sponsored_rel;
    for pkg in extra.ads_audit.apk_packages {
        if !base.ads_audit.apk_packages.contains(&pkg) {
            base.ads_audit.apk_packages.push(pkg);
        }
    }
    for u in extra.ads_audit.play_store_urls {
        if !base.ads_audit.play_store_urls.contains(&u) {
            base.ads_audit.play_store_urls.push(u);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use websentinel_core::ExtractedEntity;

    #[test]
    fn extracts_va_prefix_qris_adsense_and_legal_claims() {
        let html = r#"<html><head><script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-4192837561029384"></script></head>
        <body><a href="/daftar?ref=abc&clickid=7f31c8" rel="sponsored nofollow">Daftar</a>
        <p>Berlisensi resmi PAGCOR 18+ Certified RNG</p>
        <p>Minimal Deposit Rp10.000. BCA a/n PT Sinar Kemenangan Digital Virtual Account 3901081288991122 QRIS NMID ID2024339812001</p></body></html>"#;
        let text = "Berlisensi resmi PAGCOR 18+ Certified RNG Minimal Deposit Rp10.000. BCA a/n PT Sinar Kemenangan Digital Virtual Account 3901081288991122 QRIS NMID ID2024339812001";
        let entities = vec![ExtractedEntity {
            kind: EntityKind::AnalyticsId,
            provider: "ADSENSE".into(),
            value: "ca-pub-4192837561029384".into(),
            strength: 1,
            context_excerpt: None,
        }];
        let mut headers = HashMap::new();
        headers.insert("server".into(), "cloudflare".into());
        let f = extract_hackathon_forensics(text, html, &headers, &[], &entities, &[]);
        assert_eq!(f.cdn_provider.as_deref(), Some("Cloudflare"));
        assert_eq!(f.ads_audit.adsense_ids, vec!["ca-pub-4192837561029384"]);
        assert!(f.ads_audit.has_sponsored_rel);
        assert!(f.payment_instruments.iter().any(|p| p.va_prefix.as_deref() == Some("3901")));
        assert!(f.legal_claims.license_claim.is_some());
    }
}
