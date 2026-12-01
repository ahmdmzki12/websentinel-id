use scraper::{Html, Selector};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use url::Url;
use websentinel_core::CtaLink;

const MAX_TEXT_BYTES: usize = 100 * 1024;

#[derive(Debug, Clone, Default)]
pub struct ParsedHtml {
    pub title: String,
    pub meta_description: String,
    pub text_content: String,
    pub text_sha256: Vec<u8>,
    pub form_count: usize,
    pub has_password_input: bool,
    pub external_form_targets: Vec<String>,
    pub has_login_register_form: bool,
    pub has_deposit_withdraw_cue: bool,
    pub outbound_hosts: Vec<String>,
    pub apk_links: Vec<String>,
    pub script_count: usize,
    pub is_suspected_spa: bool,
    pub simhash: u64,
    pub raw_links: Vec<String>,
    pub cta_links: Vec<CtaLink>,
}

pub fn parse_html(html_str: &str, page_url: Option<&str>, site_key: &str) -> ParsedHtml {
    let doc = Html::parse_document(html_str);

    let title_sel = Selector::parse("title").unwrap();
    let title = doc
        .select(&title_sel)
        .next()
        .map(|el| el.text().collect::<Vec<_>>().join(" "))
        .unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    let meta_sel = Selector::parse("meta[name='description'], meta[property='og:description']").unwrap();
    let meta_description = doc
        .select(&meta_sel)
        .filter_map(|el| el.value().attr("content"))
        .collect::<Vec<_>>()
        .join(" ");

    // Extract visible text excluding script/style/noscript/svg
    let mut text_parts = Vec::new();
    let body_sel = Selector::parse("body").unwrap();
    let root_nodes: Vec<_> = doc.select(&body_sel).collect();
    if root_nodes.is_empty() {
        extract_visible_text(doc.root_element(), &mut text_parts);
    } else {
        for body in root_nodes {
            extract_visible_text(body, &mut text_parts);
        }
    }

    let mut text_content = text_parts.join(" ");
    text_content = text_content.split_whitespace().collect::<Vec<_>>().join(" ");
    if text_content.len() > MAX_TEXT_BYTES {
        let mut end = MAX_TEXT_BYTES;
        while end > 0 && !text_content.is_char_boundary(end) {
            end -= 1;
        }
        text_content.truncate(end);
    }

    let mut hasher = Sha256::new();
    hasher.update(text_content.as_bytes());
    let text_sha256 = hasher.finalize().to_vec();

    // Forms & password inputs
    let form_sel = Selector::parse("form").unwrap();
    let pwd_sel = Selector::parse("input[type='password']").unwrap();
    let base_url = page_url.and_then(|u| Url::parse(u).ok());
    let forms: Vec<_> = doc.select(&form_sel).collect();
    let form_count = forms.len();
    let has_password_input = doc.select(&pwd_sel).next().is_some();

    let mut external_form_targets = Vec::new();
    for form in &forms {
        if let Some(action) = form.value().attr("action") {
            let resolved = base_url
                .as_ref()
                .and_then(|b| b.join(action).ok())
                .or_else(|| Url::parse(action).ok());
            if let Some(target_url) = resolved {
                if let Some(host) = target_url.host_str() {
                    let h_low = host.to_ascii_lowercase();
                    if h_low != site_key && !h_low.ends_with(&format!(".{site_key}")) {
                        external_form_targets.push(h_low);
                    }
                }
            }
        }
    }

    // Links, outbound hosts, structural CTA targets, and .apk links (S2 - never downloaded, only recorded!)
    let a_sel = Selector::parse("a[href]").unwrap();
    let img_sel = Selector::parse("img[alt]").unwrap();
    let html_lines: Vec<&str> = html_str.lines().collect();
    let mut outbound_set = HashSet::new();
    let mut apk_links = Vec::new();
    let mut raw_links = Vec::new();
    let mut cta_links = Vec::new();
    let mut seen_cta = HashSet::new();

    for a in doc.select(&a_sel) {
        if let Some(href) = a.value().attr("href") {
            let trimmed = href.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("javascript:") {
                continue;
            }
            raw_links.push(trimmed.to_string());
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains(".apk") && !lower.contains("play.google.com") {
                apk_links.push(trimmed.to_string());
            }
            let resolved = base_url
                .as_ref()
                .and_then(|b| b.join(trimmed).ok())
                .or_else(|| Url::parse(trimmed).ok());
            let mut is_external = false;
            if let Some(ref u) = resolved {
                if let Some(host) = u.host_str() {
                    let h_low = host.to_ascii_lowercase();
                    if h_low != site_key && !h_low.ends_with(&format!(".{site_key}")) {
                        is_external = true;
                        outbound_set.insert(h_low);
                    }
                }
            }

            let raw_text = a
                .text()
                .collect::<Vec<_>>()
                .join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let anchor_text = if !raw_text.is_empty() {
                raw_text
            } else {
                a.select(&img_sel)
                    .next()
                    .and_then(|img| img.value().attr("alt"))
                    .unwrap_or("")
                    .trim()
                    .to_string()
            };

            let resolved_url = resolved
                .as_ref()
                .map(|u| u.to_string())
                .unwrap_or_else(|| trimmed.to_string());
            if let Some(hint) = classify_cta_link(&anchor_text, &lower, is_external) {
                if cta_links.len() < 30 && seen_cta.insert((resolved_url.clone(), hint.to_string())) {
                    let line_number = find_href_line(&html_lines, trimmed);
                    cta_links.push(CtaLink {
                        anchor_text: if anchor_text.is_empty() {
                            trimmed.chars().take(60).collect()
                        } else {
                            anchor_text.chars().take(80).collect()
                        },
                        href: trimmed.to_string(),
                        resolved_url,
                        category_hint: hint.to_string(),
                        is_external,
                        line_number,
                    });
                }
            }
        }
    }

    let script_sel = Selector::parse("script").unwrap();
    let script_count = doc.select(&script_sel).count();

    let lower_all = format!("{} {}", title, text_content).to_lowercase();
    let has_login_register_form = (form_count > 0 || has_password_input)
        && (lower_all.contains("login")
            || lower_all.contains("masuk")
            || lower_all.contains("daftar")
            || lower_all.contains("register"));
    let has_deposit_withdraw_cue = (lower_all.contains("deposit") || lower_all.contains("depo "))
        && (lower_all.contains("withdraw") || lower_all.contains(" wd") || lower_all.contains("tarik dana"));

    let is_suspected_spa = text_content.chars().count() < 500
        && (script_count >= 2
            || lower_all.contains("enable javascript")
            || lower_all.contains("aktifkan javascript"));

    let simhash = compute_simhash(&text_content);

    ParsedHtml {
        title,
        meta_description,
        text_content,
        text_sha256,
        form_count,
        has_password_input,
        external_form_targets,
        has_login_register_form,
        has_deposit_withdraw_cue,
        outbound_hosts: outbound_set.into_iter().collect(),
        apk_links,
        script_count,
        is_suspected_spa,
        simhash,
        raw_links,
        cta_links,
    }
}

/// Extract structural CTA & outbound links directly from raw HTML (usable offline or at API read time).
pub fn extract_cta_links(html_str: &str, page_url: Option<&str>, site_key: &str) -> Vec<CtaLink> {
    parse_html(html_str, page_url, site_key).cta_links
}

fn classify_cta_link(anchor_text: &str, href_lower: &str, is_external: bool) -> Option<&'static str> {
    let text_lower = anchor_text.to_ascii_lowercase();
    if href_lower.contains(".apk") && !href_lower.contains("play.google.com") {
        return Some("APK Eksternal");
    }
    if href_lower.contains("wa.me")
        || href_lower.contains("api.whatsapp.com")
        || href_lower.contains("t.me/")
        || href_lower.contains("telegram.me")
        || text_lower.contains("whatsapp")
        || text_lower.contains("telegram")
        || text_lower.contains("livechat")
        || text_lower.contains("live chat")
    {
        return Some("Kontak WA / Telegram / Livechat");
    }
    if text_lower.contains("alternatif")
        || href_lower.contains("alternatif")
        || text_lower.contains("rtp")
        || href_lower.contains("rtp")
    {
        return Some("Link Alternatif / RTP");
    }
    if text_lower.contains("daftar")
        || text_lower.contains("login")
        || text_lower.contains("masuk")
        || text_lower.contains("register")
        || text_lower.contains("deposit")
        || text_lower.contains("klaim")
        || text_lower.contains("claim")
        || text_lower.contains("bonus")
        || text_lower.contains("main sekarang")
        || href_lower.contains("/register")
        || href_lower.contains("/login")
        || href_lower.contains("/daftar")
    {
        return Some("CTA Login / Daftar / Promo");
    }
    if is_external {
        return Some("Tautan Eksternal");
    }
    None
}

fn find_href_line(lines: &[&str], href: &str) -> Option<usize> {
    let needle = href.trim();
    if needle.is_empty() {
        return None;
    }
    lines
        .iter()
        .position(|line| line.contains(needle))
        .map(|idx| idx + 1)
}

fn extract_visible_text(el: scraper::ElementRef<'_>, out: &mut Vec<String>) {
    let tag = el.value().name();
    if matches!(tag, "script" | "style" | "noscript" | "svg" | "template") {
        return;
    }
    for child in el.children() {
        match child.value() {
            scraper::Node::Text(t) => {
                let s = t.trim();
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
            scraper::Node::Element(_) => {
                if let Some(child_el) = scraper::ElementRef::wrap(child) {
                    extract_visible_text(child_el, out);
                }
            }
            _ => {}
        }
    }
}

/// 64-bit token SimHash for liveness content-change measurement (FR-9.5).
pub fn compute_simhash(text: &str) -> u64 {
    let mut weights = [0i32; 64];
    for tok in text
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 3)
    {
        let mut h = Sha256::new();
        h.update(tok.as_bytes());
        let digest = h.finalize();
        let val = u64::from_le_bytes(digest[..8].try_into().unwrap());
        for bit in 0..64 {
            if (val >> bit) & 1 == 1 {
                weights[bit] += 1;
            } else {
                weights[bit] -= 1;
            }
        }
    }
    let mut out = 0u64;
    for (bit, w) in weights.iter().enumerate() {
        if *w > 0 {
            out |= 1u64 << bit;
        }
    }
    out
}

pub fn simhash_distance(a: u64, b: u64) -> i16 {
    (a ^ b).count_ones() as i16
}
