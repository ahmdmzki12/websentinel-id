use crate::ssrf::resolve_and_validate;
use crate::HttpFetcher;
use chrono::Utc;
use futures::StreamExt;
use reqwest::header::USER_AGENT;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::Duration;
use url::Url;
use websentinel_core::{DeepProbeResult, HackathonItemCode, SubpageCapture};

/// Standard Shodan-compatible MurmurHash3 (32-bit x86, seed 0) over base64-encoded bytes
/// wrapped every 76 characters with `\n` (matching Python `codecs.encode(b, 'base64')`).
pub fn shodan_favicon_mmh3(favicon_bytes: &[u8]) -> i32 {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(favicon_bytes);
    let mut wrapped = String::with_capacity(b64.len() + b64.len() / 76 + 2);
    for (i, ch) in b64.chars().enumerate() {
        if i > 0 && i % 76 == 0 {
            wrapped.push('\n');
        }
        wrapped.push(ch);
    }
    wrapped.push('\n');
    murmur3_32(wrapped.as_bytes(), 0) as i32
}

fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h1 = seed;
    let nblocks = data.len() / 4;

    for i in 0..nblocks {
        let idx = i * 4;
        let mut k1 = u32::from_le_bytes([data[idx], data[idx + 1], data[idx + 2], data[idx + 3]]);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);

        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }

    let tail = &data[nblocks * 4..];
    let mut k1: u32 = 0;
    match tail.len() {
        3 => {
            k1 ^= (tail[2] as u32) << 16;
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
            h1 ^= k1;
        }
        2 => {
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
            h1 ^= k1;
        }
        1 => {
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
            h1 ^= k1;
        }
        _ => {}
    }

    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}

/// Passively fetch favicon bytes (SSRF-validated, max 256 KB) and compute Shodan mmh3 + SHA-256.
pub async fn fetch_favicon_hash(
    fetcher: &HttpFetcher,
    base_url: &str,
    raw_html: &str,
) -> Option<(i32, String)> {
    let base = Url::parse(base_url).ok()?;
    let mut candidates = Vec::new();
    if let Some(icon_href) = extract_favicon_href(raw_html) {
        if let Ok(resolved) = base.join(&icon_href) {
            candidates.push(resolved);
        }
    }
    if let Ok(default_ico) = base.join("/favicon.ico") {
        if !candidates.iter().any(|u| u == &default_ico) {
            candidates.push(default_ico);
        }
    }

    for url in candidates.into_iter().take(2) {
        if let Some((status, bytes)) = passive_get_bytes(fetcher, &url, 256 * 1024).await {
            if (200..300).contains(&status) && !bytes.is_empty() && !looks_like_html_page(&bytes) {
                let mmh3 = shodan_favicon_mmh3(&bytes);
                let sha = hex::encode(Sha256::digest(&bytes));
                return Some((mmh3, sha));
            }
        }
    }
    None
}

fn extract_favicon_href(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    for (idx, _) in lower.match_indices("<link") {
        let end = lower[idx..].find('>')?;
        let tag = &html[idx..idx + end + 1];
        let tag_low = &lower[idx..idx + end + 1];
        if tag_low.contains("rel=\"icon\"")
            || tag_low.contains("rel='icon'")
            || tag_low.contains("shortcut icon")
        {
            if let Some(href_pos) = tag_low.find("href=") {
                let rest = &tag[href_pos + 5..].trim_start();
                let quote = rest.chars().next()?;
                if quote == '"' || quote == '\'' {
                    if let Some(end_q) = rest[1..].find(quote) {
                        let val = rest[1..1 + end_q].trim();
                        if !val.is_empty() && !val.starts_with("data:") {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn looks_like_html_page(bytes: &[u8]) -> bool {
    let prefix = String::from_utf8_lossy(&bytes[..bytes.len().min(128)]).to_ascii_lowercase();
    let trimmed = prefix.trim_start();
    trimmed.starts_with("<!doctype") || trimmed.starts_with("<html")
}

/// Passive read-only GET capped at `max_bytes`, with per-hop SSRF validation.
async fn passive_get_bytes(
    fetcher: &HttpFetcher,
    url: &Url,
    max_bytes: usize,
) -> Option<(i16, Vec<u8>)> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    let pinned = resolve_and_validate(url, fetcher.allow_loopback_for_tests)
        .await
        .ok()?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .resolve(host, std::net::SocketAddr::new(pinned.1.ip(), port))
        .build()
        .ok()?;
    let resp = client
        .get(url.as_str())
        .header(USER_AGENT, &fetcher.user_agent_desktop)
        .send()
        .await
        .ok()?;
    let status = resp.status().as_u16() as i16;
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::with_capacity(max_bytes.min(64 * 1024));
    while let Some(chunk) = stream.next().await {
        let Ok(c) = chunk else { break };
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        buf.extend_from_slice(&c[..c.len().min(remaining)]);
    }
    Some((status, buf))
}

/// Read-only passive probes for Hackathon Appendix A.3 (`DEEP_*`) & `/sitemap.xml`.
pub async fn probe_deep_exposures(
    fetcher: &HttpFetcher,
    base_url: &str,
    raw_html: &str,
) -> Vec<DeepProbeResult> {
    let Ok(base) = Url::parse(base_url) else {
        return Vec::new();
    };
    let mut results = Vec::new();

    let paths: &[(&str, Option<HackathonItemCode>, &str)] = &[
        ("/.env", Some(HackathonItemCode::DEEP_ENV), "File .env"),
        ("/.git/config", Some(HackathonItemCode::DEEP_GIT), "Git config"),
        ("/.git/HEAD", Some(HackathonItemCode::DEEP_GIT), "Git HEAD"),
        (
            "/storage/logs/laravel.log",
            Some(HackathonItemCode::DEEP_LOG),
            "Laravel log",
        ),
        ("/telescope", Some(HackathonItemCode::DEEP_LOG), "Laravel Telescope"),
        ("/horizon", Some(HackathonItemCode::DEEP_LOG), "Laravel Horizon"),
        ("/phpmyadmin/", Some(HackathonItemCode::DEEP_PMA), "phpMyAdmin"),
        ("/adminer.php", Some(HackathonItemCode::DEEP_PMA), "Adminer"),
        ("/backup.sql", Some(HackathonItemCode::DEEP_SQL), "Backup SQL"),
        ("/backup.zip", Some(HackathonItemCode::DEEP_SQL), "Backup ZIP"),
        ("/assets/", Some(HackathonItemCode::DEEP_DIRLIST), "Directory listing /assets/"),
        ("/uploads/", Some(HackathonItemCode::DEEP_DIRLIST), "Directory listing /uploads/"),
        ("/sitemap.xml", None, "Sitemap XML"),
    ];

    for (path, code, label) in paths {
        let Ok(target) = base.join(path) else { continue };
        let Some((status, bytes)) = passive_get_bytes(fetcher, &target, 128 * 1024).await else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes).to_string();
        let sha = if !bytes.is_empty() {
            Some(hex::encode(Sha256::digest(&bytes)))
        } else {
            None
        };
        let (matched, snippet, note) = evaluate_deep_probe_response(path, status, &bytes, &text, label);
        if matched || status == 200 || status == 403 {
            results.push(DeepProbeResult {
                path: (*path).to_string(),
                url: target.to_string(),
                http_status: Some(status),
                item_code: if matched { *code } else { None },
                matched,
                snippet,
                note,
                sha256_hex: sha,
                checked_at: Utc::now(),
            });
        }
    }

    // Check first JS bundle sourcemap (.js.map) for DEEP_SOURCEMAP
    if let Some(js_url) = extract_first_same_origin_js(&base, raw_html) {
        let map_str = format!("{}.map", js_url.as_str().trim_end_matches('/'));
        if let Ok(map_url) = Url::parse(&map_str) {
            if let Some((status, bytes)) = passive_get_bytes(fetcher, &map_url, 128 * 1024).await {
                let text = String::from_utf8_lossy(&bytes);
                let matched = (200..300).contains(&status)
                    && text.contains("\"version\"")
                    && text.contains("\"mappings\"");
                if matched {
                    results.push(DeepProbeResult {
                        path: map_url.path().to_string(),
                        url: map_url.to_string(),
                        http_status: Some(status),
                        item_code: Some(HackathonItemCode::DEEP_SOURCEMAP),
                        matched: true,
                        snippet: Some(text.chars().take(320).collect()),
                        note: "Sourcemap JS terbaca secara publik".into(),
                        sha256_hex: Some(hex::encode(Sha256::digest(&bytes))),
                        checked_at: Utc::now(),
                    });
                }
            }
        }
    }

    results
}

fn evaluate_deep_probe_response(
    path: &str,
    status: i16,
    bytes: &[u8],
    text: &str,
    label: &str,
) -> (bool, Option<String>, String) {
    if !(200..300).contains(&status) {
        return (false, None, format!("{label}: HTTP {status} (tidak terbuka)"));
    }
    let low = text.to_ascii_lowercase();
    match path {
        "/.env" => {
            let env_lines: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#') && l.contains('='))
                .collect();
            let looks_env = !looks_like_html_page(bytes)
                && env_lines.len() >= 2
                && (low.contains("app_env=")
                    || low.contains("db_host=")
                    || low.contains("db_database=")
                    || low.contains("app_key="));
            if looks_env {
                let preview = env_lines.into_iter().take(25).collect::<Vec<_>>().join("\n");
                (
                    true,
                    Some(preview),
                    "File .env terbuka dan variabel lingkungan terbaca apa adanya".into(),
                )
            } else {
                (false, None, "HTTP 200 tetapi bukan format .env valid".into())
            }
        }
        "/.git/config" => {
            let matched = low.contains("[core]") || low.contains("repositoryformatversion");
            (
                matched,
                if matched { Some(text.lines().take(20).collect::<Vec<_>>().join("\n")) } else { None },
                if matched {
                    "Repositori .git/config terbuka".into()
                } else {
                    "Bukan .git/config valid".into()
                },
            )
        }
        "/.git/HEAD" => {
            let matched = low.starts_with("ref: refs/") || text.trim().len() == 40;
            (
                matched,
                if matched { Some(text.trim().to_string()) } else { None },
                if matched { "File .git/HEAD terbuka".into() } else { "Bukan .git/HEAD valid".into() },
            )
        }
        "/storage/logs/laravel.log" => {
            let matched = !looks_like_html_page(bytes)
                && (low.contains(".error:") || low.contains(".info:") || low.contains("stacktrace") || text.starts_with('['));
            let lines: Vec<&str> = text.lines().collect();
            let start = lines.len().saturating_sub(40);
            let tail = lines[start..].join("\n");
            (
                matched,
                if matched { Some(tail) } else { None },
                if matched { "Log aplikasi terbuka (40 baris terakhir tersedia)".into() } else { "Bukan file log valid".into() },
            )
        }
        "/telescope" | "/horizon" => {
            let matched = low.contains("laravel telescope") || low.contains("laravel horizon");
            (
                matched,
                if matched { Some(text.chars().take(240).collect()) } else { None },
                if matched { format!("{label} terbuka tanpa autentikasi") } else { "Bukan panel log terbuka".into() },
            )
        }
        "/phpmyadmin/" | "/adminer.php" => {
            let matched = low.contains("phpmyadmin") || low.contains("adminer");
            (
                matched,
                if matched { Some(format!("{label} merespons HTTP {status}")) } else { None },
                if matched { format!("{label} terbuka (read-only)") } else { "Tidak terbuka".into() },
            )
        }
        "/backup.sql" => {
            let matched = low.contains("create table") || low.contains("insert into") || low.contains("-- mysql dump");
            (
                matched,
                if matched { Some(text.lines().take(20).collect::<Vec<_>>().join("\n")) } else { None },
                if matched { "File backup .sql terbuka".into() } else { "Bukan file SQL valid".into() },
            )
        }
        "/backup.zip" => {
            let matched = bytes.starts_with(b"PK\x03\x04");
            (
                matched,
                if matched { Some(format!("ZIP archive ({} bytes dibaca)", bytes.len())) } else { None },
                if matched { "Backup .zip terbuka".into() } else { "Bukan arsip ZIP valid".into() },
            )
        }
        "/assets/" | "/uploads/" => {
            let matched = low.contains("index of /") || low.contains("<title>index of");
            (
                matched,
                if matched { Some(text.lines().take(20).collect::<Vec<_>>().join("\n")) } else { None },
                if matched { format!("Directory listing terbuka pada {path}") } else { "Directory listing tidak aktif".into() },
            )
        }
        "/sitemap.xml" => {
            let loc_count = low.matches("<loc>").count();
            let has_sitemap = loc_count > 0;
            (
                false,
                if has_sitemap { Some(format!("Memuat {loc_count} URL di /sitemap.xml")) } else { None },
                if has_sitemap { format!("Sitemap valid ({loc_count} URL)") } else { "Bukan sitemap XML".into() },
            )
        }
        _ => (false, None, label.into()),
    }
}

fn extract_first_same_origin_js(base: &Url, html: &str) -> Option<Url> {
    let lower = html.to_ascii_lowercase();
    for (idx, _) in lower.match_indices("<script") {
        let end = lower[idx..].find('>')?;
        let tag = &html[idx..idx + end + 1];
        let tag_low = &lower[idx..idx + end + 1];
        if let Some(src_pos) = tag_low.find("src=") {
            let rest = &tag[src_pos + 4..].trim_start();
            let Some(q) = rest.chars().next() else { continue };
            if q == '"' || q == '\'' {
                if let Some(end_q) = rest[1..].find(q) {
                    let src = rest[1..1 + end_q].trim();
                    if src.to_ascii_lowercase().contains(".js") {
                        if let Ok(resolved) = base.join(src) {
                            if resolved.host_str() == base.host_str() {
                                return Some(resolved);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Passively fetch key Hackathon subpages (`/deposit`, `/rtp`, `/link-alternatif`, `/promosi`, `/terms`)
/// to gather payment rails, mirror links, RTP tables, and ToS/legal claims.
pub async fn fetch_hackathon_subpages(
    fetcher: &HttpFetcher,
    base_url: &str,
    site_key: &str,
    candidate_links: &[String],
) -> Vec<SubpageCapture> {
    let Ok(base) = Url::parse(base_url) else {
        return Vec::new();
    };
    let mut targets: Vec<(String, Url)> = Vec::new();
    let mut seen_paths = HashSet::new();

    for default_path in ["/deposit", "/link-alternatif", "/rtp", "/promosi", "/terms"] {
        if let Ok(u) = base.join(default_path) {
            seen_paths.insert(default_path.to_string());
            targets.push((default_path.to_string(), u));
        }
    }
    for link in candidate_links {
        if let Ok(u) = base.join(link) {
            if u.host_str() == base.host_str() {
                let p = u.path().to_ascii_lowercase();
                if (p.contains("deposit")
                    || p.contains("alternatif")
                    || p.contains("mirror")
                    || p.contains("rtp")
                    || p.contains("terms")
                    || p.contains("tos"))
                    && seen_paths.insert(p.clone())
                {
                    targets.push((p, u));
                }
            }
        }
    }

    let mut out = Vec::new();
    for (path, url) in targets.into_iter().take(7) {
        let Some((status, bytes)) = passive_get_bytes(fetcher, &url, 256 * 1024).await else {
            continue;
        };
        if !(200..300).contains(&status) || bytes.is_empty() {
            continue;
        }
        let html = String::from_utf8_lossy(&bytes).to_string();
        let sha = hex::encode(Sha256::digest(&bytes));
        let title = extract_title_simple(&html);
        let text = strip_tags_compact(&html);
        let mut mirrors = Vec::new();
        if path.contains("alternatif") || path.contains("mirror") {
            mirrors = extract_external_hosts_simple(&html, site_key);
        }
        out.push(SubpageCapture {
            path,
            url: url.to_string(),
            http_status: Some(status),
            title,
            excerpt: Some(text.chars().take(2000).collect()),
            html_sha256_hex: Some(sha),
            discovered_mirrors: mirrors,
            fetched_at: Utc::now(),
        });
    }
    out
}

fn extract_title_simple(html: &str) -> Option<String> {
    let low = html.to_ascii_lowercase();
    let s = low.find("<title>")? + 7;
    let e = low[s..].find("</title>")?;
    let t = html[s..s + e].split_whitespace().collect::<Vec<_>>().join(" ");
    if t.is_empty() { None } else { Some(t) }
}

fn strip_tags_compact(html: &str) -> String {
    let mut out = String::with_capacity(html.len().min(8192));
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_external_hosts_simple(html: &str, site_key: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut seen = HashSet::new();
    let lower = html.to_ascii_lowercase();
    for (idx, _) in lower.match_indices("href=") {
        let rest = html[idx + 5..].trim_start();
        let Some(q) = rest.chars().next() else { continue };
        if q != '"' && q != '\'' {
            continue;
        }
        let Some(end_q) = rest[1..].find(q) else { continue };
        let href = rest[1..1 + end_q].trim();
        if let Ok(u) = Url::parse(href) {
            if let Some(h) = u.host_str() {
                let h_low = h.trim_start_matches("www.").to_ascii_lowercase();
                if h_low != site_key && !h_low.ends_with(&format!(".{site_key}")) && seen.insert(h_low.clone()) {
                    hosts.push(h_low);
                }
            }
        }
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shodan_mmh3_produces_deterministic_signed_hash() {
        let h1 = shodan_favicon_mmh3(b"fake-ico-payload-slot123");
        let h2 = shodan_favicon_mmh3(b"fake-ico-payload-slot123");
        assert_eq!(h1, h2);
        assert_ne!(h1, 0);
    }

    #[test]
    fn deep_probe_evaluates_env_and_git_accurately() {
        let (matched, snippet, _) = evaluate_deep_probe_response(
            "/.env",
            200,
            b"APP_ENV=production\nDB_HOST=127.0.0.1\nDB_DATABASE=slot123_prod\n",
            "APP_ENV=production\nDB_HOST=127.0.0.1\nDB_DATABASE=slot123_prod\n",
            "File .env",
        );
        assert!(matched);
        assert!(snippet.unwrap().contains("slot123_prod"));

        let (git_ok, _, _) = evaluate_deep_probe_response(
            "/.git/config",
            200,
            b"[core]\n\trepositoryformatversion = 0\n",
            "[core]\n\trepositoryformatversion = 0\n",
            "Git config",
        );
        assert!(git_ok);
    }
}
