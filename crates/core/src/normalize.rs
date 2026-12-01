use psl::Psl;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use thiserror::Error;
use url::Url;

const MAX_URL_LEN: usize = 2048;

const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "ref",
    "ref_src",
    "igshid",
    "_ga",
    "_gl",
];

#[derive(Debug, Error)]
pub enum NormalizeError {
    #[error("URL tidak valid: {0}")]
    InvalidUrl(String),
    #[error("skema URL tidak didukung (hanya http/https): {0}")]
    UnsupportedScheme(String),
    #[error("panjang URL melebihi batas {MAX_URL_LEN} karakter")]
    TooLong,
    #[error("host kosong atau tidak valid")]
    MissingHost,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalUrl {
    pub url: String,
    pub url_hash: Vec<u8>,
    pub host_ascii: String,
    pub host_display: String,
    pub site_key: String,
    pub is_shared_host: bool,
    pub idn_mixed_script: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowlistMatchKind {
    Exact,
    Suffix,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowlistEntry {
    pub pattern: String,
    pub match_kind: AllowlistMatchKind,
    pub reason: String,
}

/// Canonicalize a candidate URL according to FR-2.1 and FR-2.2.
/// Supports PSL including PRIVATE suffixes and extra shared_hosts.yaml entries.
pub fn canonicalize_url(
    raw: &str,
    shared_hosts: &HashSet<String>,
) -> Result<CanonicalUrl, NormalizeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NormalizeError::InvalidUrl("empty input".into()));
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };

    let mut parsed =
        Url::parse(&with_scheme).map_err(|e| NormalizeError::InvalidUrl(e.to_string()))?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(NormalizeError::UnsupportedScheme(scheme));
    }

    let raw_host = parsed
        .host_str()
        .ok_or(NormalizeError::MissingHost)?
        .trim_end_matches('.')
        .to_lowercase();
    if raw_host.is_empty() {
        return Err(NormalizeError::MissingHost);
    }

    let (host_ascii, ascii_res) = idna::domain_to_ascii_cow(raw_host.as_bytes(), idna::AsciiDenyList::URL)
        .map(|cow| (cow.into_owned().to_ascii_lowercase(), Ok(())))
        .unwrap_or_else(|e| (raw_host.clone(), Err(e)));
    if ascii_res.is_err() || host_ascii.is_empty() {
        return Err(NormalizeError::InvalidUrl(format!("invalid IDNA host: {raw_host}")));
    }

    let (host_display, _) = idna::domain_to_unicode(&host_ascii);
    let idn_mixed_script = detect_mixed_script(&host_display);

    let _ = parsed.set_host(Some(&host_ascii));
    // Remove default ports
    if (scheme == "http" && parsed.port() == Some(80))
        || (scheme == "https" && parsed.port() == Some(443))
    {
        let _ = parsed.set_port(None);
    }
    // Remove fragment
    parsed.set_fragment(None);

    // Filter tracking query params while preserving order of legitimate params
    let kept_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            !TRACKING_PARAMS.contains(&lower.as_str())
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept_pairs.is_empty() {
        parsed.set_query(None);
    } else {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in kept_pairs {
            ser.append_pair(&k, &v);
        }
        parsed.set_query(Some(&ser.finish()));
    }

    if parsed.path().is_empty() {
        parsed.set_path("/");
    }

    let canonical_str = parsed.to_string();
    if canonical_str.len() > MAX_URL_LEN {
        return Err(NormalizeError::TooLong);
    }

    let (site_key, is_shared_host) = extract_site_key(&host_ascii, shared_hosts);

    let mut hasher = Sha256::new();
    hasher.update(canonical_str.as_bytes());
    let url_hash = hasher.finalize().to_vec();

    Ok(CanonicalUrl {
        url: canonical_str,
        url_hash,
        host_ascii,
        host_display,
        site_key,
        is_shared_host,
        idn_mixed_script,
    })
}

/// Extract registrable domain using Public Suffix List (including PRIVATE section)
/// and shared_hosts.yaml overrides.
pub fn extract_site_key(host_ascii: &str, shared_hosts: &HashSet<String>) -> (String, bool) {
    let host = host_ascii.trim_end_matches('.').to_ascii_lowercase();

    // Check explicit shared_hosts list first (label boundary match)
    for sh in shared_hosts {
        let sh_norm = sh.trim_end_matches('.').to_ascii_lowercase();
        if host == sh_norm || host.ends_with(&format!(".{sh_norm}")) {
            return (host, true);
        }
    }

    // Use psl::List which includes both ICANN and PRIVATE sections
    if let Some(domain) = psl::List.domain(host.as_bytes()) {
        if let Ok(dom_str) = std::str::from_utf8(domain.as_bytes()) {
            let is_private = domain.suffix().typ() == Some(psl::Type::Private);
            return (dom_str.to_ascii_lowercase(), is_private);
        }
    }

    (host, false)
}

/// Label-boundary allowlist matching per FR-2.4.
/// `go.id` matches `kominfo.go.id` and `go.id`, but NOT `go.id.contoh.xyz` or `mygo.id`.
pub fn matches_allowlist(host_or_site_key: &str, entries: &[AllowlistEntry]) -> bool {
    let target = host_or_site_key
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    for entry in entries {
        let pat = entry
            .pattern
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        match entry.match_kind {
            AllowlistMatchKind::Exact => {
                if target == pat {
                    return true;
                }
            }
            AllowlistMatchKind::Suffix => {
                if target == pat || target.ends_with(&format!(".{pat}")) {
                    return true;
                }
            }
        }
    }
    false
}

const INSTITUTION_SUFFIXES: &[(&str, &str)] = &[
    ("go.id", "Pemerintahan (.go.id)"),
    ("ac.id", "Perguruan Tinggi (.ac.id)"),
    ("sch.id", "Sekolah (.sch.id)"),
    ("mil.id", "Pertahanan / Militer (.mil.id)"),
    ("desa.id", "Pemerintahan Desa (.desa.id)"),
    ("or.id", "Organisasi (.or.id)"),
];

/// Detect official Indonesian institutional domain suffix with strict label-boundary matching.
/// Returns the matched suffix (e.g. `"ac.id"`, `"go.id"`) or `None`.
pub fn detect_institution_kind(host_or_site_key: &str) -> Option<&'static str> {
    let target = host_or_site_key
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if target.is_empty() {
        return None;
    }
    for (suffix, _) in INSTITUTION_SUFFIXES {
        if target == *suffix || target.ends_with(&format!(".{suffix}")) {
            return Some(*suffix);
        }
    }
    None
}

pub fn institution_label(kind: &str) -> &'static str {
    for (suffix, label) in INSTITUTION_SUFFIXES {
        if *suffix == kind {
            return label;
        }
    }
    "Institusi Resmi"
}

/// Returns true when a URL points to a specific non-root subpath or query parameter
/// (e.g. `https://kampus.ac.id/wp-content/promo/` or `https://pemda.go.id/?p=slot`),
/// distinguishing injected subpaths from the clean homepage `/`.
pub fn has_non_root_path(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let path = parsed.path().trim();
    let non_root_path = !path.is_empty() && path != "/" && path != "/index.php" && path != "/index.html";
    let has_query = parsed.query().map(|q| !q.trim().is_empty()).unwrap_or(false);
    non_root_path || has_query
}

/// Detect mixed Unicode scripts (e.g. Latin + Cyrillic or Greek) indicating IDN homograph.
pub fn detect_mixed_script(host_display: &str) -> bool {
    let mut has_latin = false;
    let mut has_cyrillic = false;
    let mut has_greek = false;
    let mut has_other_non_ascii_alpha = false;

    for ch in host_display.chars() {
        if !ch.is_alphabetic() {
            continue;
        }
        let cp = ch as u32;
        if ch.is_ascii_alphabetic() || (0x00C0..=0x024F).contains(&cp) {
            has_latin = true;
        } else if (0x0400..=0x04FF).contains(&cp) {
            has_cyrillic = true;
        } else if (0x0370..=0x03FF).contains(&cp) {
            has_greek = true;
        } else {
            has_other_non_ascii_alpha = true;
        }
    }

    let script_count = [has_latin, has_cyrillic, has_greek, has_other_non_ascii_alpha]
        .into_iter()
        .filter(|b| *b)
        .count();
    script_count > 1
}

/// Mask sensitive public identifiers for `viewer` role (keep last 4 chars per §8.4).
pub fn mask_identifier(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 4 {
        return "****".to_string();
    }
    let keep = &chars[chars.len() - 4..];
    format!("****{}", keep.iter().collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn default_shared() -> HashSet<String> {
        ["blogspot.com", "github.io", "heylink.me"]
            .into_iter()
            .map(String::from)
            .collect()
    }

    #[test]
    fn psl_handles_private_and_icann_suffixes() {
        let shared = default_shared();
        let u1 = canonicalize_url("https://a.blogspot.com/slot?utm_source=fb#top", &shared).unwrap();
        assert_eq!(u1.site_key, "a.blogspot.com");
        assert!(u1.is_shared_host);
        assert_eq!(u1.url, "https://a.blogspot.com/slot");

        let u2 = canonicalize_url("https://www.shop.co.id:443/promo?id=1&fbclid=abc", &shared).unwrap();
        assert_eq!(u2.site_key, "shop.co.id");
        assert!(!u2.is_shared_host);
        assert_eq!(u2.url, "https://www.shop.co.id/promo?id=1");
    }

    #[test]
    fn allowlist_respects_label_boundary() {
        let entries = vec![
            AllowlistEntry {
                pattern: "go.id".into(),
                match_kind: AllowlistMatchKind::Suffix,
                reason: "gov".into(),
            },
            AllowlistEntry {
                pattern: "github.com".into(),
                match_kind: AllowlistMatchKind::Exact,
                reason: "root".into(),
            },
        ];
        assert!(matches_allowlist("kominfo.go.id", &entries));
        assert!(matches_allowlist("go.id", &entries));
        assert!(!matches_allowlist("go.id.contoh.xyz", &entries));
        assert!(!matches_allowlist("gov-id.example.xyz", &entries));
        assert!(!matches_allowlist("mygo.id", &entries));
        assert!(matches_allowlist("github.com", &entries));
        assert!(!matches_allowlist("evil.github.com", &entries));
    }

    #[test]
    fn mixed_script_homograph_is_flagged() {
        // Cyrillic 'а' (U+0430) mixed with Latin 'bc'
        let u = canonicalize_url("https://bc\u{0430}.xyz/", &HashSet::new()).unwrap();
        assert!(u.idn_mixed_script);
        assert!(u.host_ascii.starts_with("xn--"));
    }

    #[test]
    fn rejects_non_http_schemes() {
        assert!(canonicalize_url("file:///etc/passwd", &HashSet::new()).is_err());
        assert!(canonicalize_url("gopher://127.0.0.1:6379/", &HashSet::new()).is_err());
    }

    #[test]
    fn detects_indonesian_institution_suffixes_with_label_boundaries() {
        assert_eq!(detect_institution_kind("kampus.ac.id"), Some("ac.id"));
        assert_eq!(detect_institution_kind("portal.pemda.go.id"), Some("go.id"));
        assert_eq!(detect_institution_kind("sman1.sch.id"), Some("sch.id"));
        assert_eq!(detect_institution_kind("tni.mil.id"), Some("mil.id"));
        assert_eq!(detect_institution_kind("sukamaju.desa.id"), Some("desa.id"));
        assert_eq!(detect_institution_kind("yayasan.or.id"), Some("or.id"));
        // Strict label boundaries: must NOT match spoofed lookalikes
        assert_eq!(detect_institution_kind("ac.id.contoh.xyz"), None);
        assert_eq!(detect_institution_kind("mygo.id"), None);
        assert_eq!(detect_institution_kind("or.id.example.test"), None);
        assert_eq!(detect_institution_kind("example.co.id"), None);
    }

    #[test]
    fn detects_non_root_subpath_or_query() {
        assert!(!has_non_root_path("https://kampus.ac.id/"));
        assert!(!has_non_root_path("https://kampus.ac.id"));
        assert!(!has_non_root_path("https://kampus.ac.id/index.php"));
        assert!(!has_non_root_path("https://kampus.ac.id/index.html"));
        assert!(has_non_root_path("https://kampus.ac.id/wp-content/promo/"));
        assert!(has_non_root_path("https://pemda.go.id/?p=slot"));
        assert!(has_non_root_path("https://yayasan.or.id/assets/page.php"));
    }

    proptest! {
        #[test]
        fn canonicalization_is_idempotent(
            host in "[a-z]{2,10}\\.[a-z]{2,5}",
            path in "/[a-z0-9/_-]{0,20}",
            qkey in "[a-z]{1,6}",
            qval in "[a-z0-9]{1,8}"
        ) {
            let shared = HashSet::new();
            let raw = format!("HTTPS://{}:443{}?{}={}&utm_source=x#frag", host.to_uppercase(), path, qkey, qval);
            let once = canonicalize_url(&raw, &shared).unwrap();
            let twice = canonicalize_url(&once.url, &shared).unwrap();
            prop_assert_eq!(once.url, twice.url);
            prop_assert_eq!(once.site_key, twice.site_key);
        }
    }
}
