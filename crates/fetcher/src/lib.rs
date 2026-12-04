pub mod browser;
pub mod hackathon;
pub mod metadata;
pub mod ssrf;
pub mod storage;

use crate::metadata::{DnsMetadata, TlsMetadata};
use crate::ssrf::{SsrfError, resolve_and_validate};
use futures::StreamExt;
use reqwest::header::{ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, LOCATION, REFERER, USER_AGENT};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use url::Url;
use websentinel_core::FetchProfile;

pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchOutcome {
    pub requested_url: String,
    pub final_url: Option<String>,
    pub http_status: Option<i16>,
    pub error_code: Option<String>,
    pub redirect_chain: Vec<String>,
    pub response_headers: HashMap<String, String>,
    pub raw_html: Option<Vec<u8>>,
    pub bytes_downloaded: usize,
    pub duration_ms: i32,
    pub pinned_addr: Option<SocketAddr>,
    pub dns: Option<DnsMetadata>,
    pub tls: Option<TlsMetadata>,
}

impl FetchOutcome {
    pub fn is_transient_error(&self) -> bool {
        matches!(
            self.error_code.as_deref(),
            Some("connect_timeout" | "http_5xx")
        )
    }

    pub fn is_permanent_error(&self) -> bool {
        self.error_code.is_some() && !self.is_transient_error()
    }
}

#[derive(Debug, Clone)]
pub struct HttpFetcher {
    pub user_agent_desktop: String,
    pub user_agent_mobile: String,
    pub user_agent_mobile_google_ref: String,
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
    pub allow_loopback_for_tests: bool,
}

impl HttpFetcher {
    pub fn new(contact_url: &str) -> Self {
        Self {
            user_agent_desktop: format!("WebSentinelBot/0.1 (+{contact_url})"),
            user_agent_mobile: format!(
                "Mozilla/5.0 (Linux; Android 14; Mobile) WebSentinelBot/0.1 (+{contact_url})"
            ),
            user_agent_mobile_google_ref: format!(
                "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 WebSentinelBot/0.1 (+{contact_url})"
            ),
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(15),
            max_redirects: MAX_REDIRECTS,
            max_body_bytes: MAX_BODY_BYTES,
            allow_loopback_for_tests: false,
        }
    }

    pub fn with_runtime_limits(
        contact_url: &str,
        connect_timeout_secs: u64,
        total_timeout_secs: u64,
        max_redirects: usize,
        max_body_kb: usize,
    ) -> Self {
        let mut f = Self::new(contact_url);
        f.connect_timeout = Duration::from_secs(connect_timeout_secs.clamp(2, 30));
        f.total_timeout = Duration::from_secs(total_timeout_secs.clamp(5, 60));
        f.max_redirects = max_redirects.min(10);
        f.max_body_bytes = max_body_kb.clamp(128, 10240) * 1024;
        f
    }

    /// Passive GET fetch with per-hop SSRF validation + IP pinning (FR-3.1, FR-3.2).
    pub async fn fetch(&self, raw_url: &str, mobile_profile: bool) -> FetchOutcome {
        let profile = if mobile_profile {
            FetchProfile::Mobile
        } else {
            FetchProfile::Desktop
        };
        self.fetch_with_profile(raw_url, profile).await
    }

    /// Passive GET fetch for a specific client profile (Desktop, Mobile, or MobileGoogleRef).
    /// Always validates SSRF and pins the resolved IP on every redirect hop.
    pub async fn fetch_with_profile(&self, raw_url: &str, profile: FetchProfile) -> FetchOutcome {
        let start = Instant::now();
        let mut current = match Url::parse(raw_url) {
            Ok(u) => u,
            Err(_) => {
                return self.err_outcome(raw_url, vec![], "ssrf_blocked", start);
            }
        };

        let mut chain = vec![current.to_string()];
        let (ua, referer, accept_lang) = match profile {
            FetchProfile::Desktop => (
                &self.user_agent_desktop,
                None,
                "id-ID,id;q=0.9",
            ),
            FetchProfile::Mobile => (
                &self.user_agent_mobile,
                None,
                "id-ID,id;q=0.9",
            ),
            FetchProfile::MobileGoogleRef => (
                &self.user_agent_mobile_google_ref,
                Some("https://www.google.com/"),
                "id-ID,id;q=0.9,en-US;q=0.8",
            ),
        };

        for hop in 0..=self.max_redirects {
            let (host, pinned_addr, _ips) =
                match resolve_and_validate(&current, self.allow_loopback_for_tests).await {
                    Ok(v) => v,
                    Err(SsrfError::DnsResolutionFailed(_)) => {
                        return self.err_outcome(raw_url, chain, "dns_nxdomain", start);
                    }
                    Err(_) => {
                        return self.err_outcome(raw_url, chain, "ssrf_blocked", start);
                    }
                };

            let client = match reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(self.connect_timeout)
                .timeout(self.total_timeout)
                .resolve(&host, pinned_addr)
                .build()
            {
                Ok(c) => c,
                Err(_) => return self.err_outcome(raw_url, chain, "tls_error", start),
            };

            let mut req = client
                .get(current.clone())
                .header(USER_AGENT, ua)
                .header(ACCEPT_LANGUAGE, accept_lang)
                .header(ACCEPT, "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1");
            if let Some(ref_hdr) = referer {
                req = req.header(REFERER, ref_hdr);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    let code = if e.is_timeout() {
                        "connect_timeout"
                    } else if e.is_connect() {
                        let msg = e.to_string().to_lowercase();
                        if msg.contains("tls") || msg.contains("certificate") || msg.contains("ssl") {
                            "tls_error"
                        } else {
                            "connect_timeout"
                        }
                    } else {
                        "tls_error"
                    };
                    return self.err_outcome(raw_url, chain, code, start);
                }
            };

            let status = resp.status();
            let status_code = status.as_u16() as i16;

            if status.is_redirection() {
                if hop >= self.max_redirects {
                    return FetchOutcome {
                        requested_url: raw_url.to_string(),
                        final_url: Some(current.to_string()),
                        http_status: Some(status_code),
                        error_code: Some("http_4xx".to_string()),
                        redirect_chain: chain,
                        response_headers: HashMap::new(),
                        raw_html: None,
                        bytes_downloaded: 0,
                        duration_ms: start.elapsed().as_millis() as i32,
                        pinned_addr: Some(pinned_addr),
                        dns: None,
                        tls: None,
                    };
                }
                if let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                    match current.join(loc) {
                        Ok(next_url) => {
                            let sch = next_url.scheme().to_ascii_lowercase();
                            if sch != "http" && sch != "https" {
                                return self.err_outcome(raw_url, chain, "ssrf_blocked", start);
                            }
                            chain.push(next_url.to_string());
                            current = next_url;
                            continue;
                        }
                        Err(_) => {
                            return self.err_outcome(raw_url, chain, "ssrf_blocked", start);
                        }
                    }
                }
            }

            let mut headers_map = HashMap::new();
            for (k, v) in resp.headers() {
                if let Ok(val) = v.to_str() {
                    headers_map.insert(k.as_str().to_lowercase(), val.to_string());
                }
            }

            if status.is_client_error() {
                return FetchOutcome {
                    requested_url: raw_url.to_string(),
                    final_url: Some(current.to_string()),
                    http_status: Some(status_code),
                    error_code: Some("http_4xx".to_string()),
                    redirect_chain: chain,
                    response_headers: headers_map,
                    raw_html: None,
                    bytes_downloaded: 0,
                    duration_ms: start.elapsed().as_millis() as i32,
                    pinned_addr: Some(pinned_addr),
                    dns: None,
                    tls: None,
                };
            }

            if status.is_server_error() {
                return FetchOutcome {
                    requested_url: raw_url.to_string(),
                    final_url: Some(current.to_string()),
                    http_status: Some(status_code),
                    error_code: Some("http_5xx".to_string()),
                    redirect_chain: chain,
                    response_headers: headers_map,
                    raw_html: None,
                    bytes_downloaded: 0,
                    duration_ms: start.elapsed().as_millis() as i32,
                    pinned_addr: Some(pinned_addr),
                    dns: None,
                    tls: None,
                };
            }

            // Enforce text/html only (FR-3.1)
            let ct = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !ct.is_empty() && !ct.contains("text/html") && !ct.contains("application/xhtml+xml") {
                return FetchOutcome {
                    requested_url: raw_url.to_string(),
                    final_url: Some(current.to_string()),
                    http_status: Some(status_code),
                    error_code: Some("non_html".to_string()),
                    redirect_chain: chain,
                    response_headers: headers_map,
                    raw_html: None,
                    bytes_downloaded: 0,
                    duration_ms: start.elapsed().as_millis() as i32,
                    pinned_addr: Some(pinned_addr),
                    dns: None,
                    tls: None,
                };
            }

            if let Some(len) = resp.content_length() {
                if len as usize > self.max_body_bytes {
                    return FetchOutcome {
                        requested_url: raw_url.to_string(),
                        final_url: Some(current.to_string()),
                        http_status: Some(status_code),
                        error_code: Some("too_large".to_string()),
                        redirect_chain: chain,
                        response_headers: headers_map,
                        raw_html: None,
                        bytes_downloaded: 0,
                        duration_ms: start.elapsed().as_millis() as i32,
                        pinned_addr: Some(pinned_addr),
                        dns: None,
                        tls: None,
                    };
                }
            }

            let mut body = Vec::new();
            let mut stream = resp.bytes_stream();
            while let Some(chunk_res) = stream.next().await {
                match chunk_res {
                    Ok(chunk) => {
                        if body.len() + chunk.len() > self.max_body_bytes {
                            return FetchOutcome {
                                requested_url: raw_url.to_string(),
                                final_url: Some(current.to_string()),
                                http_status: Some(status_code),
                                error_code: Some("too_large".to_string()),
                                redirect_chain: chain,
                                response_headers: headers_map,
                                raw_html: None,
                                bytes_downloaded: body.len(),
                                duration_ms: start.elapsed().as_millis() as i32,
                                pinned_addr: Some(pinned_addr),
                                dns: None,
                                tls: None,
                            };
                        }
                        body.extend_from_slice(&chunk);
                    }
                    Err(_) => {
                        return self.err_outcome(raw_url, chain, "connect_timeout", start);
                    }
                }
            }

            let bytes_downloaded = body.len();
            return FetchOutcome {
                requested_url: raw_url.to_string(),
                final_url: Some(current.to_string()),
                http_status: Some(status_code),
                error_code: None,
                redirect_chain: chain,
                response_headers: headers_map,
                raw_html: Some(body),
                bytes_downloaded,
                duration_ms: start.elapsed().as_millis() as i32,
                pinned_addr: Some(pinned_addr),
                dns: None,
                tls: None,
            };
        }

        self.err_outcome(raw_url, chain, "http_4xx", start)
    }

    fn err_outcome(
        &self,
        requested_url: &str,
        chain: Vec<String>,
        code: &str,
        start: Instant,
    ) -> FetchOutcome {
        FetchOutcome {
            requested_url: requested_url.to_string(),
            final_url: chain.last().cloned(),
            http_status: None,
            error_code: Some(code.to_string()),
            redirect_chain: chain,
            response_headers: HashMap::new(),
            raw_html: None,
            bytes_downloaded: 0,
            duration_ms: start.elapsed().as_millis() as i32,
            pinned_addr: None,
            dns: None,
            tls: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn blocks_redirect_to_aws_metadata_ip() {
        let server = MockServer::start().await;
        Mock::given(path("/start"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "http://169.254.169.254/latest/meta-data/"),
            )
            .mount(&server)
            .await;

        let mut fetcher = HttpFetcher::new("https://websentinel.id/bot");
        // Allow localhost ONLY for the initial mock server; 169.254.169.254 is NOT loopback so it MUST be blocked!
        fetcher.allow_loopback_for_tests = true;

        let out = fetcher.fetch(&format!("{}/start", server.uri()), false).await;
        assert_eq!(out.error_code.as_deref(), Some("ssrf_blocked"));
        assert!(out.raw_html.is_none());
    }

    #[tokio::test]
    async fn rejects_non_html_and_oversized_responses() {
        let server = MockServer::start().await;
        Mock::given(path("/app.apk"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(vec![0u8; 64])
                    .insert_header("Content-Type", "application/vnd.android.package-archive"),
            )
            .mount(&server)
            .await;

        Mock::given(path("/huge"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(vec![b'a'; MAX_BODY_BYTES + 1024])
                    .insert_header("Content-Type", "text/html; charset=utf-8"),
            )
            .mount(&server)
            .await;

        let mut fetcher = HttpFetcher::new("https://websentinel.id/bot");
        fetcher.allow_loopback_for_tests = true;

        let apk_res = fetcher.fetch(&format!("{}/app.apk", server.uri()), false).await;
        assert_eq!(apk_res.error_code.as_deref(), Some("non_html"));

        let huge_res = fetcher.fetch(&format!("{}/huge", server.uri()), false).await;
        assert_eq!(huge_res.error_code.as_deref(), Some("too_large"));
    }

    #[tokio::test]
    async fn rejects_file_and_gopher_schemes() {
        let fetcher = HttpFetcher::new("https://websentinel.id/bot");
        assert_eq!(
            fetcher.fetch("file:///etc/passwd", false).await.error_code.as_deref(),
            Some("ssrf_blocked")
        );
        assert_eq!(
            fetcher.fetch("gopher://127.0.0.1:6379/_INFO", false).await.error_code.as_deref(),
            Some("ssrf_blocked")
        );
    }

    #[tokio::test]
    async fn mobile_google_ref_profile_reveals_cloaked_response() {
        use wiremock::matchers::{header, header_regex};

        let server = MockServer::start().await;
        Mock::given(path("/promo"))
            .and(header("referer", "https://www.google.com/"))
            .and(header_regex("user-agent", "Android 14.*Mobile"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(
                    "<html><title>Cloaked Target</title><body>Hidden content revealed</body></html>",
                    "text/html; charset=utf-8",
                ),
            )
            .mount(&server)
            .await;

        Mock::given(path("/promo"))
            .respond_with(
                ResponseTemplate::new(404).set_body_raw(
                    "<html><title>Not Found</title><body>404</body></html>",
                    "text/html; charset=utf-8",
                ),
            )
            .mount(&server)
            .await;

        let mut fetcher = HttpFetcher::new("https://websentinel.id/bot");
        fetcher.allow_loopback_for_tests = true;
        let url = format!("{}/promo", server.uri());

        let desktop = fetcher.fetch_with_profile(&url, FetchProfile::Desktop).await;
        assert_eq!(desktop.http_status, Some(404));
        assert_eq!(desktop.error_code.as_deref(), Some("http_4xx"));

        let mobile_ref = fetcher
            .fetch_with_profile(&url, FetchProfile::MobileGoogleRef)
            .await;
        assert_eq!(mobile_ref.http_status, Some(200));
        assert!(mobile_ref.error_code.is_none());
        let body = String::from_utf8_lossy(mobile_ref.raw_html.as_deref().unwrap_or_default());
        assert!(body.contains("Hidden content revealed"));
    }
}
