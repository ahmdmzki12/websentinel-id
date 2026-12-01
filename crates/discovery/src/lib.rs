pub mod certstream;

use anyhow::{Context, Result};
use reqwest::header::USER_AGENT;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Duration;
use websentinel_core::{AppConfig, SourceKind};
use websentinel_db::models::{LexiconTermRow, SourceRow};
use websentinel_extractors::LexiconEngine;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredCandidate {
    pub url: String,
    pub matched_term: Option<String>,
    pub context: serde_json::Value,
}

/// Dispatch discovery execution for a scheduled source without calling LLM or fetching pages (FR-1.3).
pub async fn run_source_discovery(
    source: &SourceRow,
    lexicon: &LexiconEngine,
    lexicon_rows: &[LexiconTermRow],
    cfg: &AppConfig,
) -> Result<Vec<DiscoveredCandidate>> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(format!("WebSentinelBot/0.1 (+{})", cfg.user_agent_contact))
        .build()?;

    match source.kind {
        SourceKind::CtStream => discover_ct_crtsh(&http, source, lexicon).await,
        SourceKind::SearchApi => discover_search_api(&http, source, lexicon_rows, cfg).await,
        SourceKind::ThreatFeed => discover_threat_feeds(&http, source, cfg).await,
        SourceKind::LinkMining => discover_link_mining(&http, source).await,
        SourceKind::Manual | SourceKind::Redirect => Ok(vec![]),
    }
}

/// Poll Certificate Transparency logs via crt.sh JSON API and filter host/SAN via LexiconEngine (A.1).
/// When `config.mode == "certstream"`, realtime ingestion is handled by the background CertStream WebSocket
/// listener; crt.sh polling only runs if explicit fallback `patterns` are configured.
async fn discover_ct_crtsh(
    http: &reqwest::Client,
    source: &SourceRow,
    lexicon: &LexiconEngine,
) -> Result<Vec<DiscoveredCandidate>> {
    let mode = source
        .config
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("crt_sh");
    if mode == "certstream" {
        tracing::debug!(source = %source.name, "Source is in realtime certstream mode; handled by WebSocket listener");
        return Ok(vec![]);
    }
    let patterns: Vec<String> = source
        .config
        .get("patterns")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_else(|| {
            std::env::var("CT_DEFAULT_PATTERNS")
                .ok()
                .map(|raw| {
                    raw.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        });

    if patterns.is_empty() {
        tracing::info!(source = %source.name, "No CT patterns configured; skipping crt.sh poll");
        return Ok(vec![]);
    }

    let mut seen_hosts = HashSet::new();
    let mut out = Vec::new();

    for pat in patterns.into_iter().take(5) {
        let encoded = url::form_urlencoded::byte_serialize(pat.as_bytes()).collect::<String>();
        let url = format!("https://crt.sh/?q={encoded}&output=json&exclude=expired");
        let resp = match http.get(&url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                tracing::warn!(pattern = %pat, status = %r.status(), "crt.sh returned non-200");
                continue;
            }
            Err(e) => {
                tracing::warn!(pattern = %pat, error = %e, "crt.sh request failed");
                continue;
            }
        };

        let entries: Vec<serde_json::Value> = resp.json().await.unwrap_or_default();
        for entry in entries.into_iter().take(150) {
            let name_val = entry
                .get("name_value")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            for line in name_val.lines() {
                let host = line.trim().trim_start_matches("*.").to_ascii_lowercase();
                if host.is_empty() || !host.contains('.') || !seen_hosts.insert(host.clone()) {
                    continue;
                }
                if let Some(matched) = lexicon.match_host(&host) {
                    out.push(DiscoveredCandidate {
                        url: format!("https://{host}/"),
                        matched_term: Some(matched),
                        context: serde_json::json!({
                            "ct_pattern": pat,
                            "issuer": entry.get("issuer_name").and_then(|v| v.as_str())
                        }),
                    });
                }
            }
        }
    }

    Ok(out)
}

/// Query configured Search API (Serper / Brave / Google CSE / Diffbot KG DQL) with search_query lexicon terms.
async fn discover_search_api(
    http: &reqwest::Client,
    source: &SourceRow,
    lexicon_rows: &[LexiconTermRow],
    cfg: &AppConfig,
) -> Result<Vec<DiscoveredCandidate>> {
    let provider = source
        .config
        .get("provider")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| cfg.search_api_provider.to_ascii_lowercase());

    if provider == "diffbot" || provider == "diffbot_web" || provider == "diffbot_dql" {
        return discover_diffbot_search(http, source, lexicon_rows, cfg).await;
    }

    let Some(api_key) = cfg.search_api_key.as_deref() else {
        tracing::info!(source = %source.name, "SEARCH_API_KEY not configured; skipping search_api run");
        return Ok(vec![]);
    };

    let queries: Vec<&str> = lexicon_rows
        .iter()
        .filter(|t| t.is_active && t.applies_to.iter().any(|a| a == "search_query"))
        .map(|t| t.term.as_str())
        .take(6)
        .collect();

    let mut out = Vec::new();

    for q in queries {
        if provider == "serper" {
            let resp = http
                .post("https://google.serper.dev/search")
                .header("X-API-KEY", api_key)
                .json(&serde_json::json!({ "q": q, "gl": "id", "hl": "id", "num": 10 }))
                .send()
                .await
                .context("serper search request failed")?;
            if resp.status().is_success() {
                let body: serde_json::Value = resp.json().await.unwrap_or_default();
                if let Some(items) = body.get("organic").and_then(|v| v.as_array()) {
                    for item in items {
                        if let Some(link) = item.get("link").and_then(|v| v.as_str()) {
                            out.push(DiscoveredCandidate {
                                url: link.to_string(),
                                matched_term: Some(q.to_string()),
                                context: serde_json::json!({
                                    "provider": "serper",
                                    "title": item.get("title")
                                }),
                            });
                        }
                    }
                }
            }
        } else if provider == "brave" {
            let resp = http
                .get("https://api.search.brave.com/res/v1/web/search")
                .header("X-Subscription-Token", api_key)
                .query(&[("q", q), ("country", "ID"), ("count", "10")])
                .send()
                .await
                .context("brave search request failed")?;
            if resp.status().is_success() {
                let body: serde_json::Value = resp.json().await.unwrap_or_default();
                if let Some(items) = body
                    .pointer("/web/results")
                    .and_then(|v| v.as_array())
                {
                    for item in items {
                        if let Some(link) = item.get("url").and_then(|v| v.as_str()) {
                            out.push(DiscoveredCandidate {
                                url: link.to_string(),
                                matched_term: Some(q.to_string()),
                                context: serde_json::json!({ "provider": "brave" }),
                            });
                        }
                    }
                }
            }
        } else if provider == "google_cse" {
            if let Some(cx) = cfg.search_api_cx.as_deref() {
                let resp = http
                    .get("https://www.googleapis.com/customsearch/v1")
                    .query(&[("key", api_key), ("cx", cx), ("q", q), ("gl", "id")])
                    .send()
                    .await
                    .context("google cse request failed")?;
                if resp.status().is_success() {
                    let body: serde_json::Value = resp.json().await.unwrap_or_default();
                    if let Some(items) = body.get("items").and_then(|v| v.as_array()) {
                        for item in items {
                            if let Some(link) = item.get("link").and_then(|v| v.as_str()) {
                                out.push(DiscoveredCandidate {
                                    url: link.to_string(),
                                    matched_term: Some(q.to_string()),
                                    context: serde_json::json!({ "provider": "google_cse" }),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(out)
}

/// Query Diffbot Web Search (`https://llm.diffbot.com/api/v1/web_search`) and/or Knowledge Graph DQL
/// (`https://kg.diffbot.com/kg/v3/dql`) for indexed gambling/phishing/hacked-domain pages.
async fn discover_diffbot_search(
    http: &reqwest::Client,
    source: &SourceRow,
    lexicon_rows: &[LexiconTermRow],
    cfg: &AppConfig,
) -> Result<Vec<DiscoveredCandidate>> {
    let Some(token) = cfg
        .diffbot_token
        .as_deref()
        .or(cfg.search_api_key.as_deref())
        .filter(|t| !t.trim().is_empty())
    else {
        tracing::info!(
            source = %source.name,
            "DIFFBOT_TOKEN not configured; skipping Diffbot search run"
        );
        return Ok(vec![]);
    };

    let mode = source
        .config
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("both");
    let dql_type = source
        .config
        .get("dql_type")
        .and_then(|v| v.as_str())
        .unwrap_or("Article");

    let mut queries: Vec<String> = lexicon_rows
        .iter()
        .filter(|t| t.is_active && t.applies_to.iter().any(|a| a == "search_query"))
        .map(|t| t.term.clone())
        .take(6)
        .collect();
    if queries.is_empty() {
        queries = std::env::var("SEARCH_DEFAULT_QUERIES")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
    }
    if queries.is_empty() {
        tracing::info!(source = %source.name, "No search_query lexicon terms configured; skipping Diffbot search");
        return Ok(vec![]);
    }

    let mut out = Vec::new();
    let mut seen_urls = HashSet::new();

    // 1. Diffbot Live Web Search API (finds open web + freshly injected hacked subfolders)
    if mode != "dql" {
        for q in &queries {
            let resp = http
                .get("https://llm.diffbot.com/api/v1/web_search")
                .bearer_auth(token)
                .query(&[
                    ("text", q.as_str()),
                    ("size", "15"),
                    ("snippet_length", "short"),
                ])
                .header("Accept", "application/json")
                .send()
                .await;

            match resp {
                Ok(r) if r.status().is_success() => {
                    let body: serde_json::Value = r.json().await.unwrap_or_default();
                    for cand in parse_diffbot_web_search_response(&body, q) {
                        if seen_urls.insert(cand.url.clone()) {
                            out.push(cand);
                        }
                    }
                }
                Ok(r) => {
                    let status = r.status();
                    let err_body = r.text().await.unwrap_or_default();
                    tracing::warn!(status = %status, body = %err_body.chars().take(200).collect::<String>(), "Diffbot Web Search API non-200");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "Diffbot Web Search request failed");
                }
            }
        }
    }

    // 2. Diffbot Knowledge Graph DQL API
    if mode == "dql" || mode == "both" {
        for q in queries.iter().take(4) {
            let clean = q
                .trim()
                .replace("site:.ac.id", "")
                .replace("site:.go.id", "")
                .replace("site:.or.id", "")
                .replace("site:.sch.id", "")
                .replace("site:", "")
                .replace('"', " ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if clean.is_empty() {
                continue;
            }
            let dql_query = format!("type:{dql_type} text:\"{clean}\"");
            let resp = http
                .get("https://kg.diffbot.com/kg/v3/dql")
                .query(&[("token", token), ("query", &dql_query), ("size", "15")])
                .header("Accept", "application/json")
                .send()
                .await;

            match resp {
                Ok(r) if r.status().is_success() => {
                    let body: serde_json::Value = r.json().await.unwrap_or_default();
                    for cand in parse_diffbot_dql_response(&body, q) {
                        if seen_urls.insert(cand.url.clone()) {
                            out.push(cand);
                        }
                    }
                }
                Ok(r) => {
                    let status = r.status();
                    let err_body = r.text().await.unwrap_or_default();
                    tracing::warn!(status = %status, body = %err_body.chars().take(200).collect::<String>(), "Diffbot DQL API non-200");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "Diffbot DQL request failed");
                }
            }
        }
    }

    Ok(out)
}

pub fn parse_diffbot_web_search_response(
    body: &serde_json::Value,
    matched_term: &str,
) -> Vec<DiscoveredCandidate> {
    let mut out = Vec::new();
    let Some(items) = body
        .get("search_results")
        .or_else(|| body.get("results"))
        .and_then(|v| v.as_array())
    else {
        return out;
    };
    for item in items {
        let url_opt = item
            .get("pageUrl")
            .or_else(|| item.get("url"))
            .or_else(|| item.get("link"))
            .and_then(|v| v.as_str())
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"));

        if let Some(url) = url_opt {
            out.push(DiscoveredCandidate {
                url: url.to_string(),
                matched_term: Some(matched_term.to_string()),
                context: serde_json::json!({
                    "provider": "diffbot_web_search",
                    "title": item.get("title"),
                    "score": item.get("score"),
                    "date": item.get("date")
                }),
            });
        }
    }
    out
}

pub fn parse_diffbot_dql_response(
    body: &serde_json::Value,
    matched_term: &str,
) -> Vec<DiscoveredCandidate> {
    let mut out = Vec::new();
    let Some(items) = body.get("data").and_then(|v| v.as_array()) else {
        return out;
    };
    for item in items {
        let Some(ent) = item.get("entity") else {
            continue;
        };
        let url_opt = ent
            .get("resolvedPageUrl")
            .or_else(|| ent.get("pageUrl"))
            .or_else(|| ent.get("homepageUri"))
            .or_else(|| ent.get("origin"))
            .and_then(|v| v.as_str())
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"));

        if let Some(url) = url_opt {
            out.push(DiscoveredCandidate {
                url: url.to_string(),
                matched_term: Some(matched_term.to_string()),
                context: serde_json::json!({
                    "provider": "diffbot_dql",
                    "title": ent.get("title").or_else(|| ent.get("name")),
                    "diffbot_uri": ent.get("diffbotUri"),
                    "score": item.get("score")
                }),
            });
        }
    }
    out
}

/// Import public phishing/malware threat feeds (URLhaus recent online & OpenPhish community feed).
async fn discover_threat_feeds(
    http: &reqwest::Client,
    source: &SourceRow,
    cfg: &AppConfig,
) -> Result<Vec<DiscoveredCandidate>> {
    let feeds: Vec<String> = source
        .config
        .get("feeds")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_else(|| vec!["openphish".into(), "urlhaus_recent".into()]);

    let mut out = Vec::new();
    for feed in feeds {
        if feed == "openphish" {
            if let Ok(resp) = http
                .get("https://openphish.com/feed.txt")
                .header(USER_AGENT, format!("WebSentinelBot/0.1 (+{})", cfg.user_agent_contact))
                .send()
                .await
            {
                if resp.status().is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    for line in body.lines().take(100) {
                        let u = line.trim();
                        if u.starts_with("http://") || u.starts_with("https://") {
                            out.push(DiscoveredCandidate {
                                url: u.to_string(),
                                matched_term: Some("openphish".into()),
                                context: serde_json::json!({ "feed": "openphish" }),
                            });
                        }
                    }
                }
            }
        } else if feed == "urlhaus_recent" {
            let mut req = http.get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/");
            if let Some(key) = cfg.urlhaus_auth_key.as_deref() {
                req = req.header("Auth-Key", key);
            }
            if let Ok(resp) = req.send().await {
                if resp.status().is_success() {
                    let body: serde_json::Value = resp.json().await.unwrap_or_default();
                    if let Some(urls) = body.get("urls").and_then(|v| v.as_array()) {
                        for item in urls.iter().take(100) {
                            if let Some(u) = item.get("url").and_then(|v| v.as_str()) {
                                out.push(DiscoveredCandidate {
                                    url: u.to_string(),
                                    matched_term: Some("urlhaus".into()),
                                    context: serde_json::json!({
                                        "feed": "urlhaus",
                                        "threat": item.get("threat")
                                    }),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(out)
}

async fn discover_link_mining(
    _http: &reqwest::Client,
    source: &SourceRow,
) -> Result<Vec<DiscoveredCandidate>> {
    // Optional public feed URLs provided via source.config.urls
    let urls = source
        .config
        .get("urls")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|u| DiscoveredCandidate {
                    url: u.to_string(),
                    matched_term: Some("link_mining".into()),
                    context: serde_json::json!({ "source": source.name }),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(urls)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_diffbot_dql_candidates_cleanly() {
        let sample = serde_json::json!({
            "hits": 2,
            "data": [
                {
                    "score": 0.94,
                    "entity": {
                        "type": "Article",
                        "title": "Link Slot Gacor Maxwin Hari Ini",
                        "pageUrl": "https://slot88-demo.xyz/promo",
                        "diffbotUri": "https://www.diffbot.com/entity/abc"
                    }
                },
                {
                    "score": 0.81,
                    "entity": {
                        "type": "Organization",
                        "name": "Bandar Demo",
                        "homepageUri": "https://togel-demo.site/"
                    }
                }
            ]
        });

        let cands = parse_diffbot_dql_response(&sample, "slot gacor");
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].url, "https://slot88-demo.xyz/promo");
        assert_eq!(cands[1].url, "https://togel-demo.site/");
        assert_eq!(cands[0].matched_term.as_deref(), Some("slot gacor"));
    }

    #[test]
    fn parses_diffbot_web_search_candidates_cleanly() {
        let sample = serde_json::json!({
            "query": ["slot", "gacor"],
            "search_results": [
                {
                    "score": 0.912,
                    "pageUrl": "https://seashellmotel.org/rates/",
                    "title": "TOPSLOT88: Situs Platform Slot Gacor",
                    "content": "Deposit pakai pulsa tanpa potongan..."
                }
            ],
            "timeMs": 240
        });
        let cands = parse_diffbot_web_search_response(&sample, "slot gacor");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].url, "https://seashellmotel.org/rates/");
        assert_eq!(cands[0].matched_term.as_deref(), Some("slot gacor"));
    }
}
