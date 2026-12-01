use crate::DiscoveredCandidate;
use futures::{SinkExt, StreamExt};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, mpsc, watch};
use tokio_tungstenite::connect_async_with_config;
use tungstenite::Message;
use tungstenite::protocol::WebSocketConfig;
use websentinel_core::normalize::{AllowlistEntry, detect_mixed_script};
use websentinel_core::{detect_institution_kind, matches_allowlist};
use websentinel_extractors::LexiconEngine;

pub const DEFAULT_CERTSTREAM_WS_URL: &str = "wss://certstream.calidog.io";
pub const MAX_WS_MESSAGE_BYTES: usize = 256 * 1024;
pub const LOCAL_DEDUPE_CAPACITY: usize = 100_000;
const LOCAL_DEDUPE_TTL: Duration = Duration::from_secs(6 * 3600);

const RISKY_TLDS: &[&str] = &[
    ".xyz",
    ".site",
    ".online",
    ".top",
    ".click",
    ".vip",
    ".live",
    ".fun",
    ".buzz",
    ".shop",
    ".club",
    ".cc",
    ".icu",
    ".pages.dev",
    ".workers.dev",
    ".vercel.app",
    ".netlify.app",
];

#[derive(Debug, Clone)]
pub struct CertStreamConfig {
    pub ws_url: String,
    pub min_score: u8,
    pub batch_max: usize,
    pub batch_window_ms: u64,
    pub reconnect_max_secs: u64,
    pub tld_blocklist: Vec<String>,
}

impl Default for CertStreamConfig {
    fn default() -> Self {
        Self {
            ws_url: DEFAULT_CERTSTREAM_WS_URL.to_string(),
            min_score: 2,
            batch_max: 50,
            batch_window_ms: 2_000,
            reconnect_max_secs: 60,
            tld_blocklist: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefilterHit {
    pub host: String,
    pub score: u8,
    pub signals: Vec<String>,
    pub matched_term: String,
}

#[derive(Debug, Clone)]
pub enum CertStreamEvent {
    Connected {
        ws_url: String,
    },
    Reconnecting {
        ws_url: String,
        backoff_secs: u64,
        error: String,
    },
    Batch {
        candidates: Vec<DiscoveredCandidate>,
    },
    Summary {
        seen: u64,
        passed: u64,
        dropped_allowlist: u64,
        dropped_dedupe: u64,
        dropped_score: u64,
    },
}

/// Normalize a SAN entry from a CT certificate (strip leading `*.`, trailing `.`, lowercase).
pub fn normalize_san_host(raw: &str) -> Option<String> {
    let mut host = raw.trim().to_ascii_lowercase();
    while let Some(stripped) = host.strip_prefix("*.") {
        host = stripped.to_string();
    }
    host = host.trim_end_matches('.').to_string();
    if host.is_empty()
        || !host.contains('.')
        || host.contains('*')
        || host.contains(' ')
        || host.contains('/')
        || host.len() > 253
    {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(host)
}

/// Pure, O(1), zero-I/O prefilter evaluated on every SAN emitted by CertStream before touching DB or fetcher.
pub fn prefilter_domain(
    raw_host: &str,
    lexicon: &LexiconEngine,
    allowlist: &[AllowlistEntry],
    cfg: &CertStreamConfig,
) -> Result<Option<PrefilterHit>, &'static str> {
    let Some(host) = normalize_san_host(raw_host) else {
        return Err("invalid_host");
    };

    for blocked_tld in &cfg.tld_blocklist {
        let norm = blocked_tld.trim().trim_start_matches('.').to_ascii_lowercase();
        if !norm.is_empty() && (host == norm || host.ends_with(&format!(".{norm}"))) {
            return Err("tld_blocklist");
        }
    }

    let lex_match = lexicon.match_host(&host);

    // Protect allowlisted domains; only allow an institutional host if a clear lexicon hit appears on a subdomain label.
    if matches_allowlist(&host, allowlist) {
        let is_inst_sub_hit = detect_institution_kind(&host).is_some() && lex_match.is_some();
        if !is_inst_sub_hit {
            return Err("allowlist");
        }
    }

    let mut score: u8 = 0;
    let mut signals: Vec<String> = Vec::new();
    let mut has_semantic_indicator = false;

    if let Some(ref matched) = lex_match {
        score = score.saturating_add(1);
        signals.push(format!("lexicon:{matched}"));
        has_semantic_indicator = true;
    }

    // Inspect non-TLD labels for trailing digits (e.g. slot88, gacor77) and chained hyphens
    let labels: Vec<&str> = host.split('.').collect();
    let inspect_labels = if labels.len() >= 2 {
        &labels[..labels.len() - 1]
    } else {
        &labels[..]
    };

    let has_trailing_digits = inspect_labels.iter().any(|lbl| {
        let digit_count = lbl.chars().rev().take_while(|c| c.is_ascii_digit()).count();
        let alpha_prefix = lbl.len().saturating_sub(digit_count);
        (1..=4).contains(&digit_count)
            && alpha_prefix >= 3
            && lbl[..alpha_prefix].chars().any(|c| c.is_ascii_alphabetic())
    });
    if has_trailing_digits {
        score = score.saturating_add(1);
        signals.push("digits_suffix".into());
    }

    let has_hyphen_chain = inspect_labels
        .iter()
        .any(|lbl| lbl.matches('-').count() >= 2);
    if has_hyphen_chain {
        score = score.saturating_add(1);
        signals.push("hyphen_chain".into());
    }

    if RISKY_TLDS.iter().any(|tld| host.ends_with(tld)) {
        score = score.saturating_add(1);
        signals.push("risky_tld".into());
    }

    let (unicode_host, _) = idna::domain_to_unicode(&host);
    if detect_mixed_script(&unicode_host) {
        score = score.saturating_add(2);
        signals.push("idn_mixed_script".into());
        has_semantic_indicator = true;
    }

    // Require at least one semantic indicator (lexicon or IDN homograph) + threshold score to prevent generic hosting FPs.
    if has_semantic_indicator && score >= cfg.min_score {
        let matched_term = format!("ct_stream:{}", signals.join("+"));
        Ok(Some(PrefilterHit {
            host,
            score,
            signals,
            matched_term,
        }))
    } else {
        Ok(None)
    }
}

/// Parse a CertStream WebSocket JSON frame and extract `(all_domains, issuer_label)`.
/// Returns `None` for heartbeats or non-certificate messages.
pub fn parse_certstream_message(raw: &str) -> Option<(Vec<String>, Option<String>)> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    if val.get("message_type").and_then(|v| v.as_str()) != Some("certificate_update") {
        return None;
    }
    let leaf = val.get("data")?.get("leaf_cert")?;
    let domains: Vec<String> = leaf
        .get("all_domains")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    if domains.is_empty() {
        return None;
    }
    let issuer = leaf
        .get("issuer")
        .and_then(|iss| {
            iss.get("O")
                .or_else(|| iss.get("CN"))
                .and_then(|v| v.as_str())
                .map(String::from)
        });
    Some((domains, issuer))
}

/// Fixed-capacity in-memory TTL dedupe cache (front-line shield before Redis/DB).
struct LocalDedupeCache {
    capacity: usize,
    ttl: Duration,
    entries: HashMap<String, Instant>,
    order: VecDeque<(String, Instant)>,
}

impl LocalDedupeCache {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity: capacity.max(128),
            ttl,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `true` if `key` is new (inserted), or `false` if already seen within TTL.
    fn insert_if_new(&mut self, key: String, now: Instant) -> bool {
        if let Some(&seen_at) = self.entries.get(&key) {
            if now.duration_since(seen_at) < self.ttl {
                return false;
            }
        }
        while self.entries.len() >= self.capacity {
            let Some((old_k, old_ts)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&old_k) == Some(&old_ts) {
                self.entries.remove(&old_k);
            }
        }
        self.entries.insert(key.clone(), now);
        self.order.push_back((key, now));
        true
    }
}

/// Long-running CertStream WebSocket listener with cheap prefiltering, batching, metrics, and exponential backoff.
pub async fn run_certstream_listener(
    cfg: CertStreamConfig,
    lexicon: Arc<RwLock<LexiconEngine>>,
    allowlist: Arc<RwLock<Vec<AllowlistEntry>>>,
    tx: mpsc::Sender<CertStreamEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut dedupe = LocalDedupeCache::new(LOCAL_DEDUPE_CAPACITY, LOCAL_DEDUPE_TTL);
    let mut backoff_secs: u64 = 1;
    let mut batch: Vec<DiscoveredCandidate> = Vec::with_capacity(cfg.batch_max.max(1));

    let mut seen_window: u64 = 0;
    let mut pass_window: u64 = 0;
    let mut drop_allowlist_window: u64 = 0;
    let mut drop_dedupe_window: u64 = 0;
    let mut drop_score_window: u64 = 0;

    let mut flush_interval = tokio::time::interval(Duration::from_millis(cfg.batch_window_ms.max(250)));
    flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut summary_interval = tokio::time::interval(Duration::from_secs(60));
    summary_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume initial immediate ticks
    flush_interval.tick().await;
    summary_interval.tick().await;

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_WS_MESSAGE_BYTES);
    ws_cfg.max_frame_size = Some(MAX_WS_MESSAGE_BYTES);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let connect_res = tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = tokio::time::timeout(
                Duration::from_secs(15),
                connect_async_with_config(&cfg.ws_url, Some(ws_cfg), false),
            ) => res,
        };

        let ws_stream = match connect_res {
            Ok(Ok((stream, _resp))) => {
                backoff_secs = 1;
                tracing::info!(ws_url = %cfg.ws_url, "CertStream WebSocket connected");
                let _ = tx
                    .send(CertStreamEvent::Connected {
                        ws_url: cfg.ws_url.clone(),
                    })
                    .await;
                stream
            }
            Ok(Err(e)) => {
                metrics::counter!("ct_ws_reconnects_total").increment(1);
                let err_msg = e.to_string();
                tracing::warn!(ws_url = %cfg.ws_url, backoff_secs, error = %err_msg, "CertStream connect failed; backing off");
                let _ = tx
                    .send(CertStreamEvent::Reconnecting {
                        ws_url: cfg.ws_url.clone(),
                        backoff_secs,
                        error: err_msg,
                    })
                    .await;
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                }
                backoff_secs = (backoff_secs * 2).min(cfg.reconnect_max_secs.max(5));
                continue;
            }
            Err(_) => {
                metrics::counter!("ct_ws_reconnects_total").increment(1);
                tracing::warn!(ws_url = %cfg.ws_url, backoff_secs, "CertStream connect timed out");
                let _ = tx
                    .send(CertStreamEvent::Reconnecting {
                        ws_url: cfg.ws_url.clone(),
                        backoff_secs,
                        error: "connect timeout".into(),
                    })
                    .await;
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                }
                backoff_secs = (backoff_secs * 2).min(cfg.reconnect_max_secs.max(5));
                continue;
            }
        };

        let (mut ws_sink, mut ws_reader) = ws_stream.split();

        let disconnect_reason: String = loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    let _ = ws_sink.close().await;
                    break "shutdown".into();
                }
                _ = flush_interval.tick() => {
                    if !batch.is_empty() {
                        let drained = std::mem::take(&mut batch);
                        if tx.send(CertStreamEvent::Batch { candidates: drained }).await.is_err() {
                            break "receiver_closed".into();
                        }
                    }
                }
                _ = summary_interval.tick() => {
                    if seen_window > 0 || pass_window > 0 {
                        let _ = tx.send(CertStreamEvent::Summary {
                            seen: seen_window,
                            passed: pass_window,
                            dropped_allowlist: drop_allowlist_window,
                            dropped_dedupe: drop_dedupe_window,
                            dropped_score: drop_score_window,
                        }).await;
                        seen_window = 0;
                        pass_window = 0;
                        drop_allowlist_window = 0;
                        drop_dedupe_window = 0;
                        drop_score_window = 0;
                    }
                }
                frame = ws_reader.next() => {
                    match frame {
                        Some(Ok(Message::Text(text))) => {
                            if text.len() > MAX_WS_MESSAGE_BYTES {
                                continue;
                            }
                            if let Some((domains, issuer)) = parse_certstream_message(&text) {
                                let san_count = domains.len();
                                let lex = lexicon.read().await;
                                let allow = allowlist.read().await;
                                let mut cert_seen = HashSet::with_capacity(san_count);
                                let now = Instant::now();

                                for raw_dom in domains {
                                    seen_window += 1;
                                    metrics::counter!("ct_seen_total").increment(1);
                                    let Some(norm_key) = normalize_san_host(&raw_dom) else {
                                        drop_score_window += 1;
                                        continue;
                                    };
                                    if !cert_seen.insert(norm_key.clone()) {
                                        drop_dedupe_window += 1;
                                        continue;
                                    }
                                    if !dedupe.insert_if_new(norm_key.clone(), now) {
                                        drop_dedupe_window += 1;
                                        continue;
                                    }

                                    match prefilter_domain(&norm_key, &lex, &allow, &cfg) {
                                        Ok(Some(hit)) => {
                                            pass_window += 1;
                                            metrics::counter!("ct_prefilter_pass_total").increment(1);
                                            batch.push(DiscoveredCandidate {
                                                url: format!("https://{}/", hit.host),
                                                matched_term: Some(hit.matched_term),
                                                context: serde_json::json!({
                                                    "mode": "certstream",
                                                    "score": hit.score,
                                                    "signals": hit.signals,
                                                    "sans": san_count,
                                                    "cert_issuer": issuer,
                                                }),
                                            });
                                        }
                                        Ok(None) => {
                                            drop_score_window += 1;
                                        }
                                        Err("allowlist") => {
                                            drop_allowlist_window += 1;
                                        }
                                        Err(_) => {
                                            drop_score_window += 1;
                                        }
                                    }
                                }
                                drop(lex);
                                drop(allow);

                                if batch.len() >= cfg.batch_max.max(1) {
                                    let drained = std::mem::take(&mut batch);
                                    if tx.send(CertStreamEvent::Batch { candidates: drained }).await.is_err() {
                                        break "receiver_closed".into();
                                    }
                                }
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            let _ = ws_sink.send(Message::Pong(payload)).await;
                        }
                        Some(Ok(Message::Close(_))) => {
                            break "server closed websocket".into();
                        }
                        Some(Ok(_)) => {}
                        Some(Err(e)) => {
                            break e.to_string();
                        }
                        None => {
                            break "websocket stream ended".into();
                        }
                    }
                }
            }
        };

        if !batch.is_empty() {
            let drained = std::mem::take(&mut batch);
            let _ = tx.send(CertStreamEvent::Batch { candidates: drained }).await;
        }

        if *shutdown_rx.borrow() || disconnect_reason == "shutdown" || disconnect_reason == "receiver_closed" {
            break;
        }

        metrics::counter!("ct_ws_reconnects_total").increment(1);
        tracing::warn!(ws_url = %cfg.ws_url, backoff_secs, reason = %disconnect_reason, "CertStream disconnected; reconnecting");
        let _ = tx
            .send(CertStreamEvent::Reconnecting {
                ws_url: cfg.ws_url.clone(),
                backoff_secs,
                error: disconnect_reason,
            })
            .await;

        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
        }
        backoff_secs = (backoff_secs * 2).min(cfg.reconnect_max_secs.max(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use websentinel_core::normalize::AllowlistMatchKind;
    use websentinel_core::{LexiconMatch, ThreatCategory};
    use websentinel_extractors::LexiconTerm;

    fn sample_lexicon() -> LexiconEngine {
        LexiconEngine::build(
            "ct-test-v1".into(),
            vec![
                LexiconTerm {
                    term: "slot".into(),
                    match_kind: LexiconMatch::Token,
                    tier: 1,
                    category: ThreatCategory::OnlineGambling,
                    applies_to: vec!["host".into(), "content".into()],
                },
                LexiconTerm {
                    term: "gacor".into(),
                    match_kind: LexiconMatch::Token,
                    tier: 1,
                    category: ThreatCategory::OnlineGambling,
                    applies_to: vec!["host".into(), "content".into()],
                },
                LexiconTerm {
                    term: "maxwin".into(),
                    match_kind: LexiconMatch::Token,
                    tier: 1,
                    category: ThreatCategory::OnlineGambling,
                    applies_to: vec!["host".into(), "content".into()],
                },
            ],
        )
    }

    fn sample_allowlist() -> Vec<AllowlistEntry> {
        vec![
            AllowlistEntry {
                pattern: "bca.co.id".into(),
                match_kind: AllowlistMatchKind::Suffix,
                reason: "bank".into(),
            },
            AllowlistEntry {
                pattern: "go.id".into(),
                match_kind: AllowlistMatchKind::Suffix,
                reason: "gov".into(),
            },
        ]
    }

    #[test]
    fn prefilter_catches_high_signal_domains_and_blocks_false_positives() {
        let lex = sample_lexicon();
        let allow = sample_allowlist();
        let cfg = CertStreamConfig::default();

        // Positives: lexicon + digits/risky_tld/hyphen_chain
        let hit1 = prefilter_domain("*.slot88-gacor.xyz", &lex, &allow, &cfg)
            .unwrap()
            .expect("should pass prefilter");
        assert_eq!(hit1.host, "slot88-gacor.xyz");
        assert!(hit1.score >= 2);
        assert!(hit1.matched_term.starts_with("ct_stream:"));

        // IDN homograph (Latin 'bc' + Cyrillic 'а' U+0430)
        let homograph_ascii =
            idna::domain_to_ascii_cow("bc\u{0430}.xyz".as_bytes(), idna::AsciiDenyList::URL)
                .unwrap()
                .into_owned();
        let hit2 = prefilter_domain(&homograph_ascii, &lex, &allow, &cfg)
            .unwrap()
            .expect("mixed script IDN should pass");
        assert!(hit2.signals.iter().any(|s| s == "idn_mixed_script"));

        // Negatives
        assert!(prefilter_domain("alphabet.com", &lex, &allow, &cfg).unwrap().is_none());
        assert!(prefilter_domain("my-cool-app-2026.pages.dev", &lex, &allow, &cfg).unwrap().is_none());
        assert_eq!(prefilter_domain("www.bca.co.id", &lex, &allow, &cfg), Err("allowlist"));
        assert_eq!(prefilter_domain("kominfo.go.id", &lex, &allow, &cfg), Err("allowlist"));
        assert_eq!(prefilter_domain("*", &lex, &allow, &cfg), Err("invalid_host"));
        assert_eq!(prefilter_domain("192.168.1.1", &lex, &allow, &cfg), Err("invalid_host"));
    }

    #[test]
    fn parses_certificate_update_and_ignores_heartbeat() {
        let heartbeat = r#"{"message_type":"heartbeat","timestamp":1700000000}"#;
        assert!(parse_certstream_message(heartbeat).is_none());

        let cert_msg = r#"{
            "message_type": "certificate_update",
            "data": {
                "leaf_cert": {
                    "all_domains": ["*.slot88.xyz", "slot88.xyz", "safe.example.com"],
                    "issuer": { "O": "Let's Encrypt", "CN": "R11" }
                }
            }
        }"#;
        let (domains, issuer) = parse_certstream_message(cert_msg).expect("should parse update");
        assert_eq!(domains.len(), 3);
        assert_eq!(issuer.as_deref(), Some("Let's Encrypt"));
    }

    #[tokio::test]
    async fn listener_streams_batches_and_reconnects_after_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Mock CertStream server: accepts 2 connections; drops after first cert to prove reconnect works
        let server_task = tokio::spawn(async move {
            // Connection 1
            let (tcp1, _) = listener.accept().await.unwrap();
            let mut ws1 = tokio_tungstenite::accept_async(tcp1).await.unwrap();
            let msg1 = r#"{"message_type":"certificate_update","data":{"leaf_cert":{"all_domains":["*.slot88-gacor.xyz","alphabet.com"],"issuer":{"O":"TestCA"}}}}"#;
            ws1.send(Message::Text(msg1.into())).await.unwrap();
            ws1.close(None).await.unwrap();

            // Connection 2 (after reconnect)
            let (tcp2, _) = listener.accept().await.unwrap();
            let mut ws2 = tokio_tungstenite::accept_async(tcp2).await.unwrap();
            let msg2 = r#"{"message_type":"certificate_update","data":{"leaf_cert":{"all_domains":["maxwin77.site","safe-blog.com"],"issuer":{"O":"TestCA2"}}}}"#;
            ws2.send(Message::Text(msg2.into())).await.unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
            let _ = ws2.close(None).await;
        });

        let cfg = CertStreamConfig {
            ws_url: format!("ws://{addr}"),
            min_score: 2,
            batch_max: 10,
            batch_window_ms: 250,
            reconnect_max_secs: 2,
            tld_blocklist: vec![],
        };
        let lex = Arc::new(RwLock::new(sample_lexicon()));
        let allow = Arc::new(RwLock::new(sample_allowlist()));
        let (tx, mut rx) = mpsc::channel(32);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_task = tokio::spawn(run_certstream_listener(cfg, lex, allow, tx, shutdown_rx));

        let mut received_urls = Vec::new();
        let mut saw_reconnect = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline && received_urls.len() < 2 {
            match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
                Ok(Some(CertStreamEvent::Batch { candidates })) => {
                    for c in candidates {
                        received_urls.push(c.url);
                    }
                }
                Ok(Some(CertStreamEvent::Reconnecting { .. })) => {
                    saw_reconnect = true;
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), client_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;

        assert!(saw_reconnect, "listener should emit Reconnecting event on drop");
        assert!(received_urls.contains(&"https://slot88-gacor.xyz/".to_string()));
        assert!(received_urls.contains(&"https://maxwin77.site/".to_string()));
        assert_eq!(received_urls.len(), 2);
    }
}
