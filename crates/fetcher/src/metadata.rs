use chrono::{DateTime, Utc};
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsMetadata {
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub ns: Vec<String>,
    pub cname: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsMetadata {
    pub issuer: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub san: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RdapIntel {
    pub registered_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub registrar: Option<String>,
    pub nameservers: Vec<String>,
    pub raw: Option<serde_json::Value>,
}

pub async fn collect_dns(host: &str) -> DnsMetadata {
    let mut meta = DnsMetadata::default();
    let resolver = crate::ssrf::build_dns_resolver()
        .unwrap_or_else(|| TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default()));

    if let Ok(resp) = tokio::time::timeout(Duration::from_secs(4), resolver.ipv4_lookup(host)).await {
        if let Ok(ips) = resp {
            meta.a = ips.iter().map(|ip| ip.to_string()).collect();
        }
    }
    if let Ok(resp) = tokio::time::timeout(Duration::from_secs(4), resolver.ipv6_lookup(host)).await {
        if let Ok(ips) = resp {
            meta.aaaa = ips.iter().map(|ip| ip.to_string()).collect();
        }
    }
    if let Ok(resp) = tokio::time::timeout(Duration::from_secs(4), resolver.ns_lookup(host)).await {
        if let Ok(nss) = resp {
            meta.ns = nss
                .iter()
                .map(|ns| ns.to_string().trim_end_matches('.').to_string())
                .collect();
        }
    }
    if let Ok(resp) = tokio::time::timeout(
        Duration::from_secs(4),
        resolver.lookup(host, hickory_resolver::proto::rr::RecordType::CNAME),
    )
    .await
    {
        if let Ok(cnames) = resp {
            meta.cname = cnames
                .iter()
                .map(|r| r.to_string().trim_end_matches('.').to_string())
                .collect();
        }
    }

    meta
}

/// Inspect leaf TLS certificate using a pinned IP address (avoids re-resolving DNS).
pub async fn collect_tls(host: &str, pinned_addr: SocketAddr) -> Option<TlsMetadata> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).ok()?;
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(pinned_addr))
        .await
        .ok()?
        .ok()?;
    let tls_stream = tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
        .await
        .ok()?
        .ok()?;

    let certs = tls_stream.get_ref().1.peer_certificates()?;
    let leaf = certs.first()?;
    let (_, cert) = X509Certificate::from_der(leaf.as_ref()).ok()?;

    let mut san = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for gn in &ext.value.general_names {
            if let GeneralName::DNSName(name) = gn {
                san.push((*name).to_string());
            }
        }
    }

    Some(TlsMetadata {
        issuer: Some(cert.issuer().to_string()),
        not_before: Some(cert.validity().not_before.to_rfc2822().unwrap_or_default()),
        not_after: Some(cert.validity().not_after.to_rfc2822().unwrap_or_default()),
        san,
    })
}

/// Best-effort RDAP lookup for domain registration age, registrar, and nameservers (FR-3.4).
pub async fn collect_rdap(site_key: &str, user_agent: &str) -> Option<RdapIntel> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent(user_agent)
        .build()
        .ok()?;

    let url = format!("https://rdap.org/domain/{site_key}");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: serde_json::Value = resp.json().await.ok()?;

    let mut intel = RdapIntel {
        raw: Some(val.clone()),
        ..Default::default()
    };

    if let Some(events) = val.get("events").and_then(|v| v.as_array()) {
        for ev in events {
            let action = ev.get("eventAction").and_then(|v| v.as_str()).unwrap_or("");
            let date = ev
                .get("eventDate")
                .and_then(|v| v.as_str())
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            if action == "registration" {
                intel.registered_at = date;
            } else if action == "expiration" {
                intel.expires_at = date;
            }
        }
    }

    if let Some(nss) = val.get("nameservers").and_then(|v| v.as_array()) {
        for ns in nss {
            if let Some(ldh) = ns.get("ldhName").and_then(|v| v.as_str()) {
                intel.nameservers.push(ldh.to_lowercase());
            }
        }
    }

    if let Some(entities) = val.get("entities").and_then(|v| v.as_array()) {
        for ent in entities {
            let roles = ent
                .get("roles")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|r| r.as_str())
                        .any(|r| r == "registrar")
                })
                .unwrap_or(false);
            if roles {
                if let Some(vcard) = ent.get("vcardArray").and_then(|v| v.as_array()).and_then(|a| a.get(1)).and_then(|v| v.as_array()) {
                    for field in vcard {
                        if field.get(0).and_then(|v| v.as_str()) == Some("fn") {
                            if let Some(name) = field.get(3).and_then(|v| v.as_str()) {
                                intel.registrar = Some(name.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    Some(intel)
}
