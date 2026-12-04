use hickory_resolver::TokioAsyncResolver;
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfig, NameServerConfigGroup, Protocol, ResolverConfig,
    ResolverOpts,
};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use thiserror::Error;
use url::Url;

const DEFAULT_DNS_SERVERS: &str = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4";

#[derive(Debug, Error)]
pub enum SsrfError {
    #[error("skema URL ditolak oleh SSRF guard: {0}")]
    ForbiddenScheme(String),
    #[error("host kosong")]
    MissingHost,
    #[error("DNS gagal di-resolve untuk host {0}")]
    DnsResolutionFailed(String),
    #[error("IP tujuan diblokir SSRF guard: {0}")]
    ForbiddenIp(IpAddr),
}

/// Returns true if the IP address is loopback, private, link-local, CGNAT,
/// multicast, unspecified, or reserved (FR-3.2).
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_loopback()                                           // 127.0.0.0/8
        || ip.is_private()                                     // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()                                  // 169.254.0.0/16 (incl. 169.254.169.254)
        || ip.is_broadcast()                                   // 255.255.255.255
        || ip.is_multicast()                                   // 224.0.0.0/4
        || ip.is_unspecified()                                 // 0.0.0.0/8
        || oct[0] == 0                                         // 0.0.0.0/8
        || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)     // 100.64.0.0/10 CGNAT
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)       // 192.0.0.0/24 IETF
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)       // 192.0.2.0/24 TEST-NET-1
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))   // 198.18.0.0/15 benchmark
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)    // 198.51.100.0/24 TEST-NET-2
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)     // 203.0.113.0/24 TEST-NET-3
        || oct[0] >= 240                                       // 240.0.0.0/4 reserved
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(mapped);
    }
    let seg = ip.segments();
    ip.is_loopback()                                // ::1
        || ip.is_unspecified()                      // ::
        || ip.is_multicast()                        // ff00::/8
        || (seg[0] & 0xfe00) == 0xfc00              // fc00::/7 Unique Local (ULA)
        || (seg[0] & 0xffc0) == 0xfe80              // fe80::/10 Link-Local
        || (seg[0] & 0xffc0) == 0xfec0              // fec0::/10 deprecated site-local
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)   // 2001:db8::/32 documentation
}

/// Parse `DNS_SERVERS` value into socket addresses.
/// Returns `None` when explicitly set to `"system"` / `"os"` so OS DNS is used.
pub fn parse_dns_servers(raw: Option<&str>) -> Option<Vec<SocketAddr>> {
    let trimmed = raw.map(str::trim).unwrap_or("");
    if trimmed.eq_ignore_ascii_case("system") || trimmed.eq_ignore_ascii_case("os") {
        return None;
    }

    let source = if trimmed.is_empty() {
        DEFAULT_DNS_SERVERS
    } else {
        trimmed
    };

    let mut servers = Vec::new();
    for token in source.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(sock) = token.parse::<SocketAddr>() {
            servers.push(sock);
        } else if let Ok(ip) = token.parse::<IpAddr>() {
            servers.push(SocketAddr::new(ip, 53));
        }
    }

    if servers.is_empty() {
        for token in DEFAULT_DNS_SERVERS.split(',') {
            if let Ok(ip) = token.parse::<IpAddr>() {
                servers.push(SocketAddr::new(ip, 53));
            }
        }
    }

    Some(servers)
}

/// Build an in-process `TokioAsyncResolver` using `DNS_SERVERS` (default `1.1.1.1,8.8.8.8`)
/// without modifying OS/system DNS settings. Returns `None` when `DNS_SERVERS=system`.
pub fn build_dns_resolver() -> Option<TokioAsyncResolver> {
    let raw = std::env::var("DNS_SERVERS").ok();
    let servers = parse_dns_servers(raw.as_deref())?;
    Some(build_dns_resolver_for(&servers))
}

fn build_dns_resolver_for(servers: &[SocketAddr]) -> TokioAsyncResolver {
    let mut group = NameServerConfigGroup::with_capacity(servers.len() * 2);
    for &addr in servers {
        group.push(NameServerConfig::new(addr, Protocol::Udp));
        group.push(NameServerConfig::new(addr, Protocol::Tcp));
    }

    let mut opts = ResolverOpts::default();
    opts.ip_strategy = LookupIpStrategy::Ipv4thenIpv6;
    opts.timeout = Duration::from_secs(4);
    opts.attempts = 2;
    opts.use_hosts_file = false;

    TokioAsyncResolver::tokio(ResolverConfig::from_parts(None, vec![], group), opts)
}

#[derive(Debug, Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    rr_type: u16,
    data: String,
}

#[derive(Debug, Deserialize)]
struct DohResponse {
    #[serde(rename = "Status")]
    status: Option<u32>,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

async fn resolve_via_doh(doh_url: &str, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
        .ok()?;
    let mut addrs = Vec::new();

    for (rr_type, expected_code) in [("A", 1u16), ("AAAA", 28u16)] {
        let Ok(resp) = client
            .get(doh_url)
            .query(&[("name", host), ("type", rr_type)])
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(parsed) = resp.json::<DohResponse>().await else {
            continue;
        };
        if parsed.status.unwrap_or(0) != 0 {
            continue;
        }
        for ans in parsed.answer {
            if ans.rr_type == expected_code {
                if let Ok(ip) = ans.data.trim().parse::<IpAddr>() {
                    addrs.push(SocketAddr::new(ip, port));
                }
            }
        }
        if !addrs.is_empty() && rr_type == "A" {
            break;
        }
    }

    if addrs.is_empty() {
        None
    } else {
        Some(addrs)
    }
}

async fn resolve_host_addrs(
    host: &str,
    port: u16,
    allow_loopback_for_tests: bool,
) -> Result<Vec<SocketAddr>, SsrfError> {
    // Keep loopback/test and localhost lookups local so offline tests never hit public DNS.
    if allow_loopback_for_tests || host.eq_ignore_ascii_case("localhost") {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| SsrfError::DnsResolutionFailed(host.to_string()))?
            .collect();
        return Ok(addrs);
    }

    if let Ok(doh_url) = std::env::var("DNS_DOH_URL") {
        let doh_url = doh_url.trim();
        if !doh_url.is_empty() {
            if let Some(addrs) = resolve_via_doh(doh_url, host, port).await {
                return Ok(addrs);
            }
        }
    }

    if let Some(resolver) = build_dns_resolver() {
        let lookup = resolver
            .lookup_ip(host)
            .await
            .map_err(|_| SsrfError::DnsResolutionFailed(host.to_string()))?;
        let addrs: Vec<SocketAddr> = lookup.iter().map(|ip| SocketAddr::new(ip, port)).collect();
        return Ok(addrs);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| SsrfError::DnsResolutionFailed(host.to_string()))?
        .collect();
    Ok(addrs)
}

/// Resolve host and validate EVERY returned IP address against SSRF rules.
/// Returns the pinned `SocketAddr` for reqwest `resolve()` to defeat DNS rebinding.
pub async fn resolve_and_validate(
    url: &Url,
    allow_loopback_for_tests: bool,
) -> Result<(String, SocketAddr, Vec<IpAddr>), SsrfError> {
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(SsrfError::ForbiddenScheme(scheme));
    }

    let host = url
        .host_str()
        .ok_or(SsrfError::MissingHost)?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port_or_known_default().unwrap_or(80);

    // Direct IP literal
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !(allow_loopback_for_tests && ip.is_loopback()) && is_forbidden_ip(ip) {
            return Err(SsrfError::ForbiddenIp(ip));
        }
        return Ok((host, SocketAddr::new(ip, port), vec![ip]));
    }

    let addrs = resolve_host_addrs(&host, port, allow_loopback_for_tests).await?;

    if addrs.is_empty() {
        return Err(SsrfError::DnsResolutionFailed(host));
    }

    let mut ips = Vec::with_capacity(addrs.len());
    for addr in &addrs {
        let ip = addr.ip();
        if !(allow_loopback_for_tests && ip.is_loopback()) && is_forbidden_ip(ip) {
            return Err(SsrfError::ForbiddenIp(ip));
        }
        ips.push(ip);
    }

    Ok((host, addrs[0], ips))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_all_internal_and_metadata_ips() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.10",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_forbidden_ip(ip), "expected {raw} to be blocked");
        }

        let allowed = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_forbidden_ip(ip), "expected {raw} to be allowed");
        }
    }

    #[test]
    fn parses_dns_servers_with_system_and_defaults() {
        assert!(parse_dns_servers(Some("system")).is_none());
        assert!(parse_dns_servers(Some("OS")).is_none());

        let defaults = parse_dns_servers(None).unwrap();
        assert_eq!(defaults.len(), 4);
        assert_eq!(defaults[0], "1.1.1.1:53".parse::<SocketAddr>().unwrap());

        let custom = parse_dns_servers(Some("1.1.1.1, 8.8.8.8:5353, invalid")).unwrap();
        assert_eq!(
            custom,
            vec![
                "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
                "8.8.8.8:5353".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn builds_custom_hickory_resolver_without_error() {
        let servers = parse_dns_servers(Some("1.1.1.1,8.8.8.8")).unwrap();
        let _resolver = build_dns_resolver_for(&servers);
    }
}
