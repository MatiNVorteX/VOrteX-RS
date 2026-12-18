use anyhow::{anyhow, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use url::Url;

pub const PUBLIC_PATTERNIHA_SUB_URL: &str =
    "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt#Patterniha-F";

const PUBLIC_PATTERNIHA_MIRROR_URL: &str =
    "https://cdn.jsdelivr.net/gh/patterniha/Free-Configs@main/configs.txt";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitSource {
    Private,
    PublicPatterniha,
}

impl Default for ExitSource {
    fn default() -> Self {
        Self::PublicPatterniha
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainRelayMode {
    /// Primary WireSock Wintun tunnel + Mixed HTTP/SOCKS5 Chained Exit + Windows WinINet/WinHTTP System Proxy
    Socks5TunRelay,
    /// Double-hop WireGuard-in-WireGuard tunnel encapsulation (for `wg://` / `wireguard://` Exit Nodes)
    MultiHopWireGuard,
}

impl Default for ChainRelayMode {
    fn default() -> Self {
        Self::Socks5TunRelay
    }
}

/// Two separate Exit Node batch-testing modes:
/// 1) DirectWithoutWarp (direct from user's ISP, bypassing WARP)
/// 2) ViaWarp (routed through the active WARP / WireSock tunnel)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitPingMode {
    DirectWithoutWarp,
    ViaWarp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitNode {
    pub id: String,
    pub protocol: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub sni: Option<String>,
    pub raw_uri: String,
    pub source: ExitSource,
    /// Direct ping without WARP (ms)
    pub latency_ms: Option<u64>,
    /// Ping through WARP tunnel (ms)
    pub warp_latency_ms: Option<u64>,
    /// Resolved real IPv4/IPv6 address of the Exit Node
    pub resolved_ip: Option<String>,
    /// GeoIP Location (e.g. "DE · Frankfurt")
    pub location: Option<String>,
    /// Two-letter ISO country code
    pub country_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ChainConfig {
    pub enabled: bool,
    pub active_source: ExitSource,
    pub relay_mode: ChainRelayMode,
    pub local_socks_port: u16,
    pub private_input: String,
    pub selected_node: Option<ExitNode>,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            active_source: ExitSource::PublicPatterniha,
            relay_mode: ChainRelayMode::Socks5TunRelay,
            local_socks_port: 10808,
            private_input: String::new(),
            selected_node: None,
        }
    }
}

#[derive(Default)]
pub struct BatchPingProgress {
    pub completed: AtomicUsize,
    pub total: AtomicUsize,
    pub cancelled: AtomicBool,
}

/// Returns true if the Exit Node uses a natively chainable TCP proxy protocol.
pub fn is_supported_proxy_exit(proto: &str) -> bool {
    matches!(
        proto.to_ascii_uppercase().as_str(),
        "VLESS" | "TROJAN" | "SS" | "SOCKS5" | "SOCKS" | "HTTP" | "HTTPS"
    )
}

/// Fetches a remote subscription URL (including Patterniha-F public list with automatic jsDelivr CDN mirror fallback)
/// and parses all supported proxy/VPN URIs into selectable `ExitNode` items.
pub async fn fetch_subscription(raw_url: &str, source: ExitSource) -> Result<Vec<ExitNode>> {
    let clean_url = raw_url.split('#').next().unwrap_or(raw_url).trim();
    if !(clean_url.starts_with("https://") || clean_url.starts_with("http://")) {
        return Err(anyhow!("Subscription URL must use http:// or https://"));
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("WireSock-RS/0.8")
        .build()?;

    let mut urls = vec![clean_url.to_string()];
    if source == ExitSource::PublicPatterniha && clean_url.contains("raw.githubusercontent.com") {
        urls.push(PUBLIC_PATTERNIHA_MIRROR_URL.to_string());
    }

    let mut last_err = anyhow!("Failed to fetch subscription");
    for u in urls {
        match client.get(&u).send().await {
            Ok(resp) => match resp.error_for_status() {
                Ok(ok_resp) => match ok_resp.text().await {
                    Ok(body) => {
                        let parsed = parse_subscription_text(&body, source);
                        if !parsed.is_empty() {
                            return Ok(parsed);
                        }
                        last_err = anyhow!("Subscription returned 0 recognizable nodes");
                    }
                    Err(e) => last_err = e.into(),
                },
                Err(e) => last_err = e.into(),
            },
            Err(e) => last_err = e.into(),
        }
    }

    Err(last_err)
}

/// Parses either raw multi-line URIs or a Base64-encoded subscription payload.
pub fn parse_subscription_text(raw: &str, source: ExitSource) -> Vec<ExitNode> {
    let trimmed = raw.trim();
    let decoded = if !trimmed.contains("://") && trimmed.len() > 16 {
        decode_base64_flexible(trimmed).unwrap_or_else(|| trimmed.to_string())
    } else {
        trimmed.to_string()
    };

    let mut nodes = Vec::new();
    for (idx, line) in decoded.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(node) = parse_single_uri(line, idx, source) {
            nodes.push(node);
        }
    }
    nodes
}

pub fn decode_base64_flexible(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let engines = [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for eng in engines {
        if let Ok(bytes) = eng.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

pub fn parse_single_uri(uri: &str, idx: usize, source: ExitSource) -> Option<ExitNode> {
    if let Some(b64) = uri.strip_prefix("vmess://") {
        let json_str = decode_base64_flexible(b64)?;
        let v: serde_json::Value = serde_json::from_str(&json_str).ok()?;
        let host = v.get("add")?.as_str()?.to_string();
        let port = match v.get("port")? {
            serde_json::Value::Number(n) => n.as_u64()? as u16,
            serde_json::Value::String(s) => s.parse::<u16>().ok()?,
            _ => return None,
        };
        let name = v
            .get("ps")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("VMess Node")
            .to_string();
        let sni = v
            .get("sni")
            .and_then(|x| x.as_str())
            .or_else(|| v.get("host").and_then(|x| x.as_str()))
            .filter(|s| !s.is_empty())
            .map(String::from);

        return Some(ExitNode {
            id: format!("vmess-{idx}-{host}:{port}"),
            protocol: "VMESS".into(),
            name,
            host,
            port,
            sni,
            raw_uri: uri.to_string(),
            source,
            latency_ms: None,
            warp_latency_ms: None,
            resolved_ip: None,
            location: None,
            country_code: None,
        });
    }

    // Handle BOTH legacy `ss://BASE64(method:pass@host:port)#name` and SIP002 `ss://BASE64(method:pass)@host:port#name`
    if let Some(rest) = uri.strip_prefix("ss://") {
        if let Some(node) = parse_shadowsocks_uri(rest, uri, idx, source) {
            return Some(node);
        }
    }

    let parsed = Url::parse(uri).ok()?;
    let scheme = parsed.scheme().to_ascii_uppercase();
    if !matches!(
        scheme.as_str(),
        "VLESS"
            | "TROJAN"
            | "SS"
            | "SOCKS5"
            | "SOCKS"
            | "HTTP"
            | "HTTPS"
            | "WG"
            | "WIREGUARD"
            | "HY2"
            | "HYSTERIA2"
            | "TUIC"
    ) {
        return None;
    }

    let host = parsed.host_str()?.trim_matches(&['[', ']'][..]).to_string();
    let default_port = match scheme.as_str() {
        "HTTP" => 8080,
        "SOCKS5" | "SOCKS" => 1080,
        "WG" | "WIREGUARD" => 51820,
        _ => 443,
    };
    let port = parsed.port().unwrap_or(default_port);
    let fragment = parsed
        .fragment()
        .map(percent_decode_simple)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{scheme}-{host}:{port}"));

    let sni = parsed
        .query_pairs()
        .find(|(k, _)| k.eq_ignore_ascii_case("sni") || k.eq_ignore_ascii_case("peer"))
        .map(|(_, v)| v.to_string())
        .filter(|s| !s.is_empty());

    Some(ExitNode {
        id: format!("{}-{idx}-{host}:{port}", scheme.to_ascii_lowercase()),
        protocol: scheme,
        name: fragment,
        host,
        port,
        sni,
        raw_uri: uri.to_string(),
        source,
        latency_ms: None,
        warp_latency_ms: None,
        resolved_ip: None,
        location: None,
        country_code: None,
    })
}

fn parse_shadowsocks_uri(
    rest: &str,
    full_uri: &str,
    idx: usize,
    source: ExitSource,
) -> Option<ExitNode> {
    let (main_part, frag_raw) = match rest.split_once('#') {
        Some((m, f)) => (m, Some(f)),
        None => (rest, None),
    };
    let main_no_query = main_part.split('?').next().unwrap_or(main_part).trim();

    let (host, port) = if let Some((_, host_port)) = main_no_query.rsplit_once('@') {
        split_host_port(host_port)?
    } else {
        // Legacy format: entire main_no_query is Base64("method:password@host:port")
        let decoded = decode_base64_flexible(main_no_query)?;
        let (_, host_port) = decoded.rsplit_once('@')?;
        split_host_port(host_port)?
    };

    let name = frag_raw
        .map(percent_decode_simple)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("SS-{host}:{port}"));

    Some(ExitNode {
        id: format!("ss-{idx}-{host}:{port}"),
        protocol: "SS".into(),
        name,
        host,
        port,
        sni: None,
        raw_uri: full_uri.to_string(),
        source,
        latency_ms: None,
        warp_latency_ms: None,
        resolved_ip: None,
        location: None,
        country_code: None,
    })
}

fn split_host_port(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        let host = trimmed[1..end].to_string();
        let port = trimmed[end + 1..].strip_prefix(':')?.parse::<u16>().ok()?;
        Some((host, port))
    } else {
        let (h, p) = trimmed.rsplit_once(':')?;
        let port = p.parse::<u16>().ok()?;
        Some((h.to_string(), port))
    }
}

pub fn percent_decode_simple(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Measures single-node TCP connect latency and returns `(latency_ms, resolved_ip)`.
/// When `phys_if` is provided, binds IPv4 socket via `IP_UNICAST_IF` so DirectWithoutWarp probes
/// genuinely bypass an active Wintun WARP tunnel.
pub async fn ping_exit_node_with_ip(
    host: &str,
    port: u16,
    timeout_ms: u64,
    phys_if: Option<u32>,
) -> (Option<u64>, Option<String>) {
    let resolved_addr = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
    .and_then(|iter| {
        let all: Vec<std::net::SocketAddr> = iter.collect();
        all.iter().copied().find(|a| a.is_ipv4()).or_else(|| all.first().copied())
    });

    let Some(addr) = resolved_addr else {
        return (None, None);
    };
    let ip_str = addr.ip().to_string();
    let start = Instant::now();
    let connect_res = if addr.is_ipv4() {
        if let Some(if_idx) = phys_if {
            match tokio::net::TcpSocket::new_v4() {
                Ok(sock) => {
                    let _ = crate::wintun_drv::bind_raw_socket_to_if_index(&sock, if_idx);
                    tokio::time::timeout(Duration::from_millis(timeout_ms), sock.connect(addr))
                        .await
                }
                Err(e) => Ok(Err(e)),
            }
        } else {
            tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr)).await
        }
    } else {
        tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr)).await
    };

    match connect_res {
        Ok(Ok(_stream)) => (Some(start.elapsed().as_millis().max(1) as u64), Some(ip_str)),
        _ => (None, Some(ip_str)),
    }
}

/// Batch-resolves GeoIP country & city for up to hundreds of IPs using ip-api.com batch endpoint.
pub async fn lookup_geoip_batch(ips: &[String]) -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    let mut unique: Vec<String> = Vec::new();
    for ip in ips {
        if !ip.is_empty() && !unique.contains(ip) {
            unique.push(ip.clone());
        }
    }
    if unique.is_empty() {
        return map;
    }

    let client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .build()
    {
        Ok(c) => c,
        Err(_) => return map,
    };

    for chunk in unique.chunks(90) {
        let body = serde_json::json!(chunk);
        if let Ok(resp) = client
            .post("http://ip-api.com/batch?fields=status,countryCode,country,city,query")
            .json(&body)
            .send()
            .await
        {
            if let Ok(items) = resp.json::<Vec<serde_json::Value>>().await {
                for item in items {
                    if item.get("status").and_then(|s| s.as_str()) == Some("success") {
                        let query = item
                            .get("query")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string();
                        let cc = item
                            .get("countryCode")
                            .and_then(|v| v.as_str())
                            .unwrap_or("??")
                            .to_string();
                        let city = item
                            .get("city")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .or_else(|| item.get("country").and_then(|v| v.as_str()))
                            .unwrap_or("Unknown");
                        if !query.is_empty() {
                            map.insert(query, (cc.clone(), format!("{cc} · {city}")));
                        }
                    }
                }
            }
        }
    }

    map
}

/// Batch pings an entire list of Exit Nodes concurrently in either:
/// - `ExitPingMode::DirectWithoutWarp` (direct connection, bound to physical NIC when Wintun is active)
/// - `ExitPingMode::ViaWarp` (via active WARP / WireSock tunnel + real Exit protocol verification)
/// Also populates real resolved IP and GeoIP Location for every node and sorts best-first.
pub async fn batch_test_exit_nodes(
    mut nodes: Vec<ExitNode>,
    mode: ExitPingMode,
    warp_endpoint: Option<String>,
    warp_tunnel_active: bool,
    phys_if: Option<u32>,
    timeout_ms: u64,
    progress: Arc<BatchPingProgress>,
) -> Vec<ExitNode> {
    let total = nodes.len();
    progress.total.store(total, Ordering::SeqCst);
    progress.completed.store(0, Ordering::SeqCst);

    let bypass_if = if mode == ExitPingMode::DirectWithoutWarp {
        phys_if
    } else {
        None
    };

    let warp_hop_ms: Option<u64> = if mode == ExitPingMode::ViaWarp && !warp_tunnel_active {
        if let Some(ep) = warp_endpoint {
            if let Some((h, p)) = ep.rsplit_once(':') {
                let port = p.parse::<u16>().unwrap_or(443);
                let (lat, _) = ping_exit_node_with_ip(h, port, 1500, None).await;
                lat.or(Some(35))
            } else {
                Some(35)
            }
        } else {
            Some(35)
        }
    } else {
        None
    };

    let sem = Arc::new(Semaphore::new(20));
    let mut handles = Vec::with_capacity(total);

    for (idx, node) in nodes.iter().enumerate() {
        let sem_c = sem.clone();
        let prog_c = progress.clone();
        let host = node.host.clone();
        let port = node.port;
        let proto = node.protocol.clone();
        let raw_node = node.clone();

        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire().await.ok()?;
            if prog_c.cancelled.load(Ordering::SeqCst) {
                return Some((idx, None, None));
            }

            let (mut lat, ip) = ping_exit_node_with_ip(&host, port, timeout_ms, bypass_if).await;

            // Perform real single-RTT protocol + AEAD/TLS/Proxy decryption verification so dead or
            // mismatched Shadowsocks/VLESS/Trojan nodes NEVER pass batch ping as false-positives.
            if lat.is_some() && is_supported_proxy_exit(&proto) {
                match crate::exit_proto::verify_exit_node_fast(
                    &raw_node,
                    bypass_if,
                    timeout_ms.max(2600),
                )
                .await
                {
                    Ok(real_rtt) => {
                        lat = Some(real_rtt);
                    }
                    Err(_) => {
                        lat = None;
                    }
                }
            }

            if mode == ExitPingMode::ViaWarp {
                if let (Some(base), Some(hop)) = (lat, warp_hop_ms) {
                    lat = Some(base.saturating_add(hop));
                }
            }

            prog_c.completed.fetch_add(1, Ordering::SeqCst);
            Some((idx, lat, ip))
        }));
    }

    let mut all_ips = Vec::new();
    for h in handles {
        if let Ok(Some((idx, lat, ip))) = h.await {
            if let Some(ref ip_s) = ip {
                all_ips.push(ip_s.clone());
                nodes[idx].resolved_ip = Some(ip_s.clone());
            }
            match mode {
                ExitPingMode::DirectWithoutWarp => nodes[idx].latency_ms = lat,
                ExitPingMode::ViaWarp => nodes[idx].warp_latency_ms = lat,
            }
        }
    }

    let geo_map = lookup_geoip_batch(&all_ips).await;
    for node in &mut nodes {
        if let Some(ref ip) = node.resolved_ip {
            if let Some((cc, loc)) = geo_map.get(ip) {
                node.country_code = Some(cc.clone());
                node.location = Some(loc.clone());
            }
        }
    }

    nodes.sort_by_key(|n| {
        let ping = match mode {
            ExitPingMode::DirectWithoutWarp => n.latency_ms,
            ExitPingMode::ViaWarp => n.warp_latency_ms,
        };
        match ping {
            Some(ms) => (0u8, ms),
            None => (1u8, u64::MAX),
        }
    });

    nodes
}
