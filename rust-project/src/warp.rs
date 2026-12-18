use crate::chaining::{
    fetch_subscription, parse_subscription_text, ExitNode, ExitSource, PUBLIC_PATTERNIHA_SUB_URL,
};
use crate::exit_proto::{connect_via_exit_node, relay_bidirectional};
use crate::scanner::ScanResult;
use anyhow::{anyhow, Result};
use base64::Engine;
use parking_lot::Mutex;
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use url::Url;

const WARP_API_HOST: &str = "api.cloudflareclient.com";
const WARP_PEER_DEFAULT_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

const WARP_REG_PATHS: &[&str] = &["/v0a2158/reg", "/v0a4005/reg", "/v0i1909051800/reg"];

/// Official Cloudflare `api.cloudflareclient.com` Anycast edge IPs + Iran-reachable Cloudflare IPs.
const BUILTIN_WARP_API_IPS: &[[u8; 4]] = &[
    [162, 159, 135, 42],
    [162, 159, 136, 42],
    [162, 159, 137, 42],
    [162, 159, 138, 42],
    [104, 16, 132, 229],
    [104, 16, 133, 229],
    [162, 159, 192, 1],
    [162, 159, 193, 1],
    [188, 114, 96, 3],
    [188, 114, 97, 3],
    [188, 114, 98, 3],
    [188, 114, 99, 3],
];

/// Resilient mirrors for Patterniha-F and public WARP WireGuard subscriptions (jsDelivr CDN + GitHub).
const PATTERNIHA_MIRROR_URLS: &[&str] = &[
    "https://cdn.jsdelivr.net/gh/patterniha/Free-Configs@main/configs.txt",
    PUBLIC_PATTERNIHA_SUB_URL,
];

const FALLBACK_WARP_SUB_URLS: &[&str] = &[
    "https://cdn.jsdelivr.net/gh/ircfspace/warpsub@main/export/warp",
    "https://raw.githubusercontent.com/ircfspace/warpsub/main/export/warp",
    "https://cdn.jsdelivr.net/gh/patterniha/Free-Configs@main/configs.txt",
    PUBLIC_PATTERNIHA_SUB_URL,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarpAccount {
    pub private_key: String,
    pub public_key: String,
    pub peer_public_key: String,
    pub ipv4: String,
    pub ipv6: String,
    pub endpoint: String,
    pub client_id: String,
    pub license: String,
    pub device_id: String,
    #[serde(default)]
    pub via_route: String,
}

/// In-app context passed to `register_warp_account_smart` so 1-click WARP registration
/// works reliably inside Iran without an external VPN.
#[derive(Debug, Clone, Default)]
pub struct WarpRegisterContext {
    /// Active local mixed HTTP/SOCKS5 relay port if the tunnel is currently running
    pub local_proxy_port: Option<u16>,
    /// Currently configured primary endpoint (e.g. "162.159.192.1:2408")
    pub configured_endpoint: Option<String>,
    /// Healthy targets (IP/Port/SNI) discovered by the built-in Scanner
    pub scanned_targets: Vec<ScanResult>,
    /// Currently selected Exit Node
    pub selected_exit_node: Option<ExitNode>,
    /// User's private Exit Nodes / subscription nodes
    pub private_exit_nodes: Vec<ExitNode>,
    /// Loaded public Exit Nodes (e.g. Patterniha-F)
    pub public_exit_nodes: Vec<ExitNode>,
    /// Optional live status sink so UI can display which automatic bypass route is running
    pub status_sink: Option<Arc<Mutex<String>>>,
}

fn set_status(ctx: &WarpRegisterContext, msg: impl Into<String>) {
    if let Some(ref sink) = ctx.status_sink {
        *sink.lock() = msg.into();
    }
}

/// Backwards-compatible entry point that runs the full smart multi-route registration cascade.
#[allow(dead_code)]
pub async fn register_warp_account() -> Result<WarpAccount> {
    register_warp_account_smart(WarpRegisterContext::default()).await
}

/// 1-Click Iran-Resilient Official WARP Key Registration Engine (No External VPN Required):
/// 1. Active local relay / tunnel proxy (if currently connected)
/// 2. Direct official Cloudflare WARP API (`api.cloudflareclient.com`)
/// 3. Clean/Scanned Cloudflare IPs + RFC-compliant TLS Record Fragmentation (defeats SNI DPI)
/// 4. In-App Exit Nodes (Selected / Private / Public Patterniha-F via jsDelivr or GitHub)
/// 5. Aggressive 8-byte TCP-segment ClientHello Fragmentation on Cloudflare API IPs
/// 6. Fallback validated WARP WireGuard accounts from loaded `wg://` nodes or resilient sub mirrors
pub async fn register_warp_account_smart(ctx: WarpRegisterContext) -> Result<WarpAccount> {
    let mut errors: Vec<String> = Vec::new();

    // Stage 1: Active local relay proxy (if app is already connected / proxy bound)
    if let Some(port) = ctx.local_proxy_port.filter(|&p| p > 0) {
        set_status(
            &ctx,
            format!("WARP Key [1/6]: Using active local relay (127.0.0.1:{port})..."),
        );
        if let Ok(proxy) = reqwest::Proxy::all(&format!("http://127.0.0.1:{port}")) {
            if let Ok(client) = reqwest::Client::builder()
                .proxy(proxy)
                .timeout(Duration::from_secs(8))
                .user_agent("okhttp/3.12.1")
                .build()
            {
                match register_via_reqwest(&client).await {
                    Ok(mut acct) => {
                        acct.via_route = format!("Active Relay :{port}");
                        return Ok(acct);
                    }
                    Err(e) => errors.push(format!("Relay: {e}")),
                }
            }
        }
    }

    // Stage 2: Direct official Cloudflare API (fast 3.5s timeout so blocked ISPs fail over quickly to wg.dokoondata.cv & TLS-Fragment)
    set_status(&ctx, "WARP Key [2/6]: Trying direct Cloudflare API...");
    if let Ok(direct_client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(3500))
        .user_agent("okhttp/3.12.1")
        .build()
    {
        match tokio::time::timeout(Duration::from_millis(4500), register_via_reqwest(&direct_client)).await {
            Ok(Ok(mut acct)) => {
                acct.via_route = "Direct API".into();
                return Ok(acct);
            }
            Ok(Err(e)) => errors.push(format!("Direct: {e}")),
            Err(_) => errors.push("Direct: timeout".into()),
        }
    }

    // Stage 2b: VorteX public-key-only WARP registration proxy (`https://wg.dokoondata.cv/api/warp/register`)
    set_status(&ctx, "WARP Key [2/6]: Trying wg.dokoondata.cv registration relay...");
    if let Ok(acct) = register_via_vortex_worker_proxy().await {
        return Ok(acct);
    }

    // Stage 3: Clean/Scanned Cloudflare IPs + TLS Handshake Record Fragmentation (No VPN needed in Iran)
    let cf_ips = build_clean_cf_ip_candidates(&ctx);
    set_status(
        &ctx,
        format!(
            "WARP Key [3/6]: Direct blocked — bypassing DPI via TLS-Fragment ({} Clean IPs)...",
            cf_ips.len()
        ),
    );
    match race_fragmented_warp_registration(&cf_ips, 20, 12, false).await {
        Ok(acct) => return Ok(acct),
        Err(e) => errors.push(format!("TLS-Fragment: {e}")),
    }

    // Stage 4: In-App Exit Nodes (Selected -> Private -> Public Patterniha-F; auto-fetches via jsDelivr if empty)
    set_status(
        &ctx,
        "WARP Key [4/6]: Routing registration via in-app Exit Nodes...",
    );
    match register_via_in_app_exit_nodes(&ctx).await {
        Ok(acct) => return Ok(acct),
        Err(e) => errors.push(format!("ExitNode: {e}")),
    }

    // Stage 5: Aggressive 8-byte TCP-segment ClientHello split for strict mobile/ISP DPI
    set_status(
        &ctx,
        "WARP Key [5/6]: Trying aggressive 8-byte DPI ClientHello split...",
    );
    let top_ips: Vec<Ipv4Addr> = cf_ips.iter().copied().take(6).collect();
    match race_fragmented_warp_registration(&top_ips, 8, 22, true).await {
        Ok(acct) => return Ok(acct),
        Err(e) => errors.push(format!("TCP-Split: {e}")),
    }

    // Stage 6: Fallback validated WARP WireGuard accounts from loaded wg:// nodes or CDN mirrors
    set_status(
        &ctx,
        "WARP Key [6/6]: Checking fallback WARP subscription mirrors...",
    );
    match fetch_fallback_warp_account(&ctx).await {
        Ok(acct) => return Ok(acct),
        Err(e) => errors.push(format!("Mirror: {e}")),
    }

    Err(anyhow!(
        "All 6 automatic WARP routes failed ({}). Run Scan or load an Exit Node and retry.",
        errors.into_iter().take(3).collect::<Vec<_>>().join(" | ")
    ))
}

/// Collects deduplicated clean Cloudflare IPv4 candidates prioritizing scanned IPs,
/// configured endpoint IP, and official `api.cloudflareclient.com` Anycast edge IPs.
fn build_clean_cf_ip_candidates(ctx: &WarpRegisterContext) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();

    // 1. Prioritize healthy scanned IPs (TLS/SNI targets first, then highest health score)
    let mut scanned = ctx.scanned_targets.clone();
    scanned.sort_by(|a, b| {
        let a_tls = a.sni.is_some();
        let b_tls = b.sni.is_some();
        b_tls
            .cmp(&a_tls)
            .then_with(|| b.health_score.cmp(&a.health_score))
            .then_with(|| a.avg_latency_ms.cmp(&b.avg_latency_ms))
    });
    for item in scanned.iter().take(6) {
        if let Ok(v4) = item.ip.trim().parse::<Ipv4Addr>() {
            if !v4.is_private() && !v4.is_loopback() && !out.contains(&v4) {
                out.push(v4);
            }
        }
    }

    // 2. Include user's configured endpoint IP if it is a public IPv4
    if let Some(ref ep) = ctx.configured_endpoint {
        let host = ep.trim().rsplit_once(':').map(|(h, _)| h).unwrap_or(ep.trim());
        if let Ok(v4) = host.parse::<Ipv4Addr>() {
            if !v4.is_private() && !v4.is_loopback() && !out.contains(&v4) {
                out.push(v4);
            }
        }
    }

    // 3. Official Cloudflare WARP API edge IPs + clean Cloudflare Anycast IPs
    for oct in BUILTIN_WARP_API_IPS {
        let v4 = Ipv4Addr::new(oct[0], oct[1], oct[2], oct[3]);
        if !out.contains(&v4) {
            out.push(v4);
        }
    }

    out
}

/// Races clean Cloudflare IPs concurrently in batches of 4 using a TLS ClientHello fragmenting bridge.
async fn race_fragmented_warp_registration(
    ips: &[Ipv4Addr],
    frag_size: usize,
    delay_ms: u64,
    tcp_only_frag: bool,
) -> Result<WarpAccount> {
    for batch in ips.chunks(4) {
        let (tx, mut rx) = mpsc::channel::<WarpAccount>(1);
        let mut handles = Vec::with_capacity(batch.len());

        for &ip in batch {
            let tx_c = tx.clone();
            handles.push(tokio::spawn(async move {
                if let Ok((bridge_addr, bridge_task)) =
                    spawn_tls_fragment_bridge(IpAddr::V4(ip), 443, frag_size, delay_ms, tcp_only_frag)
                        .await
                {
                    let res = register_warp_over_tcp_bridge(bridge_addr).await;
                    bridge_task.abort();
                    if let Ok(mut acct) = res {
                        acct.via_route = if tcp_only_frag {
                            format!("DPI-Split ({ip})")
                        } else {
                            format!("TLS-Fragment ({ip})")
                        };
                        let _ = tx_c.send(acct).await;
                    }
                }
            }));
        }
        drop(tx);

        let winner = tokio::time::timeout(Duration::from_secs(9), rx.recv())
            .await
            .ok()
            .flatten();

        for h in handles {
            h.abort();
        }

        if let Some(acct) = winner {
            return Ok(acct);
        }
    }

    Err(anyhow!("No clean Cloudflare IP completed fragmented TLS registration"))
}

/// Attempts official Cloudflare WARP registration tunneled through native in-app Exit Nodes
/// (VLESS TCP/TLS/WS, Trojan TCP/TLS/WS, SOCKS5, HTTP). Automatically fetches Patterniha-F
/// via jsDelivr CDN / GitHub if no Exit Nodes are loaded yet.
async fn register_via_in_app_exit_nodes(ctx: &WarpRegisterContext) -> Result<WarpAccount> {
    fn push_if_chainable(candidates: &mut Vec<ExitNode>, node: &ExitNode) {
        if is_chainable_exit_node(node) && !candidates.iter().any(|n| n.raw_uri == node.raw_uri) {
            candidates.push(node.clone());
        }
    }

    let mut candidates: Vec<ExitNode> = Vec::new();

    if let Some(ref sel) = ctx.selected_exit_node {
        push_if_chainable(&mut candidates, sel);
    }

    let mut priv_sorted = ctx.private_exit_nodes.clone();
    priv_sorted.sort_by_key(|n| n.latency_ms.or(n.warp_latency_ms).unwrap_or(u64::MAX));
    for n in &priv_sorted {
        push_if_chainable(&mut candidates, n);
    }

    let mut pub_sorted = ctx.public_exit_nodes.clone();
    pub_sorted.sort_by_key(|n| n.latency_ms.or(n.warp_latency_ms).unwrap_or(u64::MAX));
    for n in &pub_sorted {
        push_if_chainable(&mut candidates, n);
    }

    // If user hasn't loaded Exit Nodes yet, automatically fetch Patterniha-F via jsDelivr/GitHub
    if candidates.is_empty() {
        for url in PATTERNIHA_MIRROR_URLS {
            if let Ok(Ok(nodes)) = tokio::time::timeout(
                Duration::from_secs(6),
                fetch_subscription(url, ExitSource::PublicPatterniha),
            )
            .await
            {
                for n in &nodes {
                    push_if_chainable(&mut candidates, n);
                    if candidates.len() >= 9 {
                        break;
                    }
                }
                if !candidates.is_empty() {
                    break;
                }
            }
        }
    }

    if candidates.is_empty() {
        return Err(anyhow!("No chainable Exit Nodes available"));
    }

    // Race up to 9 candidate Exit Nodes in concurrent batches of 3
    for batch in candidates.iter().take(9).collect::<Vec<_>>().chunks(3) {
        let (tx, mut rx) = mpsc::channel::<WarpAccount>(1);
        let mut handles = Vec::with_capacity(batch.len());

        for &node in batch {
            let node_c = node.clone();
            let tx_c = tx.clone();
            handles.push(tokio::spawn(async move {
                let node_name = node_c.name.clone();
                if let Ok((bridge_addr, bridge_task)) =
                    spawn_exit_node_bridge(node_c, WARP_API_HOST.to_string(), 443).await
                {
                    let res = register_warp_over_tcp_bridge(bridge_addr).await;
                    bridge_task.abort();
                    if let Ok(mut acct) = res {
                        let short = if node_name.chars().count() > 22 {
                            format!("{}...", node_name.chars().take(20).collect::<String>())
                        } else {
                            node_name
                        };
                        acct.via_route = format!("Exit Node ({short})");
                        let _ = tx_c.send(acct).await;
                    }
                }
            }));
        }
        drop(tx);

        let winner = tokio::time::timeout(Duration::from_secs(11), rx.recv())
            .await
            .ok()
            .flatten();

        for h in handles {
            h.abort();
        }

        if let Some(acct) = winner {
            return Ok(acct);
        }
    }

    Err(anyhow!("Exit Nodes could not reach WARP API"))
}

fn is_chainable_exit_node(node: &ExitNode) -> bool {
    let proto = node.protocol.to_ascii_uppercase();
    if !matches!(
        proto.as_str(),
        "SOCKS5" | "SOCKS" | "HTTP" | "HTTPS" | "TROJAN" | "VLESS" | "SS"
    ) {
        return false;
    }
    if proto == "VLESS" && node.raw_uri.to_ascii_lowercase().contains("security=reality") {
        return false;
    }
    true
}

/// Spawns a lightweight local TCP bridge (`127.0.0.1:0`) that forwards connections to `target_ip:target_port`
/// while fragmenting the initial TLS ClientHello into small RFC-compliant TLS Handshake records (or raw TCP
/// segments) with `TCP_NODELAY` and millisecond pacing to defeat SNI-based DPI in Iran.
async fn spawn_tls_fragment_bridge(
    target_ip: IpAddr,
    target_port: u16,
    frag_size: usize,
    delay_ms: u64,
    tcp_only_frag: bool,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok(Ok((mut client, _))) =
                tokio::time::timeout(Duration::from_secs(12), listener.accept()).await
            else {
                break;
            };
            tokio::spawn(async move {
                let Ok(Ok(mut remote)) = tokio::time::timeout(
                    Duration::from_secs(4),
                    TcpStream::connect((target_ip, target_port)),
                )
                .await
                else {
                    return;
                };
                let _ = remote.set_nodelay(true);
                let _ = client.set_nodelay(true);

                let mut first_buf = vec![0u8; 4096];
                let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(3), client.read(&mut first_buf)).await
                else {
                    return;
                };
                if n == 0 {
                    return;
                }

                let chunk_sz = frag_size.clamp(4, 64);
                if n >= 5 && first_buf[0] == 0x16 && first_buf[1] == 0x03 {
                    let rec_len = u16::from_be_bytes([first_buf[3], first_buf[4]]) as usize;
                    if !tcp_only_frag && 5 + rec_len == n && rec_len > chunk_sz {
                        // RFC 8446 / 5246 TLS Plaintext Handshake record fragmentation
                        let payload = &first_buf[5..5 + rec_len];
                        for (idx, chunk) in payload.chunks(chunk_sz).enumerate() {
                            if idx > 0 && delay_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            }
                            let len_b = (chunk.len() as u16).to_be_bytes();
                            let mut rec = Vec::with_capacity(5 + chunk.len());
                            rec.push(0x16);
                            rec.push(first_buf[1]);
                            rec.push(first_buf[2]);
                            rec.push(len_b[0]);
                            rec.push(len_b[1]);
                            rec.extend_from_slice(chunk);
                            if remote.write_all(&rec).await.is_err()
                                || remote.flush().await.is_err()
                            {
                                return;
                            }
                        }
                    } else {
                        // TCP-level ClientHello segmentation
                        for (idx, chunk) in first_buf[..n].chunks(chunk_sz).enumerate() {
                            if idx > 0 && delay_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            }
                            if remote.write_all(chunk).await.is_err()
                                || remote.flush().await.is_err()
                            {
                                return;
                            }
                        }
                    }
                } else if remote.write_all(&first_buf[..n]).await.is_err() {
                    return;
                }

                let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
            });
        }
    });

    Ok((local_addr, handle))
}

/// Spawns a local TCP bridge (`127.0.0.1:0`) tunneling every accepted connection through an in-app `ExitNode`.
async fn spawn_exit_node_bridge(
    node: ExitNode,
    target_host: String,
    target_port: u16,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        let tx = Arc::new(AtomicU64::new(0));
        let rx = Arc::new(AtomicU64::new(0));
        for _ in 0..4 {
            let Ok(Ok((client, _))) =
                tokio::time::timeout(Duration::from_secs(12), listener.accept()).await
            else {
                break;
            };
            let node_c = node.clone();
            let host_c = target_host.clone();
            let tx_c = tx.clone();
            let rx_c = rx.clone();
            tokio::spawn(async move {
                if let Ok(exit_conn) =
                    connect_via_exit_node(&node_c, &host_c, target_port, 5000).await
                {
                    let _ = relay_bidirectional(client, exit_conn, tx_c, rx_c).await;
                }
            });
        }
    });

    Ok((local_addr, handle))
}

#[allow(deprecated)]
fn build_warp_tls_connector() -> TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

/// Performs a full TLS-verified HTTP/1.1 WARP registration (`POST` + `PATCH warp_enabled`)
/// over a local TCP bridge (used by Stage 3 TLS-Fragment, Stage 4 Exit Node, and Stage 5 DPI-Split).
async fn register_warp_over_tcp_bridge(bridge_addr: SocketAddr) -> Result<WarpAccount> {
    let (private_key, public_key) = generate_wg_keypair();
    let payload_str = serde_json::json!({
        "key": public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": "2025-01-01T00:00:00.000Z",
        "model": "PC",
        "serial_number": "",
        "type": "Windows",
        "locale": "en_US"
    })
    .to_string();

    let mut last_err = anyhow!("Unable to register WARP via bridge");

    for path in WARP_REG_PATHS {
        match https_json_over_bridge(bridge_addr, "POST", path, None, &payload_str).await {
            Ok((status, json)) if (200..300).contains(&status) => {
                let (acct, device_id, token) =
                    parse_warp_api_response(&json, private_key.clone(), public_key.clone());

                // Enable WARP on the newly registered device
                if !device_id.is_empty() && !token.is_empty() {
                    let patch_path = format!("{path}/{device_id}");
                    let _ = https_json_over_bridge(
                        bridge_addr,
                        "PATCH",
                        &patch_path,
                        Some(&token),
                        r#"{"warp_enabled":true}"#,
                    )
                    .await;
                }
                return Ok(acct);
            }
            Ok((status, _)) => {
                last_err = anyhow!("WARP API returned HTTP {status}");
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    Err(last_err)
}

async fn https_json_over_bridge(
    bridge_addr: SocketAddr,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    body_json: &str,
) -> Result<(u16, serde_json::Value)> {
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(bridge_addr))
        .await
        .map_err(|_| anyhow!("Bridge connect timeout"))??;
    let connector = build_warp_tls_connector();
    let server_name = ServerName::try_from(WARP_API_HOST.to_string())
        .map_err(|_| anyhow!("Invalid WARP SNI"))?;

    let mut tls = tokio::time::timeout(
        Duration::from_secs(6),
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| anyhow!("WARP TLS handshake timeout"))??;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {WARP_API_HOST}\r\n\
         User-Agent: okhttp/3.12.1\r\n\
         CF-Client-Version: a-6.11-2223\r\n\
         Content-Type: application/json; charset=UTF-8\r\n\
         Accept-Encoding: identity\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n",
        body_json.len()
    );
    if let Some(tok) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body_json);

    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;

    let mut raw = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let read_res = tokio::time::timeout(Duration::from_secs(7), async {
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() >= 256 * 1024 {
                        break;
                    }
                }
                Err(_) if !raw.is_empty() => break,
                Err(e) => return Err(e),
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    if read_res.is_err() && raw.is_empty() {
        return Err(anyhow!("WARP HTTP response timeout"));
    }

    let Some(split_pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(anyhow!("Incomplete HTTP response from WARP API"));
    };
    let hdr_str = String::from_utf8_lossy(&raw[..split_pos]);
    let status_code = hdr_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);

    let body_slice = &raw[split_pos + 4..];
    let is_chunked = hdr_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        dechunk_http_body(body_slice)
    } else {
        body_slice.to_vec()
    };

    let json: serde_json::Value = serde_json::from_slice(&body_bytes)
        .map_err(|e| anyhow!("Invalid WARP JSON (HTTP {status_code}): {e}"))?;
    Ok((status_code, json))
}

fn dechunk_http_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = pos.saturating_add(chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    if out.is_empty() {
        raw.to_vec()
    } else {
        out
    }
}

/// Official WARP registration using a standard `reqwest::Client` (used for Stage 1 Relay & Stage 2 Direct).
async fn register_via_reqwest(client: &reqwest::Client) -> Result<WarpAccount> {
    let (private_key, public_key) = generate_wg_keypair();
    let payload = serde_json::json!({
        "key": public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": "2025-01-01T00:00:00.000Z",
        "model": "PC",
        "serial_number": "",
        "type": "Windows",
        "locale": "en_US"
    });

    let mut last_err = anyhow!("Unable to reach Cloudflare WARP registration API");

    for path in WARP_REG_PATHS {
        let base_url = format!("https://{WARP_API_HOST}{path}");
        let resp = match client
            .post(&base_url)
            .header("CF-Client-Version", "a-6.11-2223")
            .header("Content-Type", "application/json; charset=UTF-8")
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                last_err = anyhow!("WARP API request failed: {e}");
                continue;
            }
        };

        if !resp.status().is_success() {
            last_err = anyhow!("WARP API returned HTTP {}", resp.status());
            continue;
        }

        let json: serde_json::Value = resp.json().await?;
        let (acct, device_id, token) =
            parse_warp_api_response(&json, private_key.clone(), public_key.clone());

        if !device_id.is_empty() && !token.is_empty() {
            let patch_url = format!("{base_url}/{device_id}");
            let _ = client
                .patch(&patch_url)
                .header("Authorization", format!("Bearer {token}"))
                .header("CF-Client-Version", "a-6.11-2223")
                .header("Content-Type", "application/json; charset=UTF-8")
                .json(&serde_json::json!({ "warp_enabled": true }))
                .send()
                .await;
        }

        return Ok(acct);
    }

    Err(last_err)
}

/// Registers a locally-generated X25519 public key via the VorteX Worker proxy
/// (`https://wg.dokoondata.cv/api/warp/register`). Only the public key is transmitted;
/// the WireGuard private key never leaves the local PC.
async fn register_via_vortex_worker_proxy() -> Result<WarpAccount> {
    let (priv_b64, pub_b64) = generate_wg_keypair();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(7))
        .user_agent("VorteX-PC-Probe/4.1")
        .build()?;
    let body = serde_json::json!({ "publicKey": pub_b64 });
    let resp = client
        .post("https://wg.dokoondata.cv/api/warp/register")
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(anyhow!("Worker proxy HTTP {}", resp.status()));
    }
    let v: serde_json::Value = resp.json().await?;
    let raw_v4 = v
        .get("ipv4")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("Missing ipv4 in proxy response"))?;
    let ipv4 = raw_v4.split('/').next().unwrap_or(raw_v4).trim().to_string();
    let raw_v6 = v
        .get("ipv6")
        .and_then(|x| x.as_str())
        .unwrap_or("2606:4700:110:8a36:df92:102a:9602:fa18");
    let ipv6 = raw_v6.split('/').next().unwrap_or(raw_v6).trim().to_string();
    let peer_public_key = v
        .get("peerPublicKey")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(WARP_PEER_DEFAULT_PUBKEY)
        .to_string();
    let endpoint = v
        .get("defaultEndpoint")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("162.159.192.1:2408")
        .to_string();
    let client_id = if let Some(cid) = v
        .get("clientIdBase64")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        cid.to_string()
    } else if let Some(arr) = v.get("reserved").and_then(|x| x.as_array()) {
        let bytes: Vec<u8> = arr
            .iter()
            .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
            .take(3)
            .collect();
        if bytes.len() == 3 {
            base64::engine::general_purpose::STANDARD.encode(bytes)
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    Ok(WarpAccount {
        private_key: priv_b64,
        public_key: pub_b64,
        peer_public_key,
        ipv4,
        ipv6,
        endpoint,
        client_id,
        license: String::new(),
        device_id: v
            .get("accountId")
            .and_then(|x| x.as_str())
            .unwrap_or("warp-proxy")
            .to_string(),
        via_route: "VorteX Proxy (Local Key)".into(),
    })
}

fn parse_warp_api_response(
    json: &serde_json::Value,
    private_key: String,
    public_key: String,
) -> (WarpAccount, String, String) {
    let root = json.get("result").unwrap_or(json);

    let device_id = root
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let token = root
        .get("token")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let cfg = root.get("config").unwrap_or(root);
    let iface = cfg.get("interface").and_then(|i| i.get("addresses"));
    let ipv4 = iface
        .and_then(|a| a.get("v4"))
        .and_then(|v| v.as_str())
        .unwrap_or("172.16.0.2")
        .to_string();
    let ipv6 = iface
        .and_then(|a| a.get("v6"))
        .and_then(|v| v.as_str())
        .unwrap_or("2606:4700:110:8a36:df92:102a:9602:fa18")
        .to_string();

    let peer = cfg
        .get("peers")
        .and_then(|p| p.as_array())
        .and_then(|arr| arr.first());

    let peer_public_key = peer
        .and_then(|p| p.get("public_key"))
        .and_then(|v| v.as_str())
        .unwrap_or(WARP_PEER_DEFAULT_PUBKEY)
        .to_string();

    let endpoint = peer
        .and_then(|p| p.get("endpoint"))
        .and_then(|e| e.get("host"))
        .and_then(|v| v.as_str())
        .unwrap_or("162.159.192.1:2408")
        .to_string();

    let client_id = cfg
        .get("client_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let license = root
        .get("account")
        .and_then(|a| a.get("license"))
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let acct = WarpAccount {
        private_key,
        public_key,
        peer_public_key,
        ipv4,
        ipv6,
        endpoint,
        client_id,
        license,
        device_id: device_id.clone(),
        via_route: String::new(),
    };
    (acct, device_id, token)
}

/// Stage 6 Fallback: checks loaded `wg://`/`wireguard://` nodes or resilient CDN WARP subscription mirrors
/// and returns a strictly validated real 32-byte Curve25519 WARP account.
async fn fetch_fallback_warp_account(ctx: &WarpRegisterContext) -> Result<WarpAccount> {
    // 1. Check any WireGuard/WARP URI already present in loaded private or public nodes
    for node in ctx
        .private_exit_nodes
        .iter()
        .chain(ctx.public_exit_nodes.iter())
    {
        if matches!(
            node.protocol.to_ascii_uppercase().as_str(),
            "WG" | "WIREGUARD"
        ) {
            if let Some(mut acct) = parse_warp_account_from_uri(&node.raw_uri) {
                acct.via_route = "Loaded WARP Sub".into();
                return Ok(acct);
            }
        }
    }

    // 2. Fetch resilient jsDelivr / GitHub WARP subscription feeds
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .user_agent("WireSock-RS/0.7")
        .build()?;

    for &url in FALLBACK_WARP_SUB_URLS {
        let clean = url.split('#').next().unwrap_or(url).trim();
        let Ok(resp) = client.get(clean).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.text().await else {
            continue;
        };
        if let Some(mut acct) = parse_warp_account_from_text(&body) {
            acct.via_route = "Fallback WARP Mirror".into();
            return Ok(acct);
        }
        // Also inspect decoded subscription lines
        for node in parse_subscription_text(&body, ExitSource::PublicPatterniha) {
            if matches!(
                node.protocol.to_ascii_uppercase().as_str(),
                "WG" | "WIREGUARD"
            ) {
                if let Some(mut acct) = parse_warp_account_from_uri(&node.raw_uri) {
                    acct.via_route = "Fallback WARP Mirror".into();
                    return Ok(acct);
                }
            }
        }
    }

    Err(anyhow!("No valid WARP key found in fallback mirrors"))
}

fn parse_warp_account_from_text(raw: &str) -> Option<WarpAccount> {
    let trimmed = raw.trim();
    // Try INI [Interface] / [Peer] WireGuard config first
    if trimmed.contains("[Interface]") && trimmed.contains("PrivateKey") {
        if let Some(acct) = parse_warp_account_from_conf(trimmed) {
            return Some(acct);
        }
    }
    // Scan lines for wireguard:// or wg:// URIs
    for line in trimmed.lines() {
        let l = line.trim();
        if l.starts_with("wireguard://") || l.starts_with("wg://") {
            if let Some(acct) = parse_warp_account_from_uri(l) {
                return Some(acct);
            }
        }
    }
    None
}

fn parse_warp_account_from_conf(text: &str) -> Option<WarpAccount> {
    let mut priv_key = String::new();
    let mut peer_pub = WARP_PEER_DEFAULT_PUBKEY.to_string();
    let mut ipv4 = "172.16.0.2".to_string();
    let mut ipv6 = "2606:4700:110:8a36:df92:102a:9602:fa18".to_string();
    let mut endpoint = "162.159.192.1:2408".to_string();
    let mut client_id = String::new();

    for line in text.lines() {
        let l = line.trim();
        if let Some((k, v)) = l.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "PrivateKey" => priv_key = val.to_string(),
                "PublicKey" => peer_pub = val.to_string(),
                "Endpoint" => endpoint = val.to_string(),
                "Address" => {
                    for part in val.split(',') {
                        let ip = part.trim().split('/').next().unwrap_or("").trim();
                        if ip.parse::<Ipv4Addr>().is_ok() {
                            ipv4 = ip.to_string();
                        } else if ip.contains(':') {
                            ipv6 = ip.to_string();
                        }
                    }
                }
                "#@ws:ClientId" | "Reserved" | "reserved" => {
                    if let Some(cid) = normalize_reserved_to_client_id(val) {
                        client_id = cid;
                    }
                }
                _ => {}
            }
        }
    }

    let pub_key = derive_wg_public_key(&priv_key)?;
    if !is_valid_wg_key(&peer_pub) {
        return None;
    }

    Some(WarpAccount {
        private_key: priv_key,
        public_key: pub_key,
        peer_public_key: peer_pub,
        ipv4,
        ipv6,
        endpoint,
        client_id,
        license: String::new(),
        device_id: String::new(),
        via_route: String::new(),
    })
}

fn parse_warp_account_from_uri(uri: &str) -> Option<WarpAccount> {
    let parsed = Url::parse(uri).ok()?;
    let priv_key = percent_decode(parsed.username()).trim().to_string();
    let pub_key = derive_wg_public_key(&priv_key)?;

    let host = parsed.host_str()?;
    let port = parsed.port().unwrap_or(2408);
    let endpoint = format!("{host}:{port}");

    let mut peer_pub = WARP_PEER_DEFAULT_PUBKEY.to_string();
    let mut ipv4 = "172.16.0.2".to_string();
    let mut ipv6 = "2606:4700:110:8a36:df92:102a:9602:fa18".to_string();
    let mut client_id = String::new();

    for (k, v) in parsed.query_pairs() {
        let key = k.to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "publickey" | "public_key" | "peer_public_key" => {
                let dec = percent_decode(val);
                if is_valid_wg_key(&dec) {
                    peer_pub = dec;
                }
            }
            "reserved" | "client_id" | "clientid" => {
                if let Some(cid) = normalize_reserved_to_client_id(&percent_decode(val)) {
                    client_id = cid;
                }
            }
            "address" => {
                for part in percent_decode(val).split(',') {
                    let ip = part.trim().split('/').next().unwrap_or("").trim();
                    if ip.parse::<Ipv4Addr>().is_ok() {
                        ipv4 = ip.to_string();
                    } else if ip.contains(':') {
                        ipv6 = ip.to_string();
                    }
                }
            }
            _ => {}
        }
    }

    Some(WarpAccount {
        private_key: priv_key,
        public_key: pub_key,
        peer_public_key: peer_pub,
        ipv4,
        ipv6,
        endpoint,
        client_id,
        license: String::new(),
        device_id: String::new(),
        via_route: String::new(),
    })
}

fn normalize_reserved_to_client_id(raw: &str) -> Option<String> {
    let clean = raw.trim().trim_matches(&['[', ']'][..]);
    if clean.is_empty() {
        return None;
    }
    if clean.contains(',') {
        let nums: Vec<u8> = clean
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect();
        if nums.len() == 3 {
            return Some(base64::engine::general_purpose::STANDARD.encode(nums));
        }
    }
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(clean) {
        if bytes.len() == 3 {
            return Some(clean.to_string());
        }
    }
    None
}

fn is_valid_wg_key(b64: &str) -> bool {
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map(|b| b.len() == 32)
        .unwrap_or(false)
}

fn derive_wg_public_key(priv_b64: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(priv_b64.trim())
        .ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    let secret = boringtun::x25519::StaticSecret::from(arr);
    let public = boringtun::x25519::PublicKey::from(&secret);
    Some(base64::engine::general_purpose::STANDARD.encode(public.as_bytes()))
}

fn percent_decode(s: &str) -> String {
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

/// Generates a Curve25519 (X25519) WireGuard private & public key pair in standard Base64.
pub fn generate_wg_keypair() -> (String, String) {
    let mut secret_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let static_secret = boringtun::x25519::StaticSecret::from(secret_bytes);
    let public_key = boringtun::x25519::PublicKey::from(&static_secret);

    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(static_secret.to_bytes());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(public_key.as_bytes());
    (priv_b64, pub_b64)
}
