use crate::chaining::{lookup_geoip_batch, percent_decode_simple, ChainConfig, ExitNode};
use crate::config::{
    AmneziaParams, AmneziaVersion, ConnectionMode, MasqueOpener, PrimaryProtocol, SplitAppMode,
    SplitTunnelRules, WireSockConfig,
};
use crate::exit_proto::{
    connect_via_exit_node_with_fallback, relay_bidirectional, send_exit_payload,
    verify_exit_node_egress_ip, ExitConnection, ExitFraming, RawTransport,
};
use crate::wg_netstack::{extract_trace_ip, WgNetStack};
use crate::windivert_drv::{
    ensure_windivert_files, WinDivertAddress, WinDivertHandle, WinDivertLibrary,
    WINDIVERT_EVENT_FLOW_DELETED, WINDIVERT_EVENT_FLOW_ESTABLISHED, WINDIVERT_FLAG_RECV_ONLY,
    WINDIVERT_FLAG_SNIFF, WINDIVERT_LAYER_FLOW, WINDIVERT_LAYER_NETWORK,
};
use crate::wintun_drv::{
    bind_raw_socket_to_if_index, configure_windows_tun_routing, detect_physical_default_gateway,
    enable_windows_system_proxy, ensure_wintun_dll, PhysicalGateway, SystemNetGuard, WintunSession,
    ADAPTER_NAME,
};
use anyhow::{anyhow, Result};
use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use url::Url;

const AUTO_FAILOVER_WARP_PREFIXES: &[[u8; 3]] = &[
    [162, 159, 192],
    [162, 159, 193],
    [162, 159, 195],
    [162, 159, 198],
    [188, 114, 96],
    [188, 114, 97],
    [188, 114, 98],
    [188, 114, 99],
];

const AUTO_FAILOVER_WARP_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 854, 859, 890, 939, 1074, 2371, 3138, 4198, 7156, 8854, 908, 955,
];

const MULTIHOP_INNER_SRC_PORT: u16 = 51821;
const WINDIVERT_EXIT_FAKE_PEER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelStatus {
    Disconnected,
    Connecting,
    Connected,
    Error(String),
}

/// Captures auto-registered WARP credentials or auto-discovered working failover endpoint
/// so the UI can persist them back to disk (`state.json`).
#[derive(Debug, Clone, Default)]
pub struct SyncedSessionConfig {
    pub endpoint: Option<String>,
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub address: Option<String>,
    pub warp_client_id: Option<String>,
    pub warp_license: Option<String>,
    pub amnezia_profile: Option<String>,
    pub exit_node: Option<ExitNode>,
}

#[derive(Debug, Default)]
pub struct TunnelMetrics {
    pub tx_bytes: Arc<AtomicU64>,
    pub rx_bytes: Arc<AtomicU64>,
    pub tx_bps: AtomicU64,
    pub rx_bps: AtomicU64,
    pub handshake_count: AtomicU64,
    pub active_flows: AtomicU64,
    pub tun_active_flows: AtomicU64,
    pub proxy_active_flows: AtomicU64,
    pub opener_packets_sent: AtomicU64,
    pub bound_relay_port: AtomicU16,
    pub wintun_active: AtomicBool,
    pub windivert_active: AtomicBool,
    pub system_proxy_active: AtomicBool,
}

impl TunnelMetrics {
    pub fn refresh_total_flows(&self) {
        let total = self.tun_active_flows.load(Ordering::Relaxed)
            + self.proxy_active_flows.load(Ordering::Relaxed);
        self.active_flows.store(total, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Default)]
pub struct TunnelIpSnapshot {
    /// Entry / Inbound tunnel server IP (Primary Endpoint IP:Port)
    pub entry_ip: Option<String>,
    /// Direct IP without Exit Node (Primary Wintun / WARP egress IP)
    pub direct_without_exit_ip: Option<String>,
    /// Final verified Exit / Outbound IP seen by destination servers
    pub exit_outbound_ip: Option<String>,
    /// Optional GeoIP location string for the final exit IP
    pub exit_location: Option<String>,
    /// Active data-plane summary
    pub transport_mode: String,
}

pub struct WireSockEngine {
    pub status: Arc<RwLock<TunnelStatus>>,
    pub status_detail: Arc<RwLock<String>>,
    pub metrics: Arc<TunnelMetrics>,
    pub ips: Arc<RwLock<TunnelIpSnapshot>>,
    pub connected_since: Arc<RwLock<Option<Instant>>>,
    pub synced_config: Arc<Mutex<Option<SyncedSessionConfig>>>,
    running: Arc<AtomicBool>,
    session_gen: Arc<AtomicU64>,
    shutdown_tx: Arc<Mutex<Option<watch::Sender<bool>>>>,
    active_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    net_guard: Arc<Mutex<SystemNetGuard>>,
    live_split_rules: Arc<RwLock<SplitTunnelRules>>,
    live_split_version: Arc<AtomicU64>,
    live_tun_ipv4: Arc<RwLock<Option<Ipv4Addr>>>,
}

impl Default for WireSockEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WireSockEngine {
    fn drop(&mut self) {
        self.disconnect();
    }
}

impl WireSockEngine {
    pub fn new() -> Self {
        Self {
            status: Arc::new(RwLock::new(TunnelStatus::Disconnected)),
            status_detail: Arc::new(RwLock::new(String::new())),
            metrics: Arc::new(TunnelMetrics::default()),
            ips: Arc::new(RwLock::new(TunnelIpSnapshot::default())),
            connected_since: Arc::new(RwLock::new(None)),
            synced_config: Arc::new(Mutex::new(None)),
            running: Arc::new(AtomicBool::new(false)),
            session_gen: Arc::new(AtomicU64::new(0)),
            shutdown_tx: Arc::new(Mutex::new(None)),
            active_task: Arc::new(Mutex::new(None)),
            net_guard: Arc::new(Mutex::new(SystemNetGuard::default())),
            live_split_rules: Arc::new(RwLock::new(SplitTunnelRules::default())),
            live_split_version: Arc::new(AtomicU64::new(0)),
            live_tun_ipv4: Arc::new(RwLock::new(None)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Hot-reloads Split Tunnel rules into the running Wintun / WinDivert / Proxy session without disconnecting
    /// AND resets stale pre-existing ISP TCP sockets on newly-matched already-open apps (e.g. Telegram).
    pub fn update_live_split_rules(&self, rules: SplitTunnelRules) -> usize {
        *self.live_split_rules.write() = rules.clone();
        self.live_split_version.fetch_add(1, Ordering::SeqCst);
        if self.is_running() {
            let tun_ip_opt = *self.live_tun_ipv4.read();
            let wd_on = self.metrics.windivert_active.load(Ordering::Relaxed);
            if tun_ip_opt.is_some() || wd_on {
                return reset_stale_tcp_connections_for_split_apps(
                    &rules,
                    tun_ip_opt.unwrap_or(Ipv4Addr::UNSPECIFIED),
                );
            }
        }
        0
    }

    /// Forces already-open selected apps (e.g. Telegram Desktop) to drop stuck pre-VPN ISP sockets
    /// so they immediately reconnect into the active tunnel.
    pub fn reset_selected_app_sockets_now(&self) -> usize {
        if !self.is_running() {
            return 0;
        }
        let tun_ip_opt = *self.live_tun_ipv4.read();
        let wd_on = self.metrics.windivert_active.load(Ordering::Relaxed);
        let rules = self.live_split_rules.read().clone();
        if tun_ip_opt.is_some() || wd_on {
            self.live_split_version.fetch_add(1, Ordering::SeqCst);
            return reset_stale_tcp_connections_for_split_apps(
                &rules,
                tun_ip_opt.unwrap_or(Ipv4Addr::UNSPECIFIED),
            );
        }
        0
    }

    pub fn uptime_secs(&self) -> u64 {
        self.connected_since
            .read()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    }

    pub fn take_synced_config(&self) -> Option<SyncedSessionConfig> {
        self.synced_config.lock().take()
    }

    pub fn physical_if_index(&self) -> Option<u32> {
        self.net_guard
            .lock()
            .physical_gw
            .as_ref()
            .map(|g| g.interface_index)
    }

    /// Cleanly cancels active Wintun adapter, restores Windows routing & WinINet/WinHTTP proxy, and frees sockets.
    pub fn disconnect(&self) {
        self.session_gen.fetch_add(1, Ordering::SeqCst);
        self.running.store(false, Ordering::SeqCst);
        *self.live_tun_ipv4.write() = None;

        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.active_task.lock().take() {
            handle.abort();
        }

        self.net_guard.lock().restore_all();

        self.metrics.bound_relay_port.store(0, Ordering::Relaxed);
        self.metrics.active_flows.store(0, Ordering::Relaxed);
        self.metrics.tun_active_flows.store(0, Ordering::Relaxed);
        self.metrics.proxy_active_flows.store(0, Ordering::Relaxed);
        self.metrics.tx_bps.store(0, Ordering::Relaxed);
        self.metrics.rx_bps.store(0, Ordering::Relaxed);
        self.metrics.wintun_active.store(false, Ordering::Relaxed);
        self.metrics.windivert_active.store(false, Ordering::Relaxed);
        self.metrics
            .system_proxy_active
            .store(false, Ordering::Relaxed);
        *self.connected_since.write() = None;
        *self.status_detail.write() = String::new();
        *self.status.write() = TunnelStatus::Disconnected;
        *self.ips.write() = TunnelIpSnapshot::default();
    }

    #[allow(dead_code)]
    pub fn start(
        &self,
        rt: &tokio::runtime::Handle,
        config: WireSockConfig,
        chain: ChainConfig,
    ) {
        self.start_with_warp_context(
            rt,
            config,
            chain,
            crate::warp::WarpRegisterContext::default(),
        );
    }

    pub fn start_with_warp_context(
        &self,
        rt: &tokio::runtime::Handle,
        config: WireSockConfig,
        chain: ChainConfig,
        warp_ctx: crate::warp::WarpRegisterContext,
    ) {
        let prev_handle = {
            if let Some(tx) = self.shutdown_tx.lock().take() {
                let _ = tx.send(true);
            }
            self.active_task.lock().take()
        };
        if let Some(ref h) = prev_handle {
            h.abort();
        }
        self.net_guard.lock().restore_all();

        let my_gen = self.session_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = watch::channel(false);
        *self.shutdown_tx.lock() = Some(tx);

        self.running.store(true, Ordering::SeqCst);
        *self.status.write() = TunnelStatus::Connecting;
        *self.status_detail.write() = "Initializing tunnel...".into();
        *self.connected_since.write() = None;
        self.metrics.tx_bytes.store(0, Ordering::Relaxed);
        self.metrics.rx_bytes.store(0, Ordering::Relaxed);
        self.metrics.tx_bps.store(0, Ordering::Relaxed);
        self.metrics.rx_bps.store(0, Ordering::Relaxed);
        self.metrics.handshake_count.store(0, Ordering::Relaxed);
        self.metrics.active_flows.store(0, Ordering::Relaxed);
        self.metrics.tun_active_flows.store(0, Ordering::Relaxed);
        self.metrics.proxy_active_flows.store(0, Ordering::Relaxed);
        self.metrics.opener_packets_sent.store(0, Ordering::Relaxed);
        self.metrics.wintun_active.store(false, Ordering::Relaxed);
        self.metrics.windivert_active.store(false, Ordering::Relaxed);
        self.metrics
            .system_proxy_active
            .store(false, Ordering::Relaxed);

        let running = self.running.clone();
        let status = self.status.clone();
        let status_detail = self.status_detail.clone();
        let metrics = self.metrics.clone();
        let ips = self.ips.clone();
        let connected_since = self.connected_since.clone();
        let synced_config = self.synced_config.clone();
        let session_gen = self.session_gen.clone();
        let net_guard = self.net_guard.clone();
        let live_split_rules = self.live_split_rules.clone();
        let live_split_version = self.live_split_version.clone();
        let live_tun_ipv4 = self.live_tun_ipv4.clone();

        let handle = rt.spawn(async move {
            if let Some(old) = prev_handle {
                let _ = old.await;
                // Allow Windows NDIS/TCP stack to release lingering previous-session listeners and Wintun handles
                tokio::time::sleep(Duration::from_millis(180)).await;
            }
            if session_gen.load(Ordering::SeqCst) != my_gen {
                return;
            }

            if let Err(err) = run_tunnel_session(
                config,
                chain,
                warp_ctx,
                my_gen,
                session_gen.clone(),
                rx,
                running.clone(),
                status.clone(),
                status_detail.clone(),
                metrics,
                ips,
                connected_since,
                synced_config,
                net_guard.clone(),
                live_split_rules,
                live_split_version,
                live_tun_ipv4,
            )
            .await
            {
                net_guard.lock().restore_all();
                if session_gen.load(Ordering::SeqCst) == my_gen && running.load(Ordering::SeqCst) {
                    *status_detail.write() = String::new();
                    *status.write() = TunnelStatus::Error(err.to_string());
                }
            }

            if session_gen.load(Ordering::SeqCst) == my_gen {
                net_guard.lock().restore_all();
                running.store(false, Ordering::SeqCst);
            }
        });

        *self.active_task.lock() = Some(handle);
    }
}

// ============================================================================
// Multi-Version AmneziaWG (WARP-Stealth / AWG 1.0 / AWG 1.5 CPS / AWG 2.0) Engine
// ============================================================================

/// Stamps Cloudflare WARP's 3-byte `client_id` reserved header onto outgoing WireGuard packets (types 1..=4).
#[inline]
fn stamp_warp_reserved(pkt: &mut [u8], reserved: Option<[u8; 3]>) {
    if let Some(r) = reserved {
        if pkt.len() >= 4 && matches!(pkt[0], 1..=4) {
            pkt[1] = r[0];
            pkt[2] = r[1];
            pkt[3] = r[2];
        }
    }
}

/// Applies full AmneziaWG 1.0 / 1.5 / 2.0 outgoing wire obfuscation (`S1..S4` random prefix padding
/// and exact or ranged `H1..H4` 32-bit LE headers) OR WARP 3-byte reserved header stamping when
/// running in WARP-compatible mode.
pub(crate) fn apply_amnezia_tx_obfuscation(
    mut pkt: Vec<u8>,
    amnezia: Option<&AmneziaParams>,
    warp_reserved: Option<[u8; 3]>,
) -> Vec<u8> {
    if pkt.len() < 4 {
        return pkt;
    }
    let Some(awg) = amnezia else {
        stamp_warp_reserved(&mut pkt, warp_reserved);
        return pkt;
    };
    if !awg.has_custom_framing() {
        stamp_warp_reserved(&mut pkt, warp_reserved);
        return pkt;
    }

    let wg_type = pkt[0];
    let (pad_len, h_min, h_max) = match wg_type {
        1 => (awg.s1 as usize, awg.h1, awg.h1_max),
        2 => (awg.s2 as usize, awg.h2, awg.h2_max),
        3 => (awg.s3 as usize, awg.h3, awg.h3_max),
        4 => (awg.s4 as usize, awg.h4, awg.h4_max),
        _ => return pkt,
    };

    let mut rng = rand::thread_rng();
    let chosen_h = if h_max > h_min {
        let span = (h_max as u64 - h_min as u64) + 1;
        h_min.wrapping_add(((rng.next_u64()) % span) as u32)
    } else {
        h_min
    };
    let h_bytes = chosen_h.to_le_bytes();
    pkt[0] = h_bytes[0];
    pkt[1] = h_bytes[1];
    pkt[2] = h_bytes[2];
    pkt[3] = h_bytes[3];

    if pad_len == 0 {
        return pkt;
    }
    let mut out = vec![0u8; pad_len + pkt.len()];
    rng.fill_bytes(&mut out[..pad_len]);
    out[pad_len..].copy_from_slice(&pkt);
    out
}

/// Strips incoming AmneziaWG 1.0 / 1.5 / 2.0 padding (`S1..S4`) and restores custom/ranged `H1..H4`
/// headers back into standard WireGuard types `1..=4` (or strips WARP's 3-byte reserved header).
pub(crate) fn strip_amnezia_rx_obfuscation(
    raw: &[u8],
    amnezia: Option<&AmneziaParams>,
) -> Option<(u8, Vec<u8>)> {
    if raw.len() < 4 {
        return None;
    }
    let custom = amnezia.filter(|a| a.has_custom_framing());
    if let Some(awg) = custom {
        let specs: [(u8, usize, u32, u32); 4] = [
            (1, awg.s1 as usize, awg.h1, awg.h1_max),
            (2, awg.s2 as usize, awg.h2, awg.h2_max),
            (3, awg.s3 as usize, awg.h3, awg.h3_max),
            (4, awg.s4 as usize, awg.h4, awg.h4_max),
        ];
        for (wg_type, pad_len, h_min, h_max) in specs {
            if raw.len() >= pad_len + 4 {
                let hdr = u32::from_le_bytes([
                    raw[pad_len],
                    raw[pad_len + 1],
                    raw[pad_len + 2],
                    raw[pad_len + 3],
                ]);
                let matched = if h_max > h_min {
                    hdr >= h_min && hdr <= h_max
                } else {
                    hdr == h_min
                };
                if matched {
                    let mut out = raw[pad_len..].to_vec();
                    out[0] = wg_type;
                    out[1] = 0;
                    out[2] = 0;
                    out[3] = 0;
                    return Some((wg_type, out));
                }
            }
        }
        return None;
    }

    // Standard WireGuard / Cloudflare WARP fast path
    let wg_type = raw[0];
    if !matches!(wg_type, 1..=4) {
        return None;
    }
    let mut out = raw.to_vec();
    out[1] = 0;
    out[2] = 0;
    out[3] = 0;
    Some((wg_type, out))
}

/// Compiles an AmneziaWG 1.5 / 2.0 CPS signature packet specification (`I1`..`I5`)
/// supporting `<b 0x...>`, `<r N>`, `<rc N>`, `<rd N>`, `<t>`, and `<c>` tags.
fn compile_amnezia_cps_packet(spec: &str, counter: u32) -> Option<Vec<u8>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(128);
    let mut rng = rand::thread_rng();

    if !trimmed.contains('<') {
        let hex = trimmed.strip_prefix("0x").unwrap_or(trimmed);
        append_hex_bytes(&mut out, hex);
        return if out.is_empty() { None } else { Some(out) };
    }

    let mut rest = trimmed;
    while let Some(open) = rest.find('<') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('>') else {
            break;
        };
        let tag = after_open[..close].trim();
        rest = &after_open[close + 1..];

        if let Some(hex_raw) = tag.strip_prefix("b ") {
            let hex = hex_raw.trim().strip_prefix("0x").unwrap_or(hex_raw.trim());
            append_hex_bytes(&mut out, hex);
        } else if let Some(n_str) = tag.strip_prefix("rc ") {
            const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            let n = n_str.trim().parse::<usize>().unwrap_or(0).min(1024);
            for _ in 0..n {
                out.push(ALNUM[(rng.next_u32() as usize) % ALNUM.len()]);
            }
        } else if let Some(n_str) = tag.strip_prefix("rd ") {
            let n = n_str.trim().parse::<usize>().unwrap_or(0).min(1024);
            for _ in 0..n {
                out.push(b'0' + (rng.next_u32() % 10) as u8);
            }
        } else if let Some(n_str) = tag.strip_prefix("r ") {
            let n = n_str.trim().parse::<usize>().unwrap_or(0).min(1024);
            let start = out.len();
            out.resize(start + n, 0);
            rng.fill_bytes(&mut out[start..]);
        } else if tag.eq_ignore_ascii_case("t") {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            out.extend_from_slice(&ts.to_be_bytes());
        } else if tag.eq_ignore_ascii_case("c") {
            out.extend_from_slice(&counter.to_be_bytes());
        }
    }

    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn append_hex_bytes(out: &mut Vec<u8>, hex: &str) {
    let clean: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if let Ok(s) = std::str::from_utf8(&bytes[i..i + 2]) {
            if let Ok(val) = u8::from_str_radix(s, 16) {
                out.push(val);
            }
        }
        i += 2;
    }
}

pub(crate) fn generate_amnezia_cps_packets(amnezia: &AmneziaParams) -> Vec<Vec<u8>> {
    let mut pkts = Vec::new();
    for (idx, spec) in amnezia.cps_specs().iter().enumerate() {
        if let Some(p) = compile_amnezia_cps_packet(spec, (idx + 1) as u32) {
            pkts.push(p);
        }
    }
    pkts
}

pub(crate) fn generate_amnezia_junk_packets(jc: u16, jmin: u16, jmax: u16) -> Vec<Vec<u8>> {
    let count = jc.min(16) as usize;
    if count == 0 {
        return Vec::new();
    }
    let min_len = jmin.max(16) as usize;
    let max_len = jmax.max(jmin.max(16)) as usize;
    let span = (max_len - min_len).max(1);
    let mut rng = rand::thread_rng();
    (0..count)
        .map(|_| {
            let len = min_len + (rng.next_u32() as usize % span);
            let mut junk = vec![0u8; len];
            rng.fill_bytes(&mut junk);
            junk
        })
        .collect()
}

// ============================================================================
// Multi-Hop WireGuard-in-WireGuard (Inner WG over Outer WARP) Helpers
// ============================================================================

struct ParsedInnerWgNode {
    private_key: String,
    public_key: String,
    preshared_key: String,
    endpoint_v4: Ipv4Addr,
    endpoint_port: u16,
    inner_ipv4: Ipv4Addr,
    reserved: Option<[u8; 3]>,
}

async fn parse_wg_exit_node(node: &ExitNode) -> Result<ParsedInnerWgNode> {
    let parsed = Url::parse(&node.raw_uri)
        .map_err(|e| anyhow!("Invalid WireGuard Exit Node URI: {e}"))?;
    let priv_key = percent_decode_simple(parsed.username()).trim().to_string();
    if priv_key.is_empty() {
        return Err(anyhow!("WireGuard Exit Node URI missing PrivateKey"));
    }

    let mut pub_key = String::new();
    let mut psk = String::new();
    let mut inner_ipv4 = Ipv4Addr::new(10, 66, 66, 2);
    let mut reserved_raw = String::new();

    for (k, v) in parsed.query_pairs() {
        let key = k.to_ascii_lowercase();
        let val = percent_decode_simple(&v);
        match key.as_str() {
            "publickey" | "public_key" | "peer_public_key" => pub_key = val.trim().to_string(),
            "presharedkey" | "preshared_key" | "psk" => psk = val.trim().to_string(),
            "address" => {
                for part in val.split(',') {
                    let ip_s = part.trim().split('/').next().unwrap_or("").trim();
                    if let Ok(v4) = ip_s.parse::<Ipv4Addr>() {
                        inner_ipv4 = v4;
                        break;
                    }
                }
            }
            "reserved" | "clientid" | "client_id" => reserved_raw = val.trim().to_string(),
            _ => {}
        }
    }

    if pub_key.is_empty() {
        return Err(anyhow!("WireGuard Exit Node URI missing publickey parameter"));
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((node.host.as_str(), node.port))
        .await
        .map_err(|e| anyhow!("Failed to resolve WireGuard Exit Node {}: {e}", node.host))?
        .collect();
    let ep_v4 = resolved
        .into_iter()
        .find_map(|sa| match sa.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| anyhow!("WireGuard Exit Node {} has no IPv4 address", node.host))?;

    let reserved = if reserved_raw.is_empty() {
        None
    } else {
        let clean = reserved_raw.trim_matches(&['[', ']'][..]);
        if clean.contains(',') {
            let nums: Vec<u8> = clean
                .split(',')
                .filter_map(|s| s.trim().parse::<u8>().ok())
                .collect();
            if nums.len() == 3 {
                Some([nums[0], nums[1], nums[2]])
            } else {
                None
            }
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(clean)
                .ok()
                .filter(|b| b.len() >= 3)
                .map(|b| [b[0], b[1], b[2]])
        }
    };

    Ok(ParsedInnerWgNode {
        private_key: priv_key,
        public_key: pub_key,
        preshared_key: psk,
        endpoint_v4: ep_v4,
        endpoint_port: node.port,
        inner_ipv4,
        reserved,
    })
}

/// Wraps an inner WireGuard UDP payload inside a minimal RFC 791/768 IPv4+UDP datagram
/// so it can be encrypted and transported seamlessly through the outer BoringTun tunnel.
fn wrap_ipv4_udp(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
    ident: u16,
) -> Vec<u8> {
    let total_len = (20 + 8 + payload.len()) as u16;
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);

    pkt.push(0x45); // IPv4, IHL=5 (20 bytes)
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt.push(64); // TTL
    pkt.push(17); // UDP
    pkt.extend_from_slice(&[0u8, 0u8]); // checksum placeholder
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());

    // Compute IPv4 header checksum
    let mut sum: u32 = 0;
    for chunk in pkt[..20].chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = (!(sum as u16)).to_be_bytes();
    pkt[10] = csum[0];
    pkt[11] = csum[1];

    // UDP header (checksum = 0 is valid per RFC 768 for IPv4)
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0u8, 0u8]);
    pkt.extend_from_slice(payload);
    pkt
}

/// Extracts an inner WireGuard UDP payload from an outer-decrypted IPv4 packet if it matches `(inner_ep_v4, local_port)`.
fn unwrap_ipv4_udp<'a>(
    pkt: &'a [u8],
    expected_src_ip: Ipv4Addr,
    expected_dst_port: u16,
) -> Option<&'a [u8]> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    if src_ip != expected_src_ip || dst_port != expected_dst_port {
        return None;
    }
    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
    if udp_len < 8 {
        return None;
    }
    let end = (ihl + udp_len).min(pkt.len());
    Some(&pkt[ihl + 8..end])
}

// ============================================================================
// Socket & Opener Primitives
// ============================================================================

/// Creates a non-blocking UDP socket bound directly to the physical Windows NIC via `IP_UNICAST_IF`
/// so outer WireGuard/Amnezia frames NEVER loop back into Wintun when routes are active.
pub(crate) fn bind_physical_udp(is_ipv6: bool, phys_if: Option<u32>) -> Result<UdpSocket> {
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    // 4 MiB socket buffers prevent UDP drops & TCP congestion collapse under high MASQUE / AmneziaWG throughput
    let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
    let bind_addr: SocketAddr = if is_ipv6 {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    socket.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = socket.into();
    let _ = crate::wintun_drv::disable_windows_udp_connreset(&std_udp);
    if !is_ipv6 {
        if let Some(if_idx) = phys_if {
            let _ = bind_raw_socket_to_if_index(&std_udp, if_idx);
        }
    }
    Ok(UdpSocket::from_std(std_udp)?)
}

/// Connects a TCP stream directly through the physical Windows NIC (`IP_UNICAST_IF`) to genuinely
/// bypass Wintun for Split-Tunneled direct connections.
async fn connect_tcp_physical_bypass(
    host: &str,
    port: u16,
    phys_if: Option<u32>,
) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await?
        .collect();
    if addrs.is_empty() {
        return Err(anyhow!("Unable to resolve host: {host}"));
    }

    let target = addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .unwrap_or(addrs[0]);

    if target.is_ipv4() {
        if let Some(if_idx) = phys_if {
            let sock = TcpSocket::new_v4()?;
            let _ = bind_raw_socket_to_if_index(&sock, if_idx);
            return Ok(sock.connect(target).await?);
        }
    }
    Ok(TcpStream::connect(target).await?)
}

fn bind_relay_listener(preferred_port: u16) -> Result<(TcpListener, u16)> {
    if preferred_port > 0 {
        if let Ok(pair) = try_bind_tcp_reuse(preferred_port) {
            return Ok(pair);
        }
    }
    try_bind_tcp_reuse(0)
}

fn try_bind_tcp_reuse(port: u16) -> Result<(TcpListener, u16)> {
    try_bind_tcp_on_ipv4(Ipv4Addr::LOCALHOST, port)
}

fn try_bind_tcp_on_ipv4(bind_ip: Ipv4Addr, port: u16) -> Result<(TcpListener, u16)> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let addr = SocketAddr::from((bind_ip, port));
    socket.bind(&addr.into())?;
    socket.listen(256)?;
    let std_listener: std::net::TcpListener = socket.into();
    let actual_port = std_listener.local_addr()?.port();
    let listener = TcpListener::from_std(std_listener)?;
    Ok((listener, actual_port))
}

/// Recomputes IPv4 header checksum (RFC 791) and TCP segment checksum with IPv4 pseudo-header (RFC 793)
/// in-place after rewriting src/dst IP and TCP ports for transparent Split-Tunnel physical bypass NAT.
fn recompute_ipv4_and_tcp_checksum(pkt: &mut [u8]) -> bool {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return false;
    }
    let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
    if total_len < ihl + 20 {
        return false;
    }

    // 1. Recompute IPv4 header checksum
    pkt[10] = 0;
    pkt[11] = 0;
    let mut ip_sum: u32 = 0;
    for chunk in pkt[..ihl].chunks(2) {
        ip_sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (ip_sum >> 16) != 0 {
        ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16);
    }
    let ip_csum = (!(ip_sum as u16)).to_be_bytes();
    pkt[10] = ip_csum[0];
    pkt[11] = ip_csum[1];

    // 2. Recompute TCP checksum (pseudo-header + TCP header & payload)
    pkt[ihl + 16] = 0;
    pkt[ihl + 17] = 0;
    let tcp_len = (total_len - ihl) as u16;
    let mut tcp_sum: u32 = 0;
    tcp_sum += u16::from_be_bytes([pkt[12], pkt[13]]) as u32;
    tcp_sum += u16::from_be_bytes([pkt[14], pkt[15]]) as u32;
    tcp_sum += u16::from_be_bytes([pkt[16], pkt[17]]) as u32;
    tcp_sum += u16::from_be_bytes([pkt[18], pkt[19]]) as u32;
    tcp_sum += 6u32; // IPPROTO_TCP
    tcp_sum += tcp_len as u32;

    let tcp_slice = &pkt[ihl..total_len];
    let mut idx = 0;
    while idx + 1 < tcp_slice.len() {
        tcp_sum += u16::from_be_bytes([tcp_slice[idx], tcp_slice[idx + 1]]) as u32;
        idx += 2;
    }
    if idx < tcp_slice.len() {
        tcp_sum += u16::from_be_bytes([tcp_slice[idx], 0]) as u32;
    }
    while (tcp_sum >> 16) != 0 {
        tcp_sum = (tcp_sum & 0xFFFF) + (tcp_sum >> 16);
    }
    let tcp_csum = (!(tcp_sum as u16)).to_be_bytes();
    pkt[ihl + 16] = tcp_csum[0];
    pkt[ihl + 17] = tcp_csum[1];
    true
}

/// Recomputes IPv4 header checksum and UDP checksum (RFC 768) in-place after rewriting DNS destination/source IPs
/// for per-app Tunnel DNS forwarding in `AllowedOnly` Split-Tunnel mode.
fn recompute_ipv4_and_udp_checksum(pkt: &mut [u8]) -> bool {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != 17 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return false;
    }
    let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
    if total_len < ihl + 8 {
        return false;
    }

    // 1. Recompute IPv4 header checksum
    pkt[10] = 0;
    pkt[11] = 0;
    let mut ip_sum: u32 = 0;
    for chunk in pkt[..ihl].chunks(2) {
        ip_sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (ip_sum >> 16) != 0 {
        ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16);
    }
    let ip_csum = (!(ip_sum as u16)).to_be_bytes();
    pkt[10] = ip_csum[0];
    pkt[11] = ip_csum[1];

    // 2. Recompute UDP checksum with IPv4 pseudo-header
    pkt[ihl + 6] = 0;
    pkt[ihl + 7] = 0;
    let udp_len = (total_len - ihl) as u16;
    let mut udp_sum: u32 = 0;
    udp_sum += u16::from_be_bytes([pkt[12], pkt[13]]) as u32;
    udp_sum += u16::from_be_bytes([pkt[14], pkt[15]]) as u32;
    udp_sum += u16::from_be_bytes([pkt[16], pkt[17]]) as u32;
    udp_sum += u16::from_be_bytes([pkt[18], pkt[19]]) as u32;
    udp_sum += 17u32; // IPPROTO_UDP
    udp_sum += udp_len as u32;

    let udp_slice = &pkt[ihl..total_len];
    let mut idx = 0;
    while idx + 1 < udp_slice.len() {
        udp_sum += u16::from_be_bytes([udp_slice[idx], udp_slice[idx + 1]]) as u32;
        idx += 2;
    }
    if idx < udp_slice.len() {
        udp_sum += u16::from_be_bytes([udp_slice[idx], 0]) as u32;
    }
    while (udp_sum >> 16) != 0 {
        udp_sum = (udp_sum & 0xFFFF) + (udp_sum >> 16);
    }
    let mut u_csum = !(udp_sum as u16);
    if u_csum == 0 {
        u_csum = 0xFFFF;
    }
    let u_bytes = u_csum.to_be_bytes();
    pkt[ihl + 6] = u_bytes[0];
    pkt[ihl + 7] = u_bytes[1];
    true
}

/// Builds a valid RFC 793 IPv4 TCP `RST` reply for an orphaned non-SYN TCP packet so apps
/// immediately close stale pre-VPN sockets and reopen fresh connections cleanly on the right path.
fn build_ipv4_tcp_rst_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let flags = pkt[ihl + 13];
    // Never reply RST to an incoming RST
    if (flags & 0x04) != 0 {
        return None;
    }
    let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
    let tcp_hdr_len = (((pkt[ihl + 12] >> 4) as usize) * 4).max(20);
    let payload_len = total_len.saturating_sub(ihl + tcp_hdr_len);
    let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
    let ack = u32::from_be_bytes([pkt[ihl + 8], pkt[ihl + 9], pkt[ihl + 10], pkt[ihl + 11]]);

    let (rst_seq, rst_ack, rst_flags) = if (flags & 0x10) != 0 {
        (ack, 0u32, 0x04u8) // RST
    } else {
        let syn_fin = if (flags & 0x03) != 0 { 1usize } else { 0usize };
        let advance = (payload_len + syn_fin).max(1) as u32;
        (0u32, seq.wrapping_add(advance), 0x14u8) // RST | ACK
    };

    let mut out = vec![0u8; 40];
    out[0] = 0x45; // IPv4, IHL=20
    out[2..4].copy_from_slice(&40u16.to_be_bytes());
    out[6] = 0x40; // DF
    out[8] = 64; // TTL
    out[9] = 6; // TCP
    out[12..16].copy_from_slice(&pkt[16..20]); // src = orig dst
    out[16..20].copy_from_slice(&pkt[12..16]); // dst = orig src
    out[20..22].copy_from_slice(&pkt[ihl + 2..ihl + 4]); // src_port = orig dst_port
    out[22..24].copy_from_slice(&pkt[ihl..ihl + 2]); // dst_port = orig src_port
    out[24..28].copy_from_slice(&rst_seq.to_be_bytes());
    out[28..32].copy_from_slice(&rst_ack.to_be_bytes());
    out[32] = 0x50; // TCP header length = 20
    out[33] = rst_flags;
    if recompute_ipv4_and_tcp_checksum(&mut out) {
        Some(out)
    } else {
        None
    }
}

/// Peeks a TLS ClientHello SNI hostname or plaintext HTTP `Host:` header from initial TCP client bytes
/// so Transparent Exit-Node interception resolves domains remotely through the Exit Node (defeating ISP DNS poisoning).
fn peek_tls_sni_or_http_host(buf: &[u8]) -> Option<String> {
    // 1. TLS ClientHello SNI extraction (bounds-checked)
    if buf.len() >= 43 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01 {
        let mut pos = 43usize;
        let sid_len = *buf.get(pos)? as usize;
        pos = pos.checked_add(1 + sid_len)?;
        if pos + 2 > buf.len() {
            return None;
        }
        let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos = pos.checked_add(2 + cs_len)?;
        let cm_len = *buf.get(pos)? as usize;
        pos = pos.checked_add(1 + cm_len)?;
        if pos + 2 > buf.len() {
            return None;
        }
        let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos.saturating_add(ext_total).min(buf.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;
            if ext_type == 0x0000 && pos + 5 <= ext_end {
                let name_type = buf[pos + 2];
                let name_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
                if name_type == 0x00 && name_len > 0 && pos + 5 + name_len <= ext_end {
                    if let Ok(sni) = std::str::from_utf8(&buf[pos + 5..pos + 5 + name_len]) {
                        let clean = sni.trim().trim_end_matches('.');
                        if clean.contains('.')
                            && clean.len() <= 253
                            && clean
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                            && clean.parse::<IpAddr>().is_err()
                        {
                            return Some(clean.to_string());
                        }
                    }
                }
            }
            pos = pos.saturating_add(ext_len);
        }
    }

    // 2. Plaintext HTTP/1.x Host header extraction
    let is_http = buf.starts_with(b"GET ")
        || buf.starts_with(b"POST ")
        || buf.starts_with(b"HEAD ")
        || buf.starts_with(b"PUT ")
        || buf.starts_with(b"DELETE ")
        || buf.starts_with(b"OPTIONS ")
        || buf.starts_with(b"PATCH ");
    if is_http {
        let text = std::str::from_utf8(buf).ok()?;
        for line in text.lines().skip(1).take(24) {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("host") {
                    let raw = v.trim();
                    let host = raw
                        .rsplit_once(':')
                        .map(|(h, _)| h)
                        .unwrap_or(raw)
                        .trim()
                        .trim_matches(&['[', ']'][..])
                        .trim_end_matches('.');
                    if !host.is_empty()
                        && host.contains('.')
                        && host.len() <= 253
                        && host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                        && host.parse::<IpAddr>().is_err()
                    {
                        return Some(host.to_string());
                    }
                }
            }
        }
    }
    None
}

fn is_self_exe_path(proc_path: Option<&str>, self_exe_lower: Option<&str>) -> bool {
    match (proc_path, self_exe_lower) {
        (Some(p), Some(me)) => {
            let norm = p.replace('/', "\\").to_ascii_lowercase();
            let clean = norm
                .strip_prefix(r"\\?\")
                .or_else(|| norm.strip_prefix(r"\??\"))
                .unwrap_or(&norm);
            clean == me
        }
        _ => false,
    }
}

/// NAT table backing Vortex-RS's zero-drop Transparent Physical-NIC TCP Bypass and Exit-Node NAT.
struct TcpBypassNat {
    by_flow: HashMap<(u16, Ipv4Addr, u16), (u16, Instant)>,
    by_fake: HashMap<u16, (u16, Ipv4Addr, u16, Instant)>,
    by_fake_meta: HashMap<u16, (Ipv4Addr, u32, u32)>,
    next_port: u16,
}

impl TcpBypassNat {
    fn new() -> Self {
        Self {
            by_flow: HashMap::new(),
            by_fake: HashMap::new(),
            by_fake_meta: HashMap::new(),
            next_port: 20_000,
        }
    }

    fn get_or_alloc(
        &mut self,
        app_src_port: u16,
        real_dst_ip: Ipv4Addr,
        real_dst_port: u16,
        allow_alloc: bool,
    ) -> Option<u16> {
        let now = Instant::now();
        let key = (app_src_port, real_dst_ip, real_dst_port);
        if let Some((fake_port, ts)) = self.by_flow.get_mut(&key) {
            *ts = now;
            let fp = *fake_port;
            if let Some(entry) = self.by_fake.get_mut(&fp) {
                entry.3 = now;
            }
            return Some(fp);
        }
        if !allow_alloc {
            return None;
        }
        if self.by_fake.len() >= 16_000 {
            self.prune_expired(Duration::from_secs(60));
        }
        for _ in 0..40_000 {
            let cand = self.next_port;
            self.next_port = if self.next_port >= 60_000 {
                20_000
            } else {
                self.next_port + 1
            };
            if !self.by_fake.contains_key(&cand) {
                self.by_flow.insert(key, (cand, now));
                self.by_fake
                    .insert(cand, (app_src_port, real_dst_ip, real_dst_port, now));
                return Some(cand);
            }
        }
        None
    }

    fn set_orig_meta(&mut self, fake_port: u16, orig_src: Ipv4Addr, if_idx: u32, sub_if_idx: u32) {
        self.by_fake_meta
            .insert(fake_port, (orig_src, if_idx, sub_if_idx));
    }

    fn lookup_fake(&mut self, fake_port: u16) -> Option<(u16, Ipv4Addr, u16)> {
        let now = Instant::now();
        if let Some((app_src_port, dst_ip, dst_port, ts)) = self.by_fake.get_mut(&fake_port) {
            *ts = now;
            let res = (*app_src_port, *dst_ip, *dst_port);
            if let Some((_, fts)) = self.by_flow.get_mut(&res) {
                *fts = now;
            }
            Some(res)
        } else {
            None
        }
    }

    fn lookup_fake_meta(
        &mut self,
        fake_port: u16,
    ) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, u32, u32)> {
        let (app_src_port, dst_ip, dst_port) = self.lookup_fake(fake_port)?;
        let &(orig_src, if_idx, sub_if_idx) = self.by_fake_meta.get(&fake_port)?;
        Some((
            orig_src,
            app_src_port,
            dst_ip,
            dst_port,
            if_idx,
            sub_if_idx,
        ))
    }

    fn prune_expired(&mut self, max_age: Duration) {
        let now = Instant::now();
        let expired: Vec<u16> = self
            .by_fake
            .iter()
            .filter_map(|(&fp, &(_, _, _, ts))| {
                if now.saturating_duration_since(ts) > max_age {
                    Some(fp)
                } else {
                    None
                }
            })
            .collect();
        for fp in expired {
            if let Some((app_src, dst_ip, dst_port, _)) = self.by_fake.remove(&fp) {
                self.by_flow.remove(&(app_src, dst_ip, dst_port));
            }
            self.by_fake_meta.remove(&fp);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_transparent_exit_accept_loop(
    e_listener: TcpListener,
    nat_exit_accept: Arc<Mutex<TcpBypassNat>>,
    exit_node_slot: Arc<RwLock<Option<ExitNode>>>,
    live_rules_e: Arc<RwLock<SplitTunnelRules>>,
    running_e: Arc<AtomicBool>,
    mut shutdown_e: watch::Receiver<bool>,
    metrics_e: Arc<TunnelMetrics>,
    phys_if: Option<u32>,
) {
    tokio::spawn(async move {
        while running_e.load(Ordering::SeqCst) {
            tokio::select! {
                _ = shutdown_e.changed() => break,
                accepted = e_listener.accept() => {
                    let Ok((mut local_stream, peer_addr)) = accepted else {
                        continue;
                    };
                    let _ = local_stream.set_nodelay(true);
                    let fake_port = peer_addr.port();
                    let target_opt = nat_exit_accept.lock().lookup_fake(fake_port);
                    let Some((_, real_dst_ip, real_dst_port)) = target_opt else {
                        continue;
                    };
                    let node_opt = exit_node_slot.read().clone();
                    let Some(node) = node_opt else {
                        continue;
                    };
                    let rules_e = live_rules_e.clone();
                    let m = metrics_e.clone();
                    tokio::spawn(async move {
                        m.proxy_active_flows.fetch_add(1, Ordering::Relaxed);
                        m.refresh_total_flows();

                        // Peek initial client bytes to extract TLS SNI / HTTP Host so the Exit Node
                        // resolves domains remotely (defeating ISP DNS poisoning) & honors disallowed_domains.
                        let initial_buf: Vec<u8> = {
                            let mut peek_buf = vec![0u8; 2048];
                            match tokio::time::timeout(
                                Duration::from_millis(120),
                                local_stream.read(&mut peek_buf),
                            )
                            .await
                            {
                                Ok(Ok(0)) | Ok(Err(_)) => {
                                    m.proxy_active_flows.fetch_sub(1, Ordering::Relaxed);
                                    m.refresh_total_flows();
                                    return;
                                }
                                Ok(Ok(n)) => {
                                    peek_buf.truncate(n);
                                    peek_buf
                                }
                                Err(_) => Vec::new(),
                            }
                        };

                        let sniffed_host = peek_tls_sni_or_http_host(&initial_buf);
                        let bypass_domain = if let Some(ref dom) = sniffed_host {
                            let lower = dom.to_ascii_lowercase();
                            let r = rules_e.read();
                            r.disallowed_domains.iter().any(|d| {
                                let rule =
                                    d.trim().trim_start_matches('.').to_ascii_lowercase();
                                !rule.is_empty()
                                    && (lower == rule
                                        || lower.ends_with(&format!(".{rule}")))
                            })
                        } else {
                            false
                        };

                        let target_host = sniffed_host
                            .unwrap_or_else(|| real_dst_ip.to_string());

                        if bypass_domain {
                            if let Ok(mut phys_stream) =
                                connect_tcp_physical_bypass(&target_host, real_dst_port, phys_if)
                                    .await
                            {
                                if initial_buf.is_empty()
                                    || phys_stream.write_all(&initial_buf).await.is_ok()
                                {
                                    let _ = tokio::io::copy_bidirectional(
                                        &mut local_stream,
                                        &mut phys_stream,
                                    )
                                    .await;
                                }
                            }
                        } else if let Ok(mut exit_conn) =
                            connect_via_exit_node_with_fallback(
                                &node,
                                &target_host,
                                real_dst_port,
                                9000,
                                phys_if,
                            )
                            .await
                        {
                            let sent_ok = if initial_buf.is_empty() {
                                true
                            } else {
                                send_exit_payload(&mut exit_conn, &initial_buf)
                                    .await
                                    .is_ok()
                            };
                            if sent_ok {
                                let _ = relay_bidirectional(
                                    local_stream,
                                    exit_conn,
                                    m.tx_bytes.clone(),
                                    m.rx_bytes.clone(),
                                )
                                .await;
                            }
                        }
                        m.proxy_active_flows.fetch_sub(1, Ordering::Relaxed);
                        m.refresh_total_flows();
                    });
                }
            }
        }
    });
}

/// Resolves an IPv4 A-record directly through the Wintun tunnel DNS servers (`1.1.1.1` / `8.8.8.8`)
/// bound to `tun_if`, ensuring our local `127.0.0.1:10808` proxy is immune to ISP DNS poisoning even in
/// `AllowedOnly` Split-Tunnel mode where Windows OS DNS is kept untouched.
async fn resolve_ipv4_via_tunnel_dns(
    host: &str,
    tun_if: Option<u32>,
    tun_ipv4: Ipv4Addr,
    dns_servers: &[Ipv4Addr],
) -> Option<Ipv4Addr> {
    let clean = host.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return None;
    }
    let tx_id: u16 = {
        let mut b = [0u8; 2];
        rand::thread_rng().fill_bytes(&mut b);
        u16::from_be_bytes(b)
    };
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&tx_id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0x00);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    socket.set_nonblocking(true).ok()?;
    let bind_addr = SocketAddr::from((tun_ipv4, 0));
    if socket.bind(&bind_addr.into()).is_err() {
        let fallback = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        socket.bind(&fallback.into()).ok()?;
    }
    let std_udp: std::net::UdpSocket = socket.into();
    let _ = crate::wintun_drv::disable_windows_udp_connreset(&std_udp);
    if let Some(if_idx) = tun_if {
        let _ = bind_raw_socket_to_if_index(&std_udp, if_idx);
    }
    let udp = UdpSocket::from_std(std_udp).ok()?;

    let fallback_dns = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
    let targets: &[Ipv4Addr] = if dns_servers.is_empty() {
        &fallback_dns
    } else {
        dns_servers
    };

    for &dns_ip in targets.iter().take(2) {
        let _ = udp.send_to(&query, SocketAddrV4::new(dns_ip, 53)).await;
    }

    let mut resp = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_millis(1400), udp.recv(&mut resp))
        .await
        .ok()?
        .ok()?;
    if n < 12 || u16::from_be_bytes([resp[0], resp[1]]) != tx_id {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;

    // Skip questions
    for _ in 0..qdcount {
        while pos < n {
            let len = resp[pos] as usize;
            if len == 0 {
                pos += 1;
                break;
            }
            if (len & 0xC0) == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + len;
        }
        pos += 4; // QTYPE + QCLASS
        if pos > n {
            return None;
        }
    }

    // Parse answers for first valid IPv4 A record
    for _ in 0..ancount {
        if pos >= n {
            break;
        }
        while pos < n {
            let len = resp[pos] as usize;
            if len == 0 {
                pos += 1;
                break;
            }
            if (len & 0xC0) == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + len;
        }
        if pos + 10 > n {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > n {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]);
            if !ip.is_unspecified() && !ip.is_loopback() {
                return Some(ip);
            }
        }
        pos += rdlen;
    }
    None
}

/// Dials an outbound TCP stream explicitly through the active Wintun tunnel (`IP_UNICAST_IF = tun_if`
/// + tunnel DNS), guaranteeing `127.0.0.1:10808` proxy clients ALWAYS exit through the tunnel even
/// when Split Tunneling is in `AllowedOnly` mode.
async fn connect_tcp_via_tunnel(
    host: &str,
    port: u16,
    tun_if: Option<u32>,
    tun_ipv4: Ipv4Addr,
    dns_servers: &[Ipv4Addr],
) -> Result<TcpStream> {
    let target_v4 = if let Ok(IpAddr::V4(v4)) = host.parse::<IpAddr>() {
        Some(v4)
    } else if tun_if.is_some() {
        resolve_ipv4_via_tunnel_dns(host, tun_if, tun_ipv4, dns_servers).await
    } else {
        None
    };

    if let (Some(v4), Some(if_idx)) = (target_v4, tun_if) {
        let sock = TcpSocket::new_v4()?;
        let _ = sock.bind(SocketAddr::from((tun_ipv4, 0)));
        let _ = bind_raw_socket_to_if_index(&sock, if_idx);
        let stream = sock.connect(SocketAddr::from((v4, port))).await?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    if addrs.is_empty() {
        return Err(anyhow!("Unable to resolve host: {host}"));
    }
    let target = addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .unwrap_or(addrs[0]);

    if let (SocketAddr::V4(v4_addr), Some(if_idx)) = (target, tun_if) {
        let sock = TcpSocket::new_v4()?;
        let _ = sock.bind(SocketAddr::from((tun_ipv4, 0)));
        let _ = bind_raw_socket_to_if_index(&sock, if_idx);
        let stream = sock.connect(SocketAddr::V4(v4_addr)).await?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let stream = TcpStream::connect(target).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn build_stun_binding_request() -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0] = 0x00;
    pkt[1] = 0x01;
    pkt[4] = 0x21;
    pkt[5] = 0x12;
    pkt[6] = 0xA4;
    pkt[7] = 0x42;
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut pkt[8..20]);
    pkt
}

fn build_quic_v2_opener_packet() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xD0;
    pkt[1] = 0x6B;
    pkt[2] = 0x33;
    pkt[3] = 0x43;
    pkt[4] = 0xCF;
    pkt[5] = 0x08;
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut pkt[6..32]);
    pkt
}

fn build_dns_prime_packet() -> Vec<u8> {
    let mut pkt = vec![
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, b'c', b'l',
        b'o', b'u', b'd', b'f', b'l', b'a', b'r', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01,
        0x00, 0x01,
    ];
    let mut rng = rand::thread_rng();
    let mut id = [0u8; 2];
    rng.fill_bytes(&mut id);
    pkt[0] = id[0];
    pkt[1] = id[1];
    pkt
}

async fn run_pattn_masque_opener(
    config: &WireSockConfig,
    udp: &UdpSocket,
    endpoint_addr: SocketAddr,
    metrics: &TunnelMetrics,
) {
    let count = config.masque.opener_packets.clamp(1, 6) as usize;
    match config.masque.opener {
        MasqueOpener::Off => {}
        MasqueOpener::Stun => {
            let packets: Vec<[u8; 20]> = (0..count).map(|_| build_stun_binding_request()).collect();
            let stun_target = tokio::net::lookup_host(config.masque.stun_server.trim())
                .await
                .ok()
                .and_then(|mut it| it.next());
            for pkt in packets {
                if let Some(stun_addr) = stun_target {
                    let _ = udp.send_to(&pkt, stun_addr).await;
                }
                if let Ok(sent) = udp.send_to(&pkt, endpoint_addr).await {
                    metrics.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                    metrics.opener_packets_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        MasqueOpener::QuicV2 => {
            let packets: Vec<Vec<u8>> = (0..count).map(|_| build_quic_v2_opener_packet()).collect();
            for pkt in packets {
                if let Ok(sent) = udp.send_to(&pkt, endpoint_addr).await {
                    metrics.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                    metrics.opener_packets_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        MasqueOpener::DnsPrime => {
            let packets: Vec<Vec<u8>> = (0..count).map(|_| build_dns_prime_packet()).collect();
            for pkt in packets {
                if let Ok(sent) = udp.send_to(&pkt, endpoint_addr).await {
                    metrics.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                    metrics.opener_packets_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        MasqueOpener::TlsFragment => {
            if let Ok(Ok(mut tcp)) =
                tokio::time::timeout(Duration::from_millis(900), TcpStream::connect(endpoint_addr))
                    .await
            {
                let frag_len = config.masque.tls_fragment_len.clamp(8, 128) as usize;
                let delay =
                    Duration::from_millis(config.masque.tls_fragment_delay_ms.clamp(2, 60) as u64);
                let prime = vec![0x16u8, 0x03, 0x01, 0x00, frag_len as u8];
                if tcp.write_all(&prime).await.is_ok() {
                    metrics.opener_packets_sent.fetch_add(1, Ordering::Relaxed);
                }
                tokio::time::sleep(delay).await;
                let _ = tcp.shutdown().await;
            }
        }
        MasqueOpener::Auto => {
            let stun_pkts: Vec<[u8; 20]> = (0..2).map(|_| build_stun_binding_request()).collect();
            let quic_pkts: Vec<Vec<u8>> = (0..2).map(|_| build_quic_v2_opener_packet()).collect();
            let stun_target = tokio::net::lookup_host(config.masque.stun_server.trim())
                .await
                .ok()
                .and_then(|mut it| it.next());
            for pkt in stun_pkts {
                if let Some(stun_addr) = stun_target {
                    let _ = udp.send_to(&pkt, stun_addr).await;
                }
                if let Ok(sent) = udp.send_to(&pkt, endpoint_addr).await {
                    metrics.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                    metrics.opener_packets_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
            for pkt in quic_pkts {
                if let Ok(sent) = udp.send_to(&pkt, endpoint_addr).await {
                    metrics.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                    metrics.opener_packets_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

struct VerifiedWgSession {
    udp: Arc<UdpSocket>,
    tunn: Arc<Mutex<Box<Tunn>>>,
    endpoint_addr: SocketAddr,
    tx_bytes: u64,
    rx_bytes: u64,
}

/// Attempts a REAL WireGuard / AmneziaWG (WARP-Stealth / 1.0 / 1.5 / 2.0) Noise Handshake against `candidate`,
/// returning `Ok(VerifiedWgSession)` ONLY when the server responds with a cryptographically valid Type-2 Handshake Response.
async fn try_verified_wg_handshake(
    config: &WireSockConfig,
    candidate: SocketAddr,
    reserved: Option<[u8; 3]>,
    phys_if: Option<u32>,
    timeout_ms: u64,
    metrics: &TunnelMetrics,
) -> Result<VerifiedWgSession> {
    let mut tunn = build_boringtun(config)?;
    let udp = bind_physical_udp(candidate.is_ipv6(), phys_if)?;

    if config.protocol.is_masque() {
        run_pattn_masque_opener(config, &udp, candidate, metrics).await;
    }

    udp.connect(candidate).await?;

    let mut tx_acc = 0u64;
    let mut rx_acc = 0u64;
    let active_awg = if config.protocol == PrimaryProtocol::AmneziaWG {
        Some(&config.amnezia)
    } else {
        None
    };

    if let Some(awg) = active_awg {
        let jitter_ms = awg.packet_jitter_ms.min(25) as u64;
        // 1. Amnezia 1.5 / 2 / 3.1 CPS signature packets (I1..I5)
        let cps_packets = generate_amnezia_cps_packets(awg);
        for cps in cps_packets {
            if let Ok(sent) = udp.send(&cps).await {
                tx_acc += sent as u64;
                metrics.opener_packets_sent.fetch_add(1, Ordering::Relaxed);
            }
            if jitter_ms > 0 {
                tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
            }
        }
        // 2. Amnezia 1 / 1.5 / 2 / 3.1 pre-handshake junk burst (Jc, Jmin..Jmax)
        if awg.jc > 0 {
            let junk_packets = generate_amnezia_junk_packets(awg.jc, awg.jmin, awg.jmax);
            for junk in junk_packets {
                if let Ok(sent) = udp.send(&junk).await {
                    tx_acc += sent as u64;
                }
                if jitter_ms > 0 {
                    tokio::time::sleep(Duration::from_millis((jitter_ms / 2).max(1))).await;
                }
            }
        }
    }

    let mut out_buf = vec![0u8; 2048];
    let raw_init = match tunn.format_handshake_initiation(&mut out_buf, false) {
        TunnResult::WriteToNetwork(pkt) => pkt.to_vec(),
        _ => return Err(anyhow!("Failed to format WireGuard handshake initiation")),
    };
    let init_pkt = apply_amnezia_tx_obfuscation(raw_init, active_awg, reserved);
    tx_acc += udp.send(&init_pkt).await? as u64;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut retried = false;
    let retry_at = Instant::now() + Duration::from_millis(timeout_ms / 2);
    let mut rx_buf = vec![0u8; 2560];
    let mut dec_buf = vec![0u8; 2560];

    while Instant::now() < deadline {
        if !retried && Instant::now() >= retry_at {
            retried = true;
            if let Some(awg) = active_awg {
                if awg.jc > 0 {
                    let retry_junk =
                        generate_amnezia_junk_packets(awg.jc.min(2), awg.jmin, awg.jmax);
                    for j in retry_junk {
                        if let Ok(sent) = udp.send(&j).await {
                            tx_acc += sent as u64;
                        }
                    }
                }
            }
            if let Ok(sent) = udp.send(&init_pkt).await {
                tx_acc += sent as u64;
            }
        }
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(250));
        match tokio::time::timeout(rem, udp.recv(&mut rx_buf)).await {
            Ok(Ok(n)) if n >= 4 => {
                rx_acc += n as u64;
                let Some((pkt_type, stripped)) =
                    strip_amnezia_rx_obfuscation(&rx_buf[..n], active_awg)
                else {
                    continue;
                };

                match tunn.decapsulate(None, &stripped, &mut dec_buf) {
                    TunnResult::WriteToNetwork(resp) => {
                        let reply =
                            apply_amnezia_tx_obfuscation(resp.to_vec(), active_awg, reserved);
                        if let Ok(sent) = udp.send(&reply).await {
                            tx_acc += sent as u64;
                        }
                        if pkt_type == 2 {
                            return Ok(VerifiedWgSession {
                                udp: Arc::new(udp),
                                tunn: Arc::new(Mutex::new(tunn)),
                                endpoint_addr: candidate,
                                tx_bytes: tx_acc,
                                rx_bytes: rx_acc,
                            });
                        }
                    }
                    TunnResult::Done => {
                        if pkt_type == 2 {
                            return Ok(VerifiedWgSession {
                                udp: Arc::new(udp),
                                tunn: Arc::new(Mutex::new(tunn)),
                                endpoint_addr: candidate,
                                tx_bytes: tx_acc,
                                rx_bytes: rx_acc,
                            });
                        }
                    }
                    TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => {
                        return Ok(VerifiedWgSession {
                            udp: Arc::new(udp),
                            tunn: Arc::new(Mutex::new(tunn)),
                            endpoint_addr: candidate,
                            tx_bytes: tx_acc,
                            rx_bytes: rx_acc,
                        });
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    Err(anyhow!("Handshake timeout for {candidate}"))
}

fn generate_failover_warp_candidates(exclude: SocketAddr, count: usize) -> Vec<SocketAddr> {
    let mut rng = rand::thread_rng();
    let mut out = Vec::with_capacity(count);
    let mut attempts = 0usize;
    while out.len() < count && attempts < count * 6 {
        attempts += 1;
        let prefix =
            AUTO_FAILOVER_WARP_PREFIXES[(rng.next_u32() as usize) % AUTO_FAILOVER_WARP_PREFIXES.len()];
        let last_octet = 1 + (rng.next_u32() % 253) as u8;
        let port =
            AUTO_FAILOVER_WARP_PORTS[(rng.next_u32() as usize) % AUTO_FAILOVER_WARP_PORTS.len()];
        let addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], last_octet)),
            port,
        );
        if addr != exclude && !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// First attempts the user's configured endpoint. If blocked by ISP DPI (no handshake response),
/// automatically races a batch of clean WARP IP:Port candidates across adaptive AmneziaWG profiles
/// so both AmneziaWG and MASQUE establish fast, stable sessions reliably.
async fn establish_verified_wg_session(
    config: &WireSockConfig,
    primary_addr: SocketAddr,
    reserved: Option<[u8; 3]>,
    phys_if: Option<u32>,
    status_detail: &Arc<RwLock<String>>,
    metrics: &Arc<TunnelMetrics>,
) -> Result<(VerifiedWgSession, Option<String>)> {
    *status_detail.write() = format!(
        "Verifying {} handshake ({primary_addr})...",
        if config.protocol == PrimaryProtocol::AmneziaWG {
            config.amnezia.version.short_label()
        } else {
            config.protocol.label()
        }
    );
    if let Ok(sess) =
        try_verified_wg_handshake(config, primary_addr, reserved, phys_if, 2100, metrics).await
    {
        return Ok((sess, None));
    }

    // Do not failover to Cloudflare WARP IPs if user is connecting to a custom self-hosted AWG 1/1.5/2/3.1 server
    if config.protocol == PrimaryProtocol::AmneziaWG
        && !config.is_cloudflare_warp_peer()
        && config.amnezia.has_custom_framing()
    {
        return Err(anyhow!(
            "Amnezia ({}) handshake timed out on {primary_addr} — verify server S1-S4 / H1-H4 parameters",
            config.amnezia.version.label()
        ));
    }

    // Before leaving the user's configured endpoint, test the other 3 Amnezia versions (1, 1.5, 2, 3.1) in parallel!
    if config.protocol == PrimaryProtocol::AmneziaWG {
        *status_detail.write() = format!(
            "Testing Amnezia 1 / 1.5 / 2 / 3.1 on {primary_addr}..."
        );
        let (same_tx, mut same_rx) = mpsc::channel::<(VerifiedWgSession, Option<String>)>(1);
        let mut same_handles = Vec::new();
        for ver in AmneziaVersion::ALL {
            if ver == config.amnezia.version {
                continue;
            }
            let mut cfg_v = config.clone();
            cfg_v.amnezia = AmneziaParams::for_version(ver, true);
            let tx_v = same_tx.clone();
            let m_v = metrics.clone();
            same_handles.push(tokio::spawn(async move {
                if let Ok(sess) =
                    try_verified_wg_handshake(&cfg_v, primary_addr, reserved, phys_if, 1600, &m_v)
                        .await
                {
                    let _ = tx_v
                        .send((sess, Some(ver.as_conf_value().to_string())))
                        .await;
                }
            }));
        }
        drop(same_tx);
        let same_winner = tokio::time::timeout(Duration::from_millis(1800), same_rx.recv())
            .await
            .ok()
            .flatten();
        for h in same_handles {
            h.abort();
        }
        if let Some(win) = same_winner {
            return Ok(win);
        }
    }

    *status_detail.write() =
        "Configured endpoint blocked — racing 32 clean endpoints across Amnezia 1 / 1.5 / 2 / 3.1..."
            .into();
    let candidates = generate_failover_warp_candidates(primary_addr, 32);
    let (win_tx, mut win_rx) = mpsc::channel::<(VerifiedWgSession, Option<String>)>(1);
    let mut handles = Vec::with_capacity(candidates.len());

    let adaptive_versions: [AmneziaVersion; 4] = [
        AmneziaVersion::Awg31,
        AmneziaVersion::Awg20,
        AmneziaVersion::Awg15,
        AmneziaVersion::Awg10,
    ];

    for (idx, cand) in candidates.into_iter().enumerate() {
        let mut cfg_c = config.clone();
        let chosen_profile = if cfg_c.protocol == PrimaryProtocol::AmneziaWG {
            let ver = adaptive_versions[idx % adaptive_versions.len()];
            cfg_c.amnezia = AmneziaParams::for_version(ver, true);
            Some(ver.as_conf_value().to_string())
        } else {
            None
        };
        let tx_c = win_tx.clone();
        let m_c = metrics.clone();
        handles.push(tokio::spawn(async move {
            if let Ok(sess) =
                try_verified_wg_handshake(&cfg_c, cand, reserved, phys_if, 2400, &m_c).await
            {
                let _ = tx_c.send((sess, chosen_profile)).await;
            }
        }));
    }
    drop(win_tx);

    let winner = tokio::time::timeout(Duration::from_millis(3400), win_rx.recv())
        .await
        .ok()
        .flatten();

    for h in handles {
        h.abort();
    }

    winner.ok_or_else(|| {
        anyhow!(
            "No Amnezia / WARP UDP endpoint responded to handshake across v1/1.5/2/3.1. Run Amnezia Scan or enable an Exit Node."
        )
    })
}

/// Resolves bypassed Split-Tunnel domains to IPv4 addresses so Windows can install direct kernel routes.
async fn resolve_bypass_domain_ips(domains: &[String]) -> Vec<Ipv4Addr> {
    let mut handles = Vec::new();
    for dom in domains {
        let clean = dom.trim().trim_start_matches('.').to_string();
        if clean.is_empty() || !clean.contains('.') {
            continue;
        }
        handles.push(tokio::spawn(async move {
            let mut ips = Vec::new();
            if let Ok(Ok(iter)) = tokio::time::timeout(
                Duration::from_millis(1200),
                tokio::net::lookup_host((clean.as_str(), 443)),
            )
            .await
            {
                for addr in iter {
                    if let IpAddr::V4(v4) = addr.ip() {
                        if !v4.is_loopback() && !v4.is_unspecified() {
                            ips.push(v4);
                        }
                    }
                }
            }
            ips
        }));
    }

    let mut out = Vec::new();
    for h in handles {
        if let Ok(list) = h.await {
            for ip in list {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// Fetches current public egress IP directly bypassing any Windows System Proxy (shows WARP / Wintun IP).
async fn resolve_direct_ip_no_proxy() -> Option<String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .build()
        .ok()?;
    for _attempt in 0..2 {
        if let Ok(resp) = client
            .get("https://www.cloudflare.com/cdn-cgi/trace")
            .send()
            .await
        {
            if let Ok(body) = resp.text().await {
                if let Some(ip) = extract_trace_ip(&body) {
                    return Some(ip);
                }
            }
        }
        if let Ok(resp) = client.get("https://api.ipify.org").send().await {
            if let Ok(ip) = resp.text().await {
                let s = ip.trim().to_string();
                if s.parse::<IpAddr>().is_ok() {
                    return Some(s);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    None
}

/// Verifies REAL bidirectional IPv4/TCP traffic through an active Wintun interface BEFORE marking
/// the session `Connected` — eliminates Fake Connects completely!
async fn verify_wintun_real_egress(
    tun_if: Option<u32>,
    tun_ipv4: Ipv4Addr,
    timeout_ms: u64,
) -> Result<String> {
    let targets = [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(1, 0, 0, 1),
        Ipv4Addr::new(104, 16, 132, 229),
    ];
    let per_try = (timeout_ms / 2).clamp(1800, 4000);
    let mut last_err = String::from("no response");

    for dst_v4 in targets {
        let attempt_res: Result<String> = async {
            let sock = TcpSocket::new_v4()?;
            let _ = sock.bind(SocketAddr::from((tun_ipv4, 0)));
            if let Some(if_idx) = tun_if {
                let _ = bind_raw_socket_to_if_index(&sock, if_idx);
            }
            let mut stream = tokio::time::timeout(
                Duration::from_millis(per_try),
                sock.connect(SocketAddr::from((dst_v4, 80))),
            )
            .await
            .map_err(|_| anyhow!("connect timeout to {dst_v4}:80"))??;
            let _ = stream.set_nodelay(true);

            let req = b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nUser-Agent: Vortex-RS/1.0\r\nConnection: close\r\n\r\n";
            tokio::time::timeout(Duration::from_millis(per_try), stream.write_all(req))
                .await
                .map_err(|_| anyhow!("write timeout"))??;

            let mut resp = Vec::with_capacity(2048);
            let mut tmp = [0u8; 1024];
            let deadline = Instant::now() + Duration::from_millis(per_try);
            while Instant::now() < deadline && resp.len() < 8192 {
                let rem = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        resp.extend_from_slice(&tmp[..n]);
                        let txt = String::from_utf8_lossy(&resp);
                        if let Some(ip) = extract_trace_ip(&txt) {
                            return Ok(ip);
                        }
                    }
                    _ => break,
                }
            }
            let txt = String::from_utf8_lossy(&resp);
            extract_trace_ip(&txt).ok_or_else(|| anyhow!("no ip in trace from {dst_v4}"))
        }
        .await;

        match attempt_res {
            Ok(ip) => return Ok(ip),
            Err(e) => last_err = e.to_string(),
        }
    }

    Err(anyhow!(
        "Wintun tunnel opened, but real traffic failed to pass ({last_err})"
    ))
}

/// Fetches the REAL verified outbound IP THROUGH our local Chained Exit Node proxy (`127.0.0.1:<port>`).
async fn resolve_chained_exit_ip(local_proxy_port: u16) -> Option<String> {
    let proxy = reqwest::Proxy::all(&format!("http://127.0.0.1:{local_proxy_port}")).ok()?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(9))
        .build()
        .ok()?;
    for url in ["https://api.ipify.org", "http://api.ipify.org", "https://icanhazip.com"] {
        if let Ok(resp) = client.get(url).send().await {
            if let Ok(ip) = resp.text().await {
                let trimmed = ip.trim().to_string();
                if trimmed.parse::<IpAddr>().is_ok() {
                    return Some(trimmed);
                }
            }
        }
    }
    if let Ok(resp) = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await
    {
        if let Ok(body) = resp.text().await {
            for line in body.lines() {
                if let Some(ip) = line.strip_prefix("ip=") {
                    let s = ip.trim().to_string();
                    if s.parse::<IpAddr>().is_ok() {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

fn parse_primary_ipv4(address_field: &str) -> Ipv4Addr {
    for part in address_field.split(',') {
        let ip_part = part.trim().split('/').next().unwrap_or("").trim();
        if let Ok(v4) = ip_part.parse::<Ipv4Addr>() {
            return v4;
        }
    }
    Ipv4Addr::new(172, 16, 0, 2)
}

fn parse_dns_ipv4s(dns_field: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for part in dns_field.split(',') {
        if let Ok(v4) = part.trim().parse::<Ipv4Addr>() {
            out.push(v4);
        }
    }
    if out.is_empty() {
        out.push(Ipv4Addr::new(1, 1, 1, 1));
        out.push(Ipv4Addr::new(8, 8, 8, 8));
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn run_tunnel_session(
    mut config: WireSockConfig,
    chain: ChainConfig,
    mut warp_ctx: crate::warp::WarpRegisterContext,
    my_gen: u64,
    session_gen: Arc<AtomicU64>,
    mut shutdown_rx: watch::Receiver<bool>,
    running: Arc<AtomicBool>,
    status: Arc<RwLock<TunnelStatus>>,
    status_detail: Arc<RwLock<String>>,
    metrics: Arc<TunnelMetrics>,
    ips: Arc<RwLock<TunnelIpSnapshot>>,
    connected_since: Arc<RwLock<Option<Instant>>>,
    synced_config: Arc<Mutex<Option<SyncedSessionConfig>>>,
    net_guard: Arc<Mutex<SystemNetGuard>>,
    live_split_rules: Arc<RwLock<SplitTunnelRules>>,
    live_split_version: Arc<AtomicU64>,
    live_tun_ipv4: Arc<RwLock<Option<Ipv4Addr>>>,
) -> Result<()> {
    let mut synced_update = SyncedSessionConfig::default();
    let mut had_synced_changes = false;

    // Preserve candidate Exit Node lists before `warp_ctx` is consumed for optional WARP key registration
    let fallback_private_nodes = warp_ctx.private_exit_nodes.clone();
    let fallback_public_nodes = warp_ctx.public_exit_nodes.clone();

    // 1. 1-Click Auto-Registration: register a real Cloudflare WARP account (with automatic Iran DPI/Exit bypass)
    if config.private_key.trim().is_empty() {
        *status_detail.write() =
            "Auto-registering WARP key (Direct / TLS-Fragment / Exit Node)...".into();
        if warp_ctx.configured_endpoint.is_none() && !config.endpoint.trim().is_empty() {
            warp_ctx.configured_endpoint = Some(config.endpoint.clone());
        }
        if warp_ctx.selected_exit_node.is_none() {
            warp_ctx.selected_exit_node = chain.selected_node.clone();
        }
        let acct = crate::warp::register_warp_account_smart(warp_ctx).await?;
        config.private_key = acct.private_key.clone();
        if config.public_key.trim().is_empty() {
            config.public_key = acct.peer_public_key.clone();
        }
        config.address = format!("{}/32, {}/128", acct.ipv4, acct.ipv6);
        config.warp_client_id = acct.client_id.clone();
        config.warp_license = acct.license.clone();
        if config.endpoint.trim().is_empty() {
            config.endpoint = acct.endpoint.clone();
            synced_update.endpoint = Some(config.endpoint.clone());
        }

        synced_update.private_key = Some(config.private_key.clone());
        synced_update.public_key = Some(config.public_key.clone());
        synced_update.address = Some(config.address.clone());
        synced_update.warp_client_id = Some(config.warp_client_id.clone());
        synced_update.warp_license = Some(config.warp_license.clone());
        had_synced_changes = true;
        if !acct.via_route.is_empty() {
            *status_detail.write() =
                format!("WARP key obtained via {} — connecting...", acct.via_route);
        }
    }

    let mut exit_node = if chain.enabled {
        chain.selected_node.clone()
    } else {
        None
    };

    let is_wg_exit = exit_node
        .as_ref()
        .map(|n| matches!(n.protocol.to_ascii_uppercase().as_str(), "WG" | "WIREGUARD"))
        .unwrap_or(false);

    // 2. Capture physical Windows default gateway BEFORE any route or adapter changes
    let physical_gw: Option<PhysicalGateway> = detect_physical_default_gateway();
    let phys_if: Option<u32> = physical_gw.as_ref().map(|g| g.interface_index);

    // 3. Resolve primary endpoint and verify a REAL WireGuard / AmneziaWG Noise Handshake
    let configured_endpoint: SocketAddr = tokio::net::lookup_host(config.endpoint.trim())
        .await?
        .next()
        .ok_or_else(|| anyhow!("Unable to resolve endpoint: {}", config.endpoint))?;

    // Protect Cloudflare WARP peers from incompatible non-zero S1..S4 / custom H1..H4 framing
    // while keeping full AmneziaWG Jc/Jmin/Jmax + I1..I5 CPS stealth intact.
    if config.protocol == PrimaryProtocol::AmneziaWG
        && config.is_cloudflare_warp_peer()
        && config.amnezia.has_custom_framing()
    {
        config.amnezia = config.amnezia.warp_compatible_copy();
    }

    let warp_reserved = config.warp_reserved_bytes();

    let verified_wg = match establish_verified_wg_session(
        &config,
        configured_endpoint,
        warp_reserved,
        phys_if,
        &status_detail,
        &metrics,
    )
    .await
    {
        Ok((sess, winning_profile)) => {
            metrics.tx_bytes.fetch_add(sess.tx_bytes, Ordering::Relaxed);
            metrics.rx_bytes.fetch_add(sess.rx_bytes, Ordering::Relaxed);
            metrics.handshake_count.fetch_add(1, Ordering::Relaxed);
            if sess.endpoint_addr != configured_endpoint {
                synced_update.endpoint = Some(sess.endpoint_addr.to_string());
                had_synced_changes = true;
            }
            if let Some(prof) = winning_profile {
                let is_warp = config.is_cloudflare_warp_peer();
                config.amnezia.apply_scan_profile(&prof, is_warp);
                synced_update.amnezia_profile = Some(prof);
                had_synced_changes = true;
            }
            Some(sess)
        }
        Err(err) => {
            if exit_node.is_some() && !is_wg_exit {
                None
            } else {
                return Err(err);
            }
        }
    };

    let active_awg: Option<AmneziaParams> = if config.protocol == PrimaryProtocol::AmneziaWG {
        Some(config.amnezia.clone())
    } else {
        None
    };

    if had_synced_changes {
        *synced_config.lock() = Some(synced_update.clone());
    }

    let active_endpoint_addr = verified_wg
        .as_ref()
        .map(|s| s.endpoint_addr)
        .unwrap_or(configured_endpoint);

    // 3b. If user selected a WireGuard Exit Node (`wg://`), prepare true Double-Hop WireGuard-in-WireGuard!
    let mut inner_multihop: Option<(Arc<Mutex<Box<Tunn>>>, ParsedInnerWgNode)> = None;
    if is_wg_exit {
        if let Some(ref node) = exit_node {
            *status_detail.write() =
                format!("Configuring Multi-Hop WireGuard Exit ({})...", node.name);
            let parsed_inner = parse_wg_exit_node(node).await?;
            let inner_tunn = build_boringtun_raw(
                &parsed_inner.private_key,
                &parsed_inner.public_key,
                &parsed_inner.preshared_key,
                config.persistent_keepalive,
            )?;
            inner_multihop = Some((Arc::new(Mutex::new(inner_tunn)), parsed_inner));
        }
    }

    let proxy_exit_active = exit_node.is_some() && !is_wg_exit;

    // 4. Resolve bypass host IPs (verified WG endpoint + Split Tunnel bypassed domains; Exit Node IP ONLY when
    //    no WG/WARP tunnel is active, so WARP -> Exit Node double-hop stays intact!) BEFORE modifying Windows routes
    let mut bypass_ips: Vec<Ipv4Addr> = Vec::new();
    if let IpAddr::V4(ep_v4) = active_endpoint_addr.ip() {
        bypass_ips.push(ep_v4);
    }
    if proxy_exit_active && verified_wg.is_none() {
        if let Some(ref node) = exit_node {
            if let Some(ref rip) = node.resolved_ip {
                if let Ok(v4) = rip.trim().parse::<Ipv4Addr>() {
                    if !bypass_ips.contains(&v4) {
                        bypass_ips.push(v4);
                    }
                }
            }
            if let Ok(v4) = node.host.trim().parse::<Ipv4Addr>() {
                if !bypass_ips.contains(&v4) {
                    bypass_ips.push(v4);
                }
            } else if let Ok(Ok(addrs)) = tokio::time::timeout(
                Duration::from_millis(1200),
                tokio::net::lookup_host((node.host.as_str(), node.port)),
            )
            .await
            {
                for addr in addrs {
                    if let IpAddr::V4(v4) = addr.ip() {
                        if !v4.is_loopback() && !v4.is_unspecified() && !bypass_ips.contains(&v4) {
                            bypass_ips.push(v4);
                        }
                    }
                }
            }
        }
    }
    let domain_bypass_ips = resolve_bypass_domain_ips(&config.split.disallowed_domains).await;
    for ip in domain_bypass_ips {
        if !bypass_ips.contains(&ip) {
            bypass_ips.push(ip);
        }
    }

    let outer_tun_ipv4 = parse_primary_ipv4(&config.address);
    let effective_tun_ipv4 = inner_multihop
        .as_ref()
        .map(|(_, p)| p.inner_ipv4)
        .unwrap_or(outer_tun_ipv4);

    // 5. Connection Mode & Driver / NIC Management:
    //    - `FullTunnel`: System-wide Wintun NIC tunnel (optionally filtered by Split Tunnel rules)
    //    - `SplitTunnel`: Pure WinDivert per-app / per-folder packet interception (ZERO Wintun virtual adapter,
    //      ZERO system routing/DNS changes — only selected apps enter the tunnel while all other apps stay untouched!)
    //    - `LocalProxyOnly`: Pure `127.0.0.1:10808` SOCKS5/HTTP proxy over `WgNetStack` (zero Wintun, zero Admin)!
    let conn_mode = config.connection_mode;
    let effective_split = if conn_mode == ConnectionMode::SplitTunnel {
        let mut s = config.split.clone();
        if s.app_mode == SplitAppMode::AllApps {
            s.app_mode = SplitAppMode::AllowedOnly;
        }
        s
    } else if config.split_enabled {
        config.split.clone()
    } else {
        let mut relaxed = config.split.clone();
        relaxed.app_mode = SplitAppMode::AllApps;
        relaxed.allowed_apps.clear();
        relaxed.disallowed_apps.clear();
        relaxed.allowed_folders.clear();
        relaxed.disallowed_folders.clear();
        relaxed.allowed_domains.clear();
        relaxed
    };
    *live_split_rules.write() = effective_split.clone();
    live_split_version.fetch_add(1, Ordering::SeqCst);
    *live_tun_ipv4.write() = Some(effective_tun_ipv4);

    let is_allowed_only = effective_split.app_mode == SplitAppMode::AllowedOnly
        || conn_mode == ConnectionMode::SplitTunnel;
    let configure_dns = !is_allowed_only;
    let mut wintun_session: Option<Arc<WintunSession>> = None;
    let mut wd_net_handle: Option<Arc<WinDivertHandle>> = None;
    let mut wd_flow_handle: Option<Arc<WinDivertHandle>> = None;
    let self_wg_local_port: Option<u16> = verified_wg
        .as_ref()
        .and_then(|s| s.udp.local_addr().ok().map(|a| a.port()));
    let mut fallback_to_local_proxy_note: Option<String> = None;
    let dns_list = parse_dns_ipv4s(&config.dns);
    let dns_list_arc = Arc::new(dns_list.clone());

    if cfg!(target_os = "windows")
        && conn_mode.uses_wintun()
        && (verified_wg.is_some() || proxy_exit_active)
    {
        *status_detail.write() = "Configuring Wintun NIC & Windows routing...".into();
        let wintun_init_res: Result<Arc<WintunSession>> = async {
            let dll_path = ensure_wintun_dll().await?;
            let sess = WintunSession::open(&dll_path)?;
            tokio::time::sleep(Duration::from_millis(180)).await;
            let tun_mtu = if inner_multihop.is_some() {
                config.mtu.saturating_sub(64).max(1200)
            } else {
                config.mtu
            };
            let mut guard_lock = net_guard.lock();
            configure_windows_tun_routing(
                sess.interface_index(),
                sess.adapter_alias(),
                physical_gw.clone(),
                effective_tun_ipv4,
                &dns_list,
                configure_dns,
                tun_mtu,
                &bypass_ips,
                &effective_split.disallowed_ips,
                &mut guard_lock,
            )?;
            Ok(Arc::new(sess))
        }
        .await;

        match wintun_init_res {
            Ok(arc_sess) => {
                metrics.wintun_active.store(true, Ordering::Relaxed);
                wintun_session = Some(arc_sess);
            }
            Err(wintun_err) => {
                net_guard.lock().restore_all();
                metrics.wintun_active.store(false, Ordering::Relaxed);
                if config.auto_fallback_local_proxy {
                    *status_detail.write() =
                        "Wintun unavailable — switching to No-Wintun Local Proxy (127.0.0.1:10808)..."
                            .into();
                    fallback_to_local_proxy_note = Some(format!(
                        "Auto-fallback (No Wintun): {wintun_err}"
                    ));
                } else {
                    return Err(wintun_err);
                }
            }
        }
    } else if cfg!(target_os = "windows")
        && conn_mode.uses_windivert()
        && (verified_wg.is_some() || proxy_exit_active)
    {
        // 5b. WinDivert Split Tunnel Mode (ZERO Wintun virtual NIC, ZERO system routing/DNS modification!)
        *status_detail.write() =
            "Initializing WinDivert Per-App Split Tunnel (No Wintun NIC)...".into();
        let wd_init_res: Result<(Arc<WinDivertHandle>, Option<Arc<WinDivertHandle>>)> = async {
            let dll_path = ensure_windivert_files().await?;
            let lib = WinDivertLibrary::load(&dll_path)?;
            let flow_h = WinDivertHandle::open(
                &lib,
                "tcp or udp",
                WINDIVERT_LAYER_FLOW,
                0,
                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
            )
            .ok();
            let net_h = WinDivertHandle::open(
                &lib,
                "outbound and ip and !loopback and !impostor and (tcp or udp)",
                WINDIVERT_LAYER_NETWORK,
                0,
                0,
            )?;
            Ok((net_h, flow_h))
        }
        .await;

        match wd_init_res {
            Ok((net_h, flow_h)) => {
                metrics.windivert_active.store(true, Ordering::Relaxed);
                wd_net_handle = Some(net_h);
                wd_flow_handle = flow_h;
            }
            Err(wd_err) => {
                metrics.windivert_active.store(false, Ordering::Relaxed);
                if config.auto_fallback_local_proxy {
                    *status_detail.write() =
                        "WinDivert unavailable — switching to Local Proxy Only (127.0.0.1:10808)..."
                            .into();
                    fallback_to_local_proxy_note = Some(format!(
                        "Auto-fallback (WinDivert -> Local Proxy): {wd_err}"
                    ));
                } else {
                    return Err(wd_err);
                }
            }
        }
    }

    let mut tun_if_idx: Option<u32> = wintun_session.as_ref().and_then(|s| s.interface_index());
    let using_no_nic_mode = wintun_session.is_none();

    // 6. Bind Built-in Mixed SOCKS5 + HTTP/HTTPS CONNECT Local Proxy (127.0.0.1:10808 by default)
    let want_local_proxy =
        config.local_proxy_enabled || proxy_exit_active || using_no_nic_mode;
    let preferred_proxy_port = if config.local_proxy_port > 0 {
        config.local_proxy_port
    } else if chain.local_socks_port > 0 {
        chain.local_socks_port
    } else {
        10808
    };
    let (mut listener_opt, mut bound_port) = if want_local_proxy {
        let (l, p) = bind_relay_listener(preferred_proxy_port)?;
        metrics.bound_relay_port.store(p, Ordering::Relaxed);
        (Some(l), p)
    } else {
        metrics.bound_relay_port.store(0, Ordering::Relaxed);
        (None, 0)
    };

    // 6b. Launch Transparent Physical-NIC Split-Tunnel Bypass Engine + Transparent Exit-Node TCP NAT
    //     Always ready whenever Wintun is active so live Split Tunnel edits work immediately without reconnect!
    let active_exit_node: Arc<RwLock<Option<ExitNode>>> = Arc::new(RwLock::new(exit_node.clone()));
    let bypass_peer_ip = {
        let oct = effective_tun_ipv4.octets();
        let peer_last = if oct[3] == 254 { 253 } else { 254 };
        Ipv4Addr::new(oct[0], oct[1], oct[2], peer_last)
    };
    let exit_peer_ip = {
        let oct = effective_tun_ipv4.octets();
        let peer_last = if oct[3] == 252 { 251 } else { 252 };
        Ipv4Addr::new(oct[0], oct[1], oct[2], peer_last)
    };
    let tcp_bypass_nat = Arc::new(Mutex::new(TcpBypassNat::new()));
    let tcp_exit_nat = Arc::new(Mutex::new(TcpBypassNat::new()));
    let mut bypass_listen_port: u16 = 0;
    let mut exit_listen_port: u16 = 0;
    let mut udp_bypass_tx_opt: Option<mpsc::Sender<(u16, Ipv4Addr, u16, Vec<u8>)>> = None;

    if cfg!(target_os = "windows") && wintun_session.is_some() {
        let mut bypass_listener: Option<(TcpListener, u16)> = None;
        let mut last_bypass_bind_err: Option<String> = None;
        for attempt in 0..35 {
            match try_bind_tcp_on_ipv4(effective_tun_ipv4, 0) {
                Ok(pair) => {
                    bypass_listener = Some(pair);
                    break;
                }
                Err(err) => {
                    last_bypass_bind_err = Some(err.to_string());
                    // On explicit port conflict, probe dedicated high ports as well
                    for candidate_port in 41100u16..41108u16 {
                        if let Ok(pair) = try_bind_tcp_on_ipv4(effective_tun_ipv4, candidate_port) {
                            bypass_listener = Some(pair);
                            break;
                        }
                    }
                    if bypass_listener.is_some() {
                        break;
                    }
                }
            }
            if attempt == 5 {
                *status_detail.write() =
                    format!("Waiting for Wintun ({effective_tun_ipv4}) interface readiness...");
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        if let Some((b_listener, b_port)) = bypass_listener {
            bypass_listen_port = b_port;
            net_guard.lock().add_split_bypass_firewall_rule(
                effective_tun_ipv4,
                b_port,
                bypass_peer_ip,
            );
            let nat_accept = tcp_bypass_nat.clone();
            let running_b = running.clone();
            let mut shutdown_b = shutdown_rx.clone();
            tokio::spawn(async move {
                while running_b.load(Ordering::SeqCst) {
                    tokio::select! {
                        _ = shutdown_b.changed() => break,
                        accepted = b_listener.accept() => {
                            let Ok((mut local_stream, peer_addr)) = accepted else {
                                continue;
                            };
                            let _ = local_stream.set_nodelay(true);
                            let fake_port = peer_addr.port();
                            let target_opt = nat_accept.lock().lookup_fake(fake_port);
                            let Some((_, real_dst_ip, real_dst_port)) = target_opt else {
                                continue;
                            };
                            tokio::spawn(async move {
                                let phys_res: Result<TcpStream> = async {
                                    let sock = TcpSocket::new_v4()?;
                                    if let Some(if_idx) = phys_if {
                                        let _ = bind_raw_socket_to_if_index(&sock, if_idx);
                                    }
                                    let s = tokio::time::timeout(
                                        Duration::from_secs(12),
                                        sock.connect(SocketAddr::V4(SocketAddrV4::new(real_dst_ip, real_dst_port))),
                                    )
                                    .await
                                    .map_err(|_| anyhow!("bypass tcp connect timeout"))??;
                                    let _ = s.set_nodelay(true);
                                    Ok(s)
                                }
                                .await;
                                if let Ok(mut phys_stream) = phys_res {
                                    let _ = tokio::io::copy_bidirectional(&mut local_stream, &mut phys_stream).await;
                                }
                            });
                        }
                    }
                }
            });
        } else if is_allowed_only {
            let bind_reason = last_bypass_bind_err
                .unwrap_or_else(|| "socket bind timed out on Wintun IPv4".to_string());
            net_guard.lock().restore_all();
            metrics.wintun_active.store(false, Ordering::Relaxed);
            drop(wintun_session.take());
            tun_if_idx = None;
            if config.auto_fallback_local_proxy && (verified_wg.is_some() || proxy_exit_active) {
                if listener_opt.is_none() {
                    let (l, p) = bind_relay_listener(preferred_proxy_port)?;
                    metrics.bound_relay_port.store(p, Ordering::Relaxed);
                    listener_opt = Some(l);
                    bound_port = p;
                }
                *status_detail.write() = format!(
                    "Wintun Split-Bypass bind failed ({bind_reason}) — isolating selected traffic via Local Proxy (127.0.0.1:{bound_port})..."
                );
                fallback_to_local_proxy_note = Some(format!(
                    "Wintun ({effective_tun_ipv4}) bind error ({bind_reason}) -> Isolated Local Proxy (127.0.0.1:{bound_port})"
                ));
            } else {
                return Err(anyhow!(
                    "Failed to start Transparent Split-Tunnel Bypass listener on Wintun ({effective_tun_ipv4}) [{bind_reason}] — refusing to affect unselected apps."
                ));
            }
        }

        // Transparent Wintun -> Exit Node TCP Interceptor (so browsers & apps like Telegram Desktop
        // transparently route through VLESS/Trojan/SS/SOCKS5/HTTP Exit Nodes with remote SNI DNS & ZERO WARP leak!)
        if wintun_session.is_some() && proxy_exit_active {
            let mut exit_listener: Option<(TcpListener, u16)> = None;
            let mut last_exit_bind_err: Option<String> = None;
            for _attempt in 0..35 {
                match try_bind_tcp_on_ipv4(effective_tun_ipv4, 0) {
                    Ok(pair) => {
                        exit_listener = Some(pair);
                        break;
                    }
                    Err(err) => {
                        last_exit_bind_err = Some(err.to_string());
                        for candidate_port in 41120u16..41128u16 {
                            if let Ok(pair) = try_bind_tcp_on_ipv4(effective_tun_ipv4, candidate_port) {
                                exit_listener = Some(pair);
                                break;
                            }
                        }
                        if exit_listener.is_some() {
                            break;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            if let Some((e_listener, e_port)) = exit_listener {
                exit_listen_port = e_port;
                net_guard.lock().add_nat_firewall_rule(
                    "VortexRS-ExitChain",
                    effective_tun_ipv4,
                    e_port,
                    exit_peer_ip,
                );
                spawn_transparent_exit_accept_loop(
                    e_listener,
                    tcp_exit_nat.clone(),
                    active_exit_node.clone(),
                    live_split_rules.clone(),
                    running.clone(),
                    shutdown_rx.clone(),
                    metrics.clone(),
                    phys_if,
                );
            } else {
                let exit_bind_reason = last_exit_bind_err
                    .unwrap_or_else(|| "socket bind timed out on Wintun IPv4".to_string());
                net_guard.lock().restore_all();
                metrics.wintun_active.store(false, Ordering::Relaxed);
                drop(wintun_session.take());
                tun_if_idx = None;
                if config.auto_fallback_local_proxy && (verified_wg.is_some() || proxy_exit_active) {
                    if listener_opt.is_none() {
                        let (l, p) = bind_relay_listener(preferred_proxy_port)?;
                        metrics.bound_relay_port.store(p, Ordering::Relaxed);
                        listener_opt = Some(l);
                        bound_port = p;
                    }
                    fallback_to_local_proxy_note = Some(format!(
                        "Exit Chain bind on Wintun ({effective_tun_ipv4}) failed ({exit_bind_reason}) -> Isolated Local Proxy (127.0.0.1:{bound_port})"
                    ));
                } else {
                    return Err(anyhow!(
                        "Failed to bind Transparent Exit Node Chain interceptor on Wintun ({effective_tun_ipv4}) [{exit_bind_reason}] — refusing to fall back to direct WARP IP."
                    ));
                }
            }
        }

        if let Some(wt_udp) = wintun_session.clone() {
            let (u_tx, mut u_rx) = mpsc::channel::<(u16, Ipv4Addr, u16, Vec<u8>)>(2048);
            udp_bypass_tx_opt = Some(u_tx);
            let running_u = running.clone();
            let mut shutdown_u = shutdown_rx.clone();
            tokio::spawn(async move {
                let sockets: Arc<Mutex<HashMap<u16, (Arc<UdpSocket>, Instant)>>> =
                    Arc::new(Mutex::new(HashMap::new()));
                let mut prune_tick = tokio::time::interval(Duration::from_secs(15));
                let mut udp_ident: u16 = 40_000;
                while running_u.load(Ordering::SeqCst) {
                    tokio::select! {
                        _ = shutdown_u.changed() => break,
                        _ = prune_tick.tick() => {
                            let now = Instant::now();
                            sockets.lock().retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(45));
                        }
                        maybe_msg = u_rx.recv() => {
                            let Some((app_src_port, dst_v4, dst_port, payload)) = maybe_msg else {
                                break;
                            };
                            let existing_sock = {
                                let mut g = sockets.lock();
                                if let Some((s, ts)) = g.get_mut(&app_src_port) {
                                    *ts = Instant::now();
                                    Some(s.clone())
                                } else {
                                    None
                                }
                            };
                            let sock = if let Some(s) = existing_sock {
                                s
                            } else {
                                let Ok(raw_s) = bind_physical_udp(false, phys_if) else {
                                    continue;
                                };
                                let arc_s = Arc::new(raw_s);
                                sockets.lock().insert(app_src_port, (arc_s.clone(), Instant::now()));
                                let rx_sock = arc_s.clone();
                                let wt_reply = wt_udp.clone();
                                let running_r = running_u.clone();
                                let mut shutdown_r = shutdown_u.clone();
                                let sockets_clean = sockets.clone();
                                udp_ident = udp_ident.wrapping_add(1);
                                let mut local_id = udp_ident;
                                tokio::spawn(async move {
                                    let mut rbuf = vec![0u8; 4096];
                                    while running_r.load(Ordering::SeqCst) {
                                        tokio::select! {
                                            _ = shutdown_r.changed() => break,
                                            res = tokio::time::timeout(Duration::from_secs(45), rx_sock.recv_from(&mut rbuf)) => {
                                                match res {
                                                    Ok(Ok((n, SocketAddr::V4(remote_v4)))) if n > 0 => {
                                                        local_id = local_id.wrapping_add(1);
                                                        let ip_reply = wrap_ipv4_udp(
                                                            *remote_v4.ip(),
                                                            remote_v4.port(),
                                                            effective_tun_ipv4,
                                                            app_src_port,
                                                            &rbuf[..n],
                                                            local_id,
                                                        );
                                                        wt_reply.send_packet(&ip_reply);
                                                        if let Some((_, ts)) = sockets_clean.lock().get_mut(&app_src_port) {
                                                            *ts = Instant::now();
                                                        }
                                                    }
                                                    Ok(Ok(_)) => {}
                                                    _ => break,
                                                }
                                            }
                                        }
                                    }
                                    sockets_clean.lock().remove(&app_src_port);
                                });
                                arc_s
                            };
                            let _ = sock.send_to(&payload, SocketAddr::V4(SocketAddrV4::new(dst_v4, dst_port))).await;
                        }
                    }
                }
            });
        }
    }

    // 6c. WinDivert Transparent Exit-Node TCP Interceptor (bound on 0.0.0.0:<e_port>, zero Wintun NIC!)
    if cfg!(target_os = "windows") && wd_net_handle.is_some() && proxy_exit_active {
        let mut exit_listener: Option<(TcpListener, u16)> = None;
        let mut last_exit_bind_err: Option<String> = None;
        match try_bind_tcp_on_ipv4(Ipv4Addr::UNSPECIFIED, 0) {
            Ok(pair) => exit_listener = Some(pair),
            Err(err) => {
                last_exit_bind_err = Some(err.to_string());
                for candidate_port in 41120u16..41128u16 {
                    if let Ok(pair) = try_bind_tcp_on_ipv4(Ipv4Addr::UNSPECIFIED, candidate_port) {
                        exit_listener = Some(pair);
                        break;
                    }
                }
            }
        }
        if let Some((e_listener, e_port)) = exit_listener {
            exit_listen_port = e_port;
            net_guard.lock().add_nat_firewall_rule(
                "VortexRS-WinDivertExit",
                Ipv4Addr::UNSPECIFIED,
                e_port,
                WINDIVERT_EXIT_FAKE_PEER,
            );
            spawn_transparent_exit_accept_loop(
                e_listener,
                tcp_exit_nat.clone(),
                active_exit_node.clone(),
                live_split_rules.clone(),
                running.clone(),
                shutdown_rx.clone(),
                metrics.clone(),
                phys_if,
            );
        } else {
            let exit_bind_reason =
                last_exit_bind_err.unwrap_or_else(|| "socket bind failed on 0.0.0.0".to_string());
            if let Some(ref h) = wd_net_handle {
                h.shutdown();
            }
            if let Some(ref f) = wd_flow_handle {
                f.shutdown();
            }
            wd_net_handle = None;
            wd_flow_handle = None;
            metrics.windivert_active.store(false, Ordering::Relaxed);
            if config.auto_fallback_local_proxy {
                if listener_opt.is_none() {
                    let (l, p) = bind_relay_listener(preferred_proxy_port)?;
                    metrics.bound_relay_port.store(p, Ordering::Relaxed);
                    listener_opt = Some(l);
                    bound_port = p;
                }
                fallback_to_local_proxy_note = Some(format!(
                    "WinDivert Exit Chain bind failed ({exit_bind_reason}) -> Local Proxy (127.0.0.1:{bound_port})"
                ));
            } else {
                return Err(anyhow!(
                    "Failed to bind WinDivert Exit Chain interceptor (0.0.0.0) [{exit_bind_reason}] — refusing to fall back to direct WARP IP."
                ));
            }
        }
    }

    // 7. Launch REAL Bidirectional Packet Pump (Wintun NIC OR WinDivert Split + Userspace WgNetStack)
    let active_netstack: Arc<RwLock<Option<Arc<WgNetStack>>>> = Arc::new(RwLock::new(None));
    let wintun_tx_slot: Arc<RwLock<Option<Arc<WintunSession>>>> =
        Arc::new(RwLock::new(wintun_session.clone()));
    let dns_rewrite_map: Arc<Mutex<HashMap<u16, (Ipv4Addr, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let wd_tcp_nat: Arc<Mutex<HashMap<(u16, Ipv4Addr, u16), (Ipv4Addr, u32, u32, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let wd_udp_nat: Arc<Mutex<HashMap<(u16, Ipv4Addr, u16), (Ipv4Addr, u32, u32, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let wd_udp_port_nat: Arc<Mutex<HashMap<u16, (Ipv4Addr, u32, u32, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (ns_pkt_tx, mut ns_pkt_rx) = mpsc::channel::<Vec<u8>>(4096);
    let has_verified_wg = verified_wg.is_some();
    let inner_tunn_arc = inner_multihop.as_ref().map(|(t, _)| t.clone());
    let inner_meta = inner_multihop.as_ref().map(|(_, p)| {
        (p.endpoint_v4, p.endpoint_port, p.reserved)
    });
    let mut wg_tunn_for_7b: Option<Arc<Mutex<Box<Tunn>>>> = None;
    let mut tx_pkt_sender_for_7b: Option<mpsc::Sender<Vec<u8>>> = None;

    if let Some(wg) = verified_wg {
        let udp = wg.udp;
        let wg_tunn = wg.tunn;
        let (tx_pkt_sender, mut tx_pkt_receiver) = mpsc::channel::<Vec<u8>>(4096);
        wg_tunn_for_7b = Some(wg_tunn.clone());
        tx_pkt_sender_for_7b = Some(tx_pkt_sender.clone());

        // 7a. Async UDP writer task (transmits outer WireGuard/AmneziaWG frames to verified endpoint)
        let udp_tx = udp.clone();
        let metrics_tx = metrics.clone();
        let mut shutdown_tx_loop = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_tx_loop.changed() => break,
                    maybe_pkt = tx_pkt_receiver.recv() => {
                        let Some(pkt) = maybe_pkt else { break };
                        if let Ok(sent) = udp_tx.send(&pkt).await {
                            metrics_tx.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
        });

        // 7a-virt. Userspace WgNetStack TX pump (active in SplitTunnel / LocalProxyOnly / Wintun-Fallback!)
        {
            let tunn_ns = wg_tunn.clone();
            let inner_ns = inner_tunn_arc.clone();
            let awg_ns = active_awg.clone();
            let tx_ns = tx_pkt_sender.clone();
            let mut shutdown_ns = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut enc_buf = vec![0u8; 4096];
                let mut inner_enc_buf = vec![0u8; 4096];
                let mut ip_ident: u16 = 500;
                loop {
                    tokio::select! {
                        _ = shutdown_ns.changed() => break,
                        maybe_raw = ns_pkt_rx.recv() => {
                            let Some(raw_ip_pkt) = maybe_raw else { break };
                            let payload_for_outer: Option<Vec<u8>> =
                                if let (Some(ref in_tunn), Some((in_ep_v4, in_ep_port, in_res))) =
                                    (&inner_ns, inner_meta)
                                {
                                    let mut g = in_tunn.lock();
                                    match g.encapsulate(&raw_ip_pkt, &mut inner_enc_buf) {
                                        TunnResult::WriteToNetwork(inner_wg) => {
                                            let mut v = inner_wg.to_vec();
                                            stamp_warp_reserved(&mut v, in_res);
                                            ip_ident = ip_ident.wrapping_add(1);
                                            Some(wrap_ipv4_udp(
                                                outer_tun_ipv4,
                                                MULTIHOP_INNER_SRC_PORT,
                                                in_ep_v4,
                                                in_ep_port,
                                                &v,
                                                ip_ident,
                                            ))
                                        }
                                        _ => None,
                                    }
                                } else {
                                    Some(raw_ip_pkt)
                                };

                            if let Some(outer_plain) = payload_for_outer {
                                let encrypted: Option<Vec<u8>> = {
                                    let mut guard = tunn_ns.lock();
                                    match guard.encapsulate(&outer_plain, &mut enc_buf) {
                                        TunnResult::WriteToNetwork(wg_pkt) => Some(
                                            apply_amnezia_tx_obfuscation(
                                                wg_pkt.to_vec(),
                                                awg_ns.as_ref(),
                                                warp_reserved,
                                            ),
                                        ),
                                        _ => None,
                                    }
                                };
                                if let Some(wg_pkt) = encrypted {
                                    let _ = tx_ns.send(wg_pkt).await;
                                }
                            }
                        }
                    }
                }
            });
        }

        if wintun_session.is_none() {
            let stack = WgNetStack::new(effective_tun_ipv4, ns_pkt_tx.clone(), shutdown_rx.clone());
            *active_netstack.write() = Some(stack);
        }

        // Kick off Inner WireGuard Handshake through Outer WARP tunnel if Multi-Hop WG is active
        if let (Some(ref in_tunn), Some((in_ep_v4, in_ep_port, in_res))) =
            (&inner_tunn_arc, inner_meta)
        {
            let mut inner_out = vec![0u8; 2048];
            let init_inner_opt = {
                let mut g = in_tunn.lock();
                match g.format_handshake_initiation(&mut inner_out, false) {
                    TunnResult::WriteToNetwork(p) => {
                        let mut v = p.to_vec();
                        stamp_warp_reserved(&mut v, in_res);
                        Some(v)
                    }
                    _ => None,
                }
            };
            if let Some(inner_init) = init_inner_opt {
                let ip_wrapped = wrap_ipv4_udp(
                    outer_tun_ipv4,
                    MULTIHOP_INNER_SRC_PORT,
                    in_ep_v4,
                    in_ep_port,
                    &inner_init,
                    1,
                );
                let mut outer_enc = vec![0u8; 4096];
                let outer_pkt = {
                    let mut g = wg_tunn.lock();
                    match g.encapsulate(&ip_wrapped, &mut outer_enc) {
                        TunnResult::WriteToNetwork(p) => Some(apply_amnezia_tx_obfuscation(
                            p.to_vec(),
                            active_awg.as_ref(),
                            warp_reserved,
                        )),
                        _ => None,
                    }
                };
                if let Some(pkt) = outer_pkt {
                    let _ = tx_pkt_sender.send(pkt).await;
                }
            }
        }

        // 7c. UDP -> Strip Amnezia/WARP -> Outer BoringTun::decapsulate -> (Optional Inner WG) -> Wintun / WgNetStack + Timers
        let udp_rx = udp.clone();
        let running_udp = running.clone();
        let metrics_udp = metrics.clone();
        let mut shutdown_udp = shutdown_rx.clone();
        let tunn_rx = wg_tunn.clone();
        let inner_rx = inner_tunn_arc.clone();
        let wintun_tx = wintun_tx_slot.clone();
        let netstack_rx = active_netstack.clone();
        let awg_rx = active_awg.clone();
        let dns_rewrite_rx = dns_rewrite_map.clone();
        let wd_net_rx = wd_net_handle.clone();
        let wd_tcp_nat_rx = wd_tcp_nat.clone();
        let wd_udp_nat_rx = wd_udp_nat.clone();
        let wd_udp_port_rx = wd_udp_port_nat.clone();
        tokio::spawn(async move {
            let mut rx_buf = vec![0u8; 4096];
            let mut dec_buf = vec![0u8; 4096];
            let mut inner_dec_buf = vec![0u8; 4096];
            let mut rx_ident: u16 = 30000;
            let mut timer_tick = tokio::time::interval(Duration::from_millis(250));
            let mut last_rx_at = Instant::now();
            let mut last_decoy_at = Instant::now();
            let mut last_rehandshake_at = Instant::now();
            let mut tx_at_last_rx = metrics_udp.tx_bytes.load(Ordering::Relaxed);
            while running_udp.load(Ordering::SeqCst) {
                tokio::select! {
                    _ = shutdown_udp.changed() => break,
                    res = udp_rx.recv(&mut rx_buf) => {
                        let Ok(n) = res else { continue };
                        if n == 0 { continue; }
                        last_rx_at = Instant::now();
                        tx_at_last_rx = metrics_udp.tx_bytes.load(Ordering::Relaxed);
                        metrics_udp.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);

                        let Some((incoming_type, stripped)) =
                            strip_amnezia_rx_obfuscation(&rx_buf[..n], awg_rx.as_ref())
                        else {
                            continue;
                        };

                        let mut reply_packets: Vec<Vec<u8>> = Vec::new();
                        let mut tun_packets: Vec<Vec<u8>> = Vec::new();
                        {
                            let mut guard = tunn_rx.lock();
                            match guard.decapsulate(None, &stripped, &mut dec_buf) {
                                TunnResult::WriteToNetwork(resp) => {
                                    reply_packets.push(apply_amnezia_tx_obfuscation(
                                        resp.to_vec(),
                                        awg_rx.as_ref(),
                                        warp_reserved,
                                    ));
                                    loop {
                                        match guard.decapsulate(None, &[], &mut dec_buf) {
                                            TunnResult::WriteToNetwork(more) => {
                                                reply_packets.push(apply_amnezia_tx_obfuscation(
                                                    more.to_vec(),
                                                    awg_rx.as_ref(),
                                                    warp_reserved,
                                                ));
                                            }
                                            TunnResult::WriteToTunnelV4(p, _)
                                            | TunnResult::WriteToTunnelV6(p, _) => {
                                                tun_packets.push(p.to_vec());
                                            }
                                            _ => break,
                                        }
                                    }
                                }
                                TunnResult::WriteToTunnelV4(p, _)
                                | TunnResult::WriteToTunnelV6(p, _) => {
                                    tun_packets.push(p.to_vec());
                                }
                                _ => {}
                            }
                        }

                        if incoming_type == 2 {
                            metrics_udp.handshake_count.fetch_add(1, Ordering::Relaxed);
                        }

                        // If Multi-Hop WireGuard is active, intercept inner WG UDP frames and decapsulate through inner_tunn
                        let mut final_tun_packets: Vec<Vec<u8>> = Vec::new();
                        if let (Some(ref in_tunn), Some((in_ep_v4, in_ep_port, in_res))) =
                            (&inner_rx, inner_meta)
                        {
                            let mut inner_replies: Vec<Vec<u8>> = Vec::new();
                            for tp in tun_packets {
                                if let Some(inner_udp_payload) =
                                    unwrap_ipv4_udp(&tp, in_ep_v4, MULTIHOP_INNER_SRC_PORT)
                                {
                                    if let Some((in_type, in_stripped)) =
                                        strip_amnezia_rx_obfuscation(inner_udp_payload, None)
                                    {
                                        if in_type == 2 {
                                            metrics_udp
                                                .handshake_count
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        let mut ig = in_tunn.lock();
                                        match ig.decapsulate(None, &in_stripped, &mut inner_dec_buf)
                                        {
                                            TunnResult::WriteToNetwork(r) => {
                                                let mut rv = r.to_vec();
                                                stamp_warp_reserved(&mut rv, in_res);
                                                inner_replies.push(rv);
                                                loop {
                                                    match ig.decapsulate(
                                                        None,
                                                        &[],
                                                        &mut inner_dec_buf,
                                                    ) {
                                                        TunnResult::WriteToNetwork(more) => {
                                                            let mut mv = more.to_vec();
                                                            stamp_warp_reserved(&mut mv, in_res);
                                                            inner_replies.push(mv);
                                                        }
                                                        TunnResult::WriteToTunnelV4(p, _)
                                                        | TunnResult::WriteToTunnelV6(p, _) => {
                                                            final_tun_packets.push(p.to_vec());
                                                        }
                                                        _ => break,
                                                    }
                                                }
                                            }
                                            TunnResult::WriteToTunnelV4(p, _)
                                            | TunnResult::WriteToTunnelV6(p, _) => {
                                                final_tun_packets.push(p.to_vec());
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            if !inner_replies.is_empty() {
                                let mut og = tunn_rx.lock();
                                let mut oenc = vec![0u8; 4096];
                                for ir in inner_replies {
                                    rx_ident = rx_ident.wrapping_add(1);
                                    let wrapped = wrap_ipv4_udp(
                                        outer_tun_ipv4,
                                        MULTIHOP_INNER_SRC_PORT,
                                        in_ep_v4,
                                        in_ep_port,
                                        &ir,
                                        rx_ident,
                                    );
                                    if let TunnResult::WriteToNetwork(op) =
                                        og.encapsulate(&wrapped, &mut oenc)
                                    {
                                        reply_packets.push(apply_amnezia_tx_obfuscation(
                                            op.to_vec(),
                                            awg_rx.as_ref(),
                                            warp_reserved,
                                        ));
                                    }
                                }
                            }
                        } else {
                            final_tun_packets = tun_packets;
                        }

                        for rp in reply_packets {
                            if let Ok(sent) = udp_rx.send(&rp).await {
                                metrics_udp.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                            }
                        }
                        let ns_cur = netstack_rx.read().clone();
                        let wt_cur = if ns_cur.is_some() {
                            if wintun_tx.read().is_some() {
                                *wintun_tx.write() = None;
                            }
                            None
                        } else {
                            wintun_tx.read().clone()
                        };

                        for mut tp in final_tun_packets {
                            let mut delivered_to_windivert = false;
                            if let Some(ref wd) = wd_net_rx {
                                if tp.len() >= 28 && (tp[0] >> 4) == 4 {
                                    let proto = tp[9];
                                    let ihl = ((tp[0] & 0x0F) as usize) * 4;
                                    if ihl >= 20 {
                                        let src_v4 =
                                            Ipv4Addr::new(tp[12], tp[13], tp[14], tp[15]);
                                        if proto == 6 && tp.len() >= ihl + 20 {
                                            let s_port =
                                                u16::from_be_bytes([tp[ihl], tp[ihl + 1]]);
                                            let d_port =
                                                u16::from_be_bytes([tp[ihl + 2], tp[ihl + 3]]);
                                            let meta_opt = {
                                                let mut map = wd_tcp_nat_rx.lock();
                                                if let Some((orig_src, if_idx, sub_if_idx, ts)) =
                                                    map.get_mut(&(d_port, src_v4, s_port))
                                                {
                                                    *ts = Instant::now();
                                                    Some((*orig_src, *if_idx, *sub_if_idx))
                                                } else {
                                                    None
                                                }
                                            };
                                            if let Some((orig_src, if_idx, sub_if_idx)) = meta_opt {
                                                tp[16..20].copy_from_slice(&orig_src.octets());
                                                let mut in_addr = WinDivertAddress::default();
                                                in_addr.set_outbound(false);
                                                in_addr.set_impostor(true);
                                                in_addr.set_network(if_idx, sub_if_idx);
                                                wd.calc_checksums(&mut tp, &mut in_addr);
                                                let _ = wd.send(&tp, &in_addr);
                                                delivered_to_windivert = true;
                                            }
                                        } else if proto == 17 && tp.len() >= ihl + 8 {
                                            let s_port =
                                                u16::from_be_bytes([tp[ihl], tp[ihl + 1]]);
                                            let d_port =
                                                u16::from_be_bytes([tp[ihl + 2], tp[ihl + 3]]);
                                            let meta_opt = {
                                                let mut map = wd_udp_nat_rx.lock();
                                                if let Some((orig_src, if_idx, sub_if_idx, ts)) =
                                                    map.get_mut(&(d_port, src_v4, s_port))
                                                {
                                                    *ts = Instant::now();
                                                    Some((*orig_src, *if_idx, *sub_if_idx))
                                                } else {
                                                    None
                                                }
                                            }
                                            .or_else(|| {
                                                if s_port != 53 {
                                                    let mut pmap = wd_udp_port_rx.lock();
                                                    pmap.get_mut(&d_port).map(
                                                        |(orig_src, if_idx, sub_if_idx, ts)| {
                                                            *ts = Instant::now();
                                                            (*orig_src, *if_idx, *sub_if_idx)
                                                        },
                                                    )
                                                } else {
                                                    None
                                                }
                                            });
                                            if let Some((orig_src, if_idx, sub_if_idx)) = meta_opt {
                                                if s_port == 53 {
                                                    let orig_dns = {
                                                        let mut m = dns_rewrite_rx.lock();
                                                        m.remove(&d_port).map(|(ip, _)| ip)
                                                    };
                                                    if let Some(orig_ip) = orig_dns {
                                                        tp[12..16]
                                                            .copy_from_slice(&orig_ip.octets());
                                                    }
                                                }
                                                tp[16..20].copy_from_slice(&orig_src.octets());
                                                let mut in_addr = WinDivertAddress::default();
                                                in_addr.set_outbound(false);
                                                in_addr.set_impostor(true);
                                                in_addr.set_network(if_idx, sub_if_idx);
                                                wd.calc_checksums(&mut tp, &mut in_addr);
                                                let _ = wd.send(&tp, &in_addr);
                                                delivered_to_windivert = true;
                                            }
                                        }
                                    }
                                }
                            }

                            if !delivered_to_windivert {
                                if let Some(ref ns) = ns_cur {
                                    ns.on_inbound_ip_packet(&tp);
                                } else if let Some(ref wt) = wt_cur {
                                    if tp.len() >= 28 && (tp[0] >> 4) == 4 && tp[9] == 17 {
                                        let ihl = ((tp[0] & 0x0F) as usize) * 4;
                                        if ihl >= 20 && tp.len() >= ihl + 8 {
                                            let s_port =
                                                u16::from_be_bytes([tp[ihl], tp[ihl + 1]]);
                                            let d_port =
                                                u16::from_be_bytes([tp[ihl + 2], tp[ihl + 3]]);
                                            if s_port == 53 {
                                                let orig_dns = {
                                                    let mut m = dns_rewrite_rx.lock();
                                                    m.remove(&d_port).map(|(ip, _)| ip)
                                                };
                                                if let Some(orig_ip) = orig_dns {
                                                    tp[12..16].copy_from_slice(&orig_ip.octets());
                                                    let _ =
                                                        recompute_ipv4_and_udp_checksum(&mut tp);
                                                }
                                            }
                                        }
                                    }
                                    wt.send_packet(&tp);
                                }
                            }
                        }
                    }
                    _ = timer_tick.tick() => {
                        let mut timer_pkts: Vec<Vec<u8>> = Vec::new();
                        {
                            let mut guard = tunn_rx.lock();
                            let mut tmp = vec![0u8; 256];
                            if let TunnResult::WriteToNetwork(pkt) = guard.update_timers(&mut tmp) {
                                // When BoringTun triggers a WireGuard re-handshake (type 1), prepend Amnezia CPS + Junk!
                                if pkt.first().copied() == Some(1) {
                                    if let Some(ref awg) = awg_rx {
                                        timer_pkts.extend(generate_amnezia_cps_packets(awg));
                                        if awg.jc > 0 {
                                            timer_pkts.extend(generate_amnezia_junk_packets(
                                                awg.jc.min(4),
                                                awg.jmin,
                                                awg.jmax,
                                            ));
                                        }
                                    }
                                }
                                timer_pkts.push(apply_amnezia_tx_obfuscation(
                                    pkt.to_vec(),
                                    awg_rx.as_ref(),
                                    warp_reserved,
                                ));
                            }
                        }

                        // WireSock Core + Amnezia 2 / 3.1 Anti-DPI Idle Decoy & Silent-Stall Self-Heal
                        if let Some(ref awg) = awg_rx {
                            let decoy_secs = awg.decoy_keepalive_secs as u64;
                            if decoy_secs > 0
                                && last_rx_at.elapsed() >= Duration::from_secs(decoy_secs)
                                && last_decoy_at.elapsed() >= Duration::from_secs(decoy_secs)
                            {
                                last_decoy_at = Instant::now();
                                timer_pkts.extend(generate_amnezia_junk_packets(
                                    1,
                                    awg.jmin.max(24),
                                    awg.jmax.max(64).min(160),
                                ));
                            }

                            let cur_tx = metrics_udp.tx_bytes.load(Ordering::Relaxed);
                            if cur_tx > tx_at_last_rx.saturating_add(512)
                                && last_rx_at.elapsed() >= Duration::from_secs(18)
                                && last_rehandshake_at.elapsed() >= Duration::from_secs(15)
                            {
                                last_rehandshake_at = Instant::now();
                                timer_pkts.extend(generate_amnezia_cps_packets(awg));
                                if awg.jc > 0 {
                                    timer_pkts.extend(generate_amnezia_junk_packets(
                                        awg.jc.min(4),
                                        awg.jmin,
                                        awg.jmax,
                                    ));
                                }
                                let mut guard = tunn_rx.lock();
                                let mut hbuf = vec![0u8; 256];
                                if let TunnResult::WriteToNetwork(h_pkt) =
                                    guard.format_handshake_initiation(&mut hbuf, true)
                                {
                                    timer_pkts.push(apply_amnezia_tx_obfuscation(
                                        h_pkt.to_vec(),
                                        awg_rx.as_ref(),
                                        warp_reserved,
                                    ));
                                }
                            }
                        }

                        // Inner Multi-Hop WG keepalive / rekey timers
                        if let (Some(ref in_tunn), Some((in_ep_v4, in_ep_port, in_res))) =
                            (&inner_rx, inner_meta)
                        {
                            let inner_timer_opt = {
                                let mut ig = in_tunn.lock();
                                let mut tmp = vec![0u8; 256];
                                match ig.update_timers(&mut tmp) {
                                    TunnResult::WriteToNetwork(p) => {
                                        let mut v = p.to_vec();
                                        stamp_warp_reserved(&mut v, in_res);
                                        Some(v)
                                    }
                                    _ => None,
                                }
                            };
                            if let Some(ipkt) = inner_timer_opt {
                                rx_ident = rx_ident.wrapping_add(1);
                                let wrapped = wrap_ipv4_udp(
                                    outer_tun_ipv4,
                                    MULTIHOP_INNER_SRC_PORT,
                                    in_ep_v4,
                                    in_ep_port,
                                    &ipkt,
                                    rx_ident,
                                );
                                let mut og = tunn_rx.lock();
                                let mut oenc = vec![0u8; 4096];
                                if let TunnResult::WriteToNetwork(op) =
                                    og.encapsulate(&wrapped, &mut oenc)
                                {
                                    timer_pkts.push(apply_amnezia_tx_obfuscation(
                                        op.to_vec(),
                                        awg_rx.as_ref(),
                                        warp_reserved,
                                    ));
                                }
                            }
                        }
                        for pkt in timer_pkts {
                            if let Ok(sent) = udp_rx.send(&pkt).await {
                                metrics_udp.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        });
    }

    // 7b. Wintun -> Live Split Tunnel (Ancestry + Path + Case-Insensitive) + Per-App Tunnel DNS
    //     + Transparent Physical-NIC Bypass + Transparent Exit-Node TCP NAT -> (Optional Inner WG) -> Outer BoringTun
    if let Some(wintun_rx) = wintun_session.clone() {
        let running_tun = running.clone();
        let live_rules_tun = live_split_rules.clone();
        let live_ver_tun = live_split_version.clone();
        let metrics_tun = metrics.clone();
        let tunn_tx_opt = wg_tunn_for_7b.clone();
        let tx_sender_opt = tx_pkt_sender_for_7b.clone();
        let inner_tx = inner_tunn_arc.clone();
        let dns_set = dns_list.clone();
        let dns_rewrite_tx = dns_rewrite_map.clone();
        let awg_tx = active_awg.clone();
        let tcp_nat_pump = tcp_bypass_nat.clone();
        let tcp_exit_nat_pump = tcp_exit_nat.clone();
        let udp_bypass_pump = udp_bypass_tx_opt.clone();
        let self_exe_lower = std::env::current_exe().ok().map(|p| {
            let s = p.to_string_lossy().to_ascii_lowercase();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        });

        tokio::task::spawn_blocking(move || {
            let mut enc_buf = vec![0u8; 4096];
            let mut inner_enc_buf = vec![0u8; 4096];
            let mut ip_ident: u16 = 10;
            let mut active_flow_map: HashMap<(u8, u16, Ipv4Addr, u16), Instant> = HashMap::new();
            let mut proc_cache: HashMap<(u8, u16), (Vec<String>, Instant)> = HashMap::new();
            // Stores `(should_tunnel, is_self_proc, last_seen)` so Packet #2+ of Vortex-RS's own WARP->ExitNode
            // connections ALWAYS preserves `is_self_proc == true` and never loops into `tcp_exit_nat`!
            let mut tcp_flow_decision: HashMap<(u16, Ipv4Addr, u16), (bool, bool, Instant)> =
                HashMap::new();
            let mut cached_ver = live_ver_tun.load(Ordering::Acquire);
            let mut rules_cur = live_rules_tun.read().clone();
            let mut last_prune = Instant::now();

            while running_tun.load(Ordering::SeqCst)
                && metrics_tun.wintun_active.load(Ordering::Relaxed)
            {
                let cur_ver = live_ver_tun.load(Ordering::Acquire);
                if cur_ver != cached_ver {
                    rules_cur = live_rules_tun.read().clone();
                    cached_ver = cur_ver;
                    tcp_flow_decision.clear();
                    proc_cache.clear();
                }

                if last_prune.elapsed() >= Duration::from_secs(1) {
                    let now = Instant::now();
                    active_flow_map
                        .retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(25));
                    proc_cache
                        .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(2));
                    tcp_flow_decision
                        .retain(|_, (_, _, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(90));
                    dns_rewrite_tx
                        .lock()
                        .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(20));
                    if bypass_listen_port > 0 {
                        tcp_nat_pump.lock().prune_expired(Duration::from_secs(120));
                    }
                    if exit_listen_port > 0 {
                        tcp_exit_nat_pump
                            .lock()
                            .prune_expired(Duration::from_secs(120));
                    }
                    metrics_tun
                        .tun_active_flows
                        .store(active_flow_map.len() as u64, Ordering::Relaxed);
                    metrics_tun.refresh_total_flows();
                    last_prune = now;
                }

                let Some(mut raw_ip_pkt) = wintun_rx.receive_packet(25) else {
                    continue;
                };
                if raw_ip_pkt.len() < 20 {
                    continue;
                }

                let is_allowed_only_cur = rules_cur.app_mode == SplitAppMode::AllowedOnly;
                let version = raw_ip_pkt[0] >> 4;
                if version == 4 {
                    let dst_v4 = Ipv4Addr::new(
                        raw_ip_pkt[16],
                        raw_ip_pkt[17],
                        raw_ip_pkt[18],
                        raw_ip_pkt[19],
                    );
                    if dst_v4.is_loopback()
                        || dst_v4.is_broadcast()
                        || dst_v4.is_multicast()
                        || dst_v4.is_link_local()
                        || dst_v4.is_unspecified()
                    {
                        continue;
                    }

                    let proto = raw_ip_pkt[9];
                    let ihl = ((raw_ip_pkt[0] & 0x0F) as usize) * 4;
                    if ihl < 20 || raw_ip_pkt.len() < ihl {
                        continue;
                    }
                    let (src_port, dst_port) = if raw_ip_pkt.len() >= ihl + 4
                        && (proto == 6 || proto == 17)
                    {
                        (
                            u16::from_be_bytes([raw_ip_pkt[ihl], raw_ip_pkt[ihl + 1]]),
                            u16::from_be_bytes([raw_ip_pkt[ihl + 2], raw_ip_pkt[ihl + 3]]),
                        )
                    } else {
                        (0, 0)
                    };

                    // 1a) Reverse NAT path for Transparent TCP Physical Bypass Listener
                    if proto == 6
                        && bypass_listen_port > 0
                        && dst_v4 == bypass_peer_ip
                        && src_port == bypass_listen_port
                        && raw_ip_pkt.len() >= ihl + 20
                    {
                        let fake_port = dst_port;
                        if let Some((app_src_port, real_dst_ip, real_dst_port)) =
                            tcp_nat_pump.lock().lookup_fake(fake_port)
                        {
                            raw_ip_pkt[12..16].copy_from_slice(&real_dst_ip.octets());
                            raw_ip_pkt[16..20].copy_from_slice(&effective_tun_ipv4.octets());
                            raw_ip_pkt[ihl..ihl + 2]
                                .copy_from_slice(&real_dst_port.to_be_bytes());
                            raw_ip_pkt[ihl + 2..ihl + 4]
                                .copy_from_slice(&app_src_port.to_be_bytes());
                            if recompute_ipv4_and_tcp_checksum(&mut raw_ip_pkt) {
                                wintun_rx.send_packet(&raw_ip_pkt);
                            }
                        }
                        continue;
                    }

                    // 1b) Reverse NAT path for Transparent Exit-Node TCP Listener
                    if proto == 6
                        && exit_listen_port > 0
                        && dst_v4 == exit_peer_ip
                        && src_port == exit_listen_port
                        && raw_ip_pkt.len() >= ihl + 20
                    {
                        let fake_port = dst_port;
                        if let Some((app_src_port, real_dst_ip, real_dst_port)) =
                            tcp_exit_nat_pump.lock().lookup_fake(fake_port)
                        {
                            raw_ip_pkt[12..16].copy_from_slice(&real_dst_ip.octets());
                            raw_ip_pkt[16..20].copy_from_slice(&effective_tun_ipv4.octets());
                            raw_ip_pkt[ihl..ihl + 2]
                                .copy_from_slice(&real_dst_port.to_be_bytes());
                            raw_ip_pkt[ihl + 2..ihl + 4]
                                .copy_from_slice(&app_src_port.to_be_bytes());
                            if recompute_ipv4_and_tcp_checksum(&mut raw_ip_pkt) {
                                wintun_rx.send_packet(&raw_ip_pkt);
                            }
                        }
                        continue;
                    }

                    // 2) Per-App Tunnel DNS (UDP port 53) — prevents ISP DNS poisoning for allowed apps
                    //    while keeping unselected apps' DNS strictly on the physical NIC!
                    if proto == 17 && dst_port == 53 && raw_ip_pkt.len() >= ihl + 8 {
                        let tunnel_dns_allowed =
                            if !rules_cur.needs_process_lookup() && dns_set.contains(&dst_v4) {
                                true
                            } else if src_port != 0 {
                                let now = Instant::now();
                                let proc_chain = proc_cache
                                    .get(&(17, src_port))
                                    .and_then(|(c, ts)| {
                                        if now.saturating_duration_since(*ts)
                                            < Duration::from_secs(2)
                                        {
                                            Some(c.clone())
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or_else(|| {
                                        let resolved = resolve_windows_udp_process_chain(
                                            src_port,
                                            Some(effective_tun_ipv4),
                                        );
                                        if !resolved.is_empty() {
                                            proc_cache
                                                .insert((17, src_port), (resolved.clone(), now));
                                        }
                                        resolved
                                    });
                                let self_dns = is_self_exe_path(
                                    proc_chain.first().map(|s| s.as_str()),
                                    self_exe_lower.as_deref(),
                                );
                                self_dns || rules_cur.should_tunnel_app_chain(&proc_chain)
                            } else {
                                !is_allowed_only_cur
                            };

                        if tunnel_dns_allowed && has_verified_wg && !dns_set.is_empty() {
                            if dst_v4 != dns_set[0] {
                                dns_rewrite_tx
                                    .lock()
                                    .insert(src_port, (dst_v4, Instant::now()));
                                raw_ip_pkt[16..20].copy_from_slice(&dns_set[0].octets());
                                let _ = recompute_ipv4_and_udp_checksum(&mut raw_ip_pkt);
                            }
                            if src_port != 0 {
                                active_flow_map
                                    .insert((proto, src_port, dns_set[0], 53), Instant::now());
                                metrics_tun
                                    .tun_active_flows
                                    .store(active_flow_map.len() as u64, Ordering::Relaxed);
                                metrics_tun.refresh_total_flows();
                            }
                        } else {
                            if let Some(ref u_tx) = udp_bypass_pump {
                                let udp_len = u16::from_be_bytes([
                                    raw_ip_pkt[ihl + 4],
                                    raw_ip_pkt[ihl + 5],
                                ]) as usize;
                                let end = if udp_len >= 8 {
                                    (ihl + udp_len).min(raw_ip_pkt.len())
                                } else {
                                    raw_ip_pkt.len()
                                };
                                if end > ihl + 8 {
                                    let payload = raw_ip_pkt[ihl + 8..end].to_vec();
                                    let _ = u_tx.try_send((src_port, dst_v4, dst_port, payload));
                                }
                            }
                            continue;
                        }
                    } else {
                        let is_tcp_syn = proto == 6
                            && raw_ip_pkt.len() >= ihl + 20
                            && (raw_ip_pkt[ihl + 13] & 0x02) != 0
                            && (raw_ip_pkt[ihl + 13] & 0x10) == 0;

                        // 3) Evaluate Split Tunneling with exact 4-tuple + ancestry PID lookup & safe pinning
                        let (should_tunnel, is_self_proc) = if proto == 6
                            && !is_tcp_syn
                            && tcp_flow_decision.contains_key(&(src_port, dst_v4, dst_port))
                        {
                            let now = Instant::now();
                            let entry = tcp_flow_decision
                                .get_mut(&(src_port, dst_v4, dst_port))
                                .unwrap();
                            entry.2 = now;
                            (entry.0, entry.1)
                        } else {
                            let need_proc = rules_cur.needs_process_lookup() || proxy_exit_active;

                            let proc_chain: Vec<String> =
                                if need_proc && src_port != 0 && (proto == 6 || proto == 17) {
                                    let now = Instant::now();
                                    let cached_hit = if is_tcp_syn {
                                        None
                                    } else {
                                        proc_cache.get(&(proto, src_port)).and_then(|(c, ts)| {
                                            if now.saturating_duration_since(*ts)
                                                < Duration::from_secs(2)
                                            {
                                                Some(c.clone())
                                            } else {
                                                None
                                            }
                                        })
                                    };
                                    if let Some(hit) = cached_hit {
                                        hit
                                    } else {
                                        let resolved = match proto {
                                            6 => resolve_windows_tcp_process_chain(
                                                src_port,
                                                Some(effective_tun_ipv4),
                                                Some(dst_v4),
                                                Some(dst_port),
                                                is_tcp_syn,
                                            ),
                                            17 => resolve_windows_udp_process_chain(
                                                src_port,
                                                Some(effective_tun_ipv4),
                                            ),
                                            _ => Vec::new(),
                                        };
                                        if !resolved.is_empty() {
                                            proc_cache
                                                .insert((proto, src_port), (resolved.clone(), now));
                                        }
                                        resolved
                                    }
                                } else {
                                    Vec::new()
                                };

                            let self_proc = is_self_exe_path(
                                proc_chain.first().map(|s| s.as_str()),
                                self_exe_lower.as_deref(),
                            );

                            let decision = if self_proc {
                                true
                            } else {
                                rules_cur.should_tunnel_chain(
                                    &proc_chain,
                                    IpAddr::V4(dst_v4),
                                    None,
                                )
                            };

                            // Never pin `false` when a transient PID lookup returned empty!
                            if proto == 6
                                && src_port != 0
                                && dst_port != 0
                                && (!need_proc || !proc_chain.is_empty())
                            {
                                tcp_flow_decision.insert(
                                    (src_port, dst_v4, dst_port),
                                    (decision, self_proc, Instant::now()),
                                );
                            }
                            (decision, self_proc)
                        };

                        // 4) Bypass path: transparently forward unselected apps out physical NIC (ZERO impact on other apps!)
                        if !should_tunnel {
                            if proto == 6
                                && bypass_listen_port > 0
                                && raw_ip_pkt.len() >= ihl + 20
                            {
                                if let Some(fake_port) = tcp_nat_pump.lock().get_or_alloc(
                                    src_port,
                                    dst_v4,
                                    dst_port,
                                    is_tcp_syn,
                                ) {
                                    raw_ip_pkt[12..16].copy_from_slice(&bypass_peer_ip.octets());
                                    raw_ip_pkt[16..20]
                                        .copy_from_slice(&effective_tun_ipv4.octets());
                                    raw_ip_pkt[ihl..ihl + 2]
                                        .copy_from_slice(&fake_port.to_be_bytes());
                                    raw_ip_pkt[ihl + 2..ihl + 4]
                                        .copy_from_slice(&bypass_listen_port.to_be_bytes());
                                    if recompute_ipv4_and_tcp_checksum(&mut raw_ip_pkt) {
                                        wintun_rx.send_packet(&raw_ip_pkt);
                                    }
                                } else if !is_tcp_syn {
                                    // Immediately RST orphaned non-SYN TCP sockets so unselected apps reopen cleanly on physical NIC
                                    if let Some(rst) = build_ipv4_tcp_rst_reply(&raw_ip_pkt) {
                                        wintun_rx.send_packet(&rst);
                                    }
                                }
                            } else if proto == 17 && raw_ip_pkt.len() >= ihl + 8 {
                                if let Some(ref u_tx) = udp_bypass_pump {
                                    let udp_len = u16::from_be_bytes([
                                        raw_ip_pkt[ihl + 4],
                                        raw_ip_pkt[ihl + 5],
                                    ]) as usize;
                                    let end = if udp_len >= 8 {
                                        (ihl + udp_len).min(raw_ip_pkt.len())
                                    } else {
                                        raw_ip_pkt.len()
                                    };
                                    if end > ihl + 8 {
                                        let payload = raw_ip_pkt[ihl + 8..end].to_vec();
                                        let _ = u_tx.try_send((src_port, dst_v4, dst_port, payload));
                                    }
                                }
                            }
                            continue;
                        }

                        // 5) STRICT Exit-Node Chaining Guard:
                        //    When `proxy_exit_active == true`, NO non-self app traffic may EVER leak directly into WARP!
                        //    - TCP -> transparently intercepted through `e_listener` -> Exit Node (with remote SNI DNS).
                        //    - Non-DNS UDP (QUIC/WebRTC/etc.) & ICMP -> dropped so browsers/apps use Exit Node TCP (ZERO WARP IP leak!).
                        if proxy_exit_active && !is_self_proc {
                            if proto == 6 && exit_listen_port > 0 && raw_ip_pkt.len() >= ihl + 20 {
                                if let Some(fake_port) = tcp_exit_nat_pump.lock().get_or_alloc(
                                    src_port,
                                    dst_v4,
                                    dst_port,
                                    is_tcp_syn,
                                ) {
                                    raw_ip_pkt[12..16].copy_from_slice(&exit_peer_ip.octets());
                                    raw_ip_pkt[16..20]
                                        .copy_from_slice(&effective_tun_ipv4.octets());
                                    raw_ip_pkt[ihl..ihl + 2]
                                        .copy_from_slice(&fake_port.to_be_bytes());
                                    raw_ip_pkt[ihl + 2..ihl + 4]
                                        .copy_from_slice(&exit_listen_port.to_be_bytes());
                                    if recompute_ipv4_and_tcp_checksum(&mut raw_ip_pkt) {
                                        wintun_rx.send_packet(&raw_ip_pkt);
                                    }
                                    active_flow_map
                                        .insert((proto, src_port, dst_v4, dst_port), Instant::now());
                                    metrics_tun
                                        .tun_active_flows
                                        .store(active_flow_map.len() as u64, Ordering::Relaxed);
                                    metrics_tun.refresh_total_flows();
                                } else if !is_tcp_syn {
                                    // Immediately RST stale pre-VPN keep-alive sockets so browser reconnects via Exit Node!
                                    if let Some(rst) = build_ipv4_tcp_rst_reply(&raw_ip_pkt) {
                                        wintun_rx.send_packet(&rst);
                                    }
                                }
                            }
                            // NEVER fall through to direct WARP (`tunn_tx`) when Exit Node chaining is active!
                            continue;
                        }

                        if src_port != 0 || dst_port != 0 {
                            active_flow_map
                                .insert((proto, src_port, dst_v4, dst_port), Instant::now());
                            metrics_tun
                                .tun_active_flows
                                .store(active_flow_map.len() as u64, Ordering::Relaxed);
                            metrics_tun.refresh_total_flows();
                        }
                    }
                } else if is_allowed_only_cur || proxy_exit_active {
                    // Never leak unclassified IPv6 packets into direct WARP in AllowedOnly or Exit-Node Chaining mode!
                    continue;
                }

                // Encapsulate via Inner WG (if Multi-Hop) then Outer WG/AmneziaWG when active
                if let (Some(ref tunn_tx), Some(ref tx_sender)) = (&tunn_tx_opt, &tx_sender_opt) {
                    let payload_for_outer: Option<Vec<u8>> =
                        if let (Some(ref in_tunn), Some((in_ep_v4, in_ep_port, in_res))) =
                            (&inner_tx, inner_meta)
                        {
                            let mut g = in_tunn.lock();
                            match g.encapsulate(&raw_ip_pkt, &mut inner_enc_buf) {
                                TunnResult::WriteToNetwork(inner_wg) => {
                                    let mut v = inner_wg.to_vec();
                                    stamp_warp_reserved(&mut v, in_res);
                                    ip_ident = ip_ident.wrapping_add(1);
                                    Some(wrap_ipv4_udp(
                                        outer_tun_ipv4,
                                        MULTIHOP_INNER_SRC_PORT,
                                        in_ep_v4,
                                        in_ep_port,
                                        &v,
                                        ip_ident,
                                    ))
                                }
                                _ => None,
                            }
                        } else {
                            Some(raw_ip_pkt)
                        };

                    if let Some(outer_plain) = payload_for_outer {
                        let encrypted: Option<Vec<u8>> = {
                            let mut guard = tunn_tx.lock();
                            match guard.encapsulate(&outer_plain, &mut enc_buf) {
                                TunnResult::WriteToNetwork(wg_pkt) => Some(
                                    apply_amnezia_tx_obfuscation(
                                        wg_pkt.to_vec(),
                                        awg_tx.as_ref(),
                                        warp_reserved,
                                    ),
                                ),
                                _ => None,
                            }
                        };
                        if let Some(wg_pkt) = encrypted {
                            let _ = tx_sender.try_send(wg_pkt);
                        }
                    }
                }
            }
        });
    }

    // 7b-wd. WinDivert Outbound Per-App / Per-Folder Split Tunnel Engine (Zero Wintun NIC!)
    if let Some(wd_net) = wd_net_handle.clone() {
        let wd_net_sd = wd_net.clone();
        let wd_flow_sd = wd_flow_handle.clone();
        let mut shutdown_wd = shutdown_rx.clone();
        tokio::spawn(async move {
            let _ = shutdown_wd.changed().await;
            wd_net_sd.shutdown();
            if let Some(ref f) = wd_flow_sd {
                f.shutdown();
            }
        });

        let flow_pid_map: Arc<Mutex<HashMap<(u8, u16), (u32, Instant)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        if let Some(wd_flow) = wd_flow_handle.clone() {
            let running_fl = running.clone();
            let flow_map_w = flow_pid_map.clone();
            std::thread::spawn(move || {
                while running_fl.load(Ordering::SeqCst) {
                    let Ok(f_addr) = wd_flow.recv_event() else {
                        break;
                    };
                    let ev = f_addr.event();
                    let flow = f_addr.flow();
                    if (flow.protocol == 6 || flow.protocol == 17) && flow.local_port != 0 {
                        if ev == WINDIVERT_EVENT_FLOW_ESTABLISHED && flow.process_id > 4 {
                            flow_map_w
                                .lock()
                                .insert((flow.protocol, flow.local_port), (flow.process_id, Instant::now()));
                        } else if ev == WINDIVERT_EVENT_FLOW_DELETED {
                            flow_map_w.lock().remove(&(flow.protocol, flow.local_port));
                        }
                    }
                }
            });
        }

        let running_wd = running.clone();
        let live_rules_wd = live_split_rules.clone();
        let live_ver_wd = live_split_version.clone();
        let metrics_wd = metrics.clone();
        let tunn_tx_opt = wg_tunn_for_7b.clone();
        let tx_sender_opt = tx_pkt_sender_for_7b.clone();
        let inner_tx = inner_tunn_arc.clone();
        let dns_set = dns_list.clone();
        let dns_rewrite_tx = dns_rewrite_map.clone();
        let awg_tx = active_awg.clone();
        let tcp_exit_nat_wd = tcp_exit_nat.clone();
        let wd_tcp_nat_wd = wd_tcp_nat.clone();
        let wd_udp_nat_wd = wd_udp_nat.clone();
        let wd_udp_port_wd = wd_udp_port_nat.clone();
        let flow_pid_lookup = flow_pid_map;
        let self_pid = std::process::id();

        std::thread::spawn(move || {
            let mut pkt_buf = vec![0u8; 65_536];
            let mut enc_buf = vec![0u8; 4096];
            let mut inner_enc_buf = vec![0u8; 4096];
            let mut ip_ident: u16 = 2000;
            let mut active_flow_map: HashMap<(u8, u16, Ipv4Addr, u16), Instant> = HashMap::new();
            let mut pid_eval_cache: HashMap<u32, (bool, Instant)> = HashMap::new();
            let mut tcp_flow_decision: HashMap<(u16, Ipv4Addr, u16), (bool, Instant)> =
                HashMap::new();
            let mut cached_ver = live_ver_wd.load(Ordering::Acquire);
            let mut rules_cur = live_rules_wd.read().clone();
            let mut last_prune = Instant::now();

            while running_wd.load(Ordering::SeqCst)
                && metrics_wd.windivert_active.load(Ordering::Relaxed)
            {
                let Ok((pkt_len, addr)) = wd_net.recv(&mut pkt_buf) else {
                    break;
                };

                let cur_ver = live_ver_wd.load(Ordering::Acquire);
                if cur_ver != cached_ver {
                    rules_cur = live_rules_wd.read().clone();
                    cached_ver = cur_ver;
                    pid_eval_cache.clear();
                    tcp_flow_decision.clear();
                }

                if last_prune.elapsed() >= Duration::from_secs(1) {
                    let now = Instant::now();
                    active_flow_map
                        .retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(25));
                    pid_eval_cache
                        .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(3));
                    tcp_flow_decision
                        .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(90));
                    flow_pid_lookup
                        .lock()
                        .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(120));
                    dns_rewrite_tx
                        .lock()
                        .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(20));
                    wd_tcp_nat_wd
                        .lock()
                        .retain(|_, (_, _, _, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(120));
                    wd_udp_nat_wd
                        .lock()
                        .retain(|_, (_, _, _, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(60));
                    wd_udp_port_wd
                        .lock()
                        .retain(|_, (_, _, _, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(60));
                    if exit_listen_port > 0 {
                        tcp_exit_nat_wd
                            .lock()
                            .prune_expired(Duration::from_secs(120));
                    }
                    metrics_wd
                        .tun_active_flows
                        .store(active_flow_map.len() as u64, Ordering::Relaxed);
                    metrics_wd.refresh_total_flows();
                    last_prune = now;
                }

                let pkt = &mut pkt_buf[..pkt_len];
                if pkt_len < 20 || (pkt[0] >> 4) != 4 {
                    let _ = wd_net.send(pkt, &addr);
                    continue;
                }

                let proto = pkt[9];
                let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                if ihl < 20 || ((proto != 6 && proto != 17) || pkt_len < ihl + if proto == 6 { 20 } else { 8 }) {
                    let _ = wd_net.send(pkt, &addr);
                    continue;
                }

                let orig_src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                let dst_v4 = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let net_meta = addr.network();
                let orig_if_idx = net_meta.if_idx;
                let orig_sub_if_idx = net_meta.sub_if_idx;

                // 1) Reverse NAT for Transparent Exit Chain listener (`e_listener` -> `WINDIVERT_EXIT_FAKE_PEER`)
                //    MUST run before self-PID bypass because `e_listener` belongs to `self_pid`!
                if proto == 6
                    && exit_listen_port > 0
                    && dst_v4 == WINDIVERT_EXIT_FAKE_PEER
                    && src_port == exit_listen_port
                {
                    let fake_port = dst_port;
                    if let Some((
                        orig_app_src,
                        app_src_port,
                        real_dst_ip,
                        real_dst_port,
                        app_if_idx,
                        app_sub_if_idx,
                    )) = tcp_exit_nat_wd.lock().lookup_fake_meta(fake_port)
                    {
                        pkt[12..16].copy_from_slice(&real_dst_ip.octets());
                        pkt[16..20].copy_from_slice(&orig_app_src.octets());
                        pkt[ihl..ihl + 2].copy_from_slice(&real_dst_port.to_be_bytes());
                        pkt[ihl + 2..ihl + 4].copy_from_slice(&app_src_port.to_be_bytes());
                        let mut in_addr = WinDivertAddress::default();
                        in_addr.set_outbound(false);
                        in_addr.set_impostor(true);
                        in_addr.set_network(app_if_idx, app_sub_if_idx);
                        wd_net.calc_checksums(pkt, &mut in_addr);
                        let _ = wd_net.send(pkt, &in_addr);
                    }
                    continue;
                }

                // 2) Fast-pass special destinations & Vortex-RS's own WireGuard UDP socket
                if dst_v4.is_loopback()
                    || dst_v4.is_broadcast()
                    || dst_v4.is_multicast()
                    || dst_v4.is_link_local()
                    || dst_v4.is_unspecified()
                    || (proto == 17 && self_wg_local_port == Some(src_port))
                {
                    let _ = wd_net.send(pkt, &addr);
                    continue;
                }

                let is_tcp_syn = proto == 6
                    && (pkt[ihl + 13] & 0x02) != 0
                    && (pkt[ihl + 13] & 0x10) == 0;

                // 3) Evaluate Per-App / Per-Folder ownership (`FLOW` table + IPHelper fallback + PID cache)
                let (should_tunnel, is_allowed_dns) = if proto == 6
                    && !is_tcp_syn
                    && tcp_flow_decision.contains_key(&(src_port, dst_v4, dst_port))
                {
                    let entry = tcp_flow_decision
                        .get_mut(&(src_port, dst_v4, dst_port))
                        .unwrap();
                    entry.1 = Instant::now();
                    (entry.0, false)
                } else {
                    let pid_opt = {
                        let cached = if is_tcp_syn {
                            None
                        } else {
                            flow_pid_lookup.lock().get(&(proto, src_port)).and_then(|&(p, ts)| {
                                if ts.elapsed() < Duration::from_secs(120) {
                                    Some(p)
                                } else {
                                    None
                                }
                            })
                        };
                        cached.or_else(|| {
                            let resolved = resolve_windows_socket_pid(
                                proto,
                                src_port,
                                Some(orig_src),
                                Some(dst_v4),
                                Some(dst_port),
                                is_tcp_syn,
                            );
                            if let Some(p) = resolved {
                                flow_pid_lookup
                                    .lock()
                                    .insert((proto, src_port), (p, Instant::now()));
                            }
                            resolved
                        })
                    };

                    if pid_opt == Some(self_pid) {
                        let _ = wd_net.send(pkt, &addr);
                        continue;
                    }

                    let is_allowed_app = match pid_opt {
                        Some(pid) => {
                            let now = Instant::now();
                            if let Some(&(allowed, ts)) = pid_eval_cache.get(&pid) {
                                if now.saturating_duration_since(ts) < Duration::from_secs(3) {
                                    allowed
                                } else {
                                    let chain = resolve_process_chain_by_pid(pid);
                                    let dec = rules_cur.should_tunnel_app_chain(&chain);
                                    pid_eval_cache.insert(pid, (dec, now));
                                    dec
                                }
                            } else {
                                let chain = resolve_process_chain_by_pid(pid);
                                let dec = rules_cur.should_tunnel_app_chain(&chain);
                                pid_eval_cache.insert(pid, (dec, now));
                                dec
                            }
                        }
                        None => false,
                    };

                    let is_dns_udp = proto == 17 && dst_port == 53;
                    let dec = if is_dns_udp {
                        is_allowed_app
                    } else {
                        rules_cur.should_tunnel_ip_or_app(is_allowed_app, IpAddr::V4(dst_v4))
                    };

                    if proto == 6 && src_port != 0 && dst_port != 0 && pid_opt.is_some() {
                        tcp_flow_decision
                            .insert((src_port, dst_v4, dst_port), (dec, Instant::now()));
                    }
                    (dec, is_dns_udp && is_allowed_app)
                };

                if !should_tunnel {
                    let _ = wd_net.send(pkt, &addr);
                    continue;
                }

                // 4) Strict Exit-Node Chaining Guard (`proxy_exit_active == true`)
                if proxy_exit_active {
                    if proto == 6 && exit_listen_port > 0 {
                        let alloc_opt = tcp_exit_nat_wd.lock().get_or_alloc(
                            src_port,
                            dst_v4,
                            dst_port,
                            is_tcp_syn,
                        );
                        if let Some(fake_port) = alloc_opt {
                            tcp_exit_nat_wd.lock().set_orig_meta(
                                fake_port,
                                orig_src,
                                orig_if_idx,
                                orig_sub_if_idx,
                            );
                            pkt[12..16].copy_from_slice(&WINDIVERT_EXIT_FAKE_PEER.octets());
                            pkt[16..20].copy_from_slice(&orig_src.octets());
                            pkt[ihl..ihl + 2].copy_from_slice(&fake_port.to_be_bytes());
                            pkt[ihl + 2..ihl + 4]
                                .copy_from_slice(&exit_listen_port.to_be_bytes());
                            let mut in_addr = WinDivertAddress::default();
                            in_addr.set_outbound(false);
                            in_addr.set_impostor(true);
                            in_addr.set_network(orig_if_idx, orig_sub_if_idx);
                            wd_net.calc_checksums(pkt, &mut in_addr);
                            let _ = wd_net.send(pkt, &in_addr);

                            active_flow_map
                                .insert((proto, src_port, dst_v4, dst_port), Instant::now());
                            metrics_wd
                                .tun_active_flows
                                .store(active_flow_map.len() as u64, Ordering::Relaxed);
                            metrics_wd.refresh_total_flows();
                        } else if !is_tcp_syn {
                            if let Some(mut rst) = build_ipv4_tcp_rst_reply(pkt) {
                                let mut in_addr = WinDivertAddress::default();
                                in_addr.set_outbound(false);
                                in_addr.set_impostor(true);
                                in_addr.set_network(orig_if_idx, orig_sub_if_idx);
                                wd_net.calc_checksums(&mut rst, &mut in_addr);
                                let _ = wd_net.send(&rst, &in_addr);
                            }
                        }
                        continue;
                    } else if is_allowed_dns && has_verified_wg && !dns_set.is_empty() {
                        // Send matched app's DNS UDP:53 through WARP DNS to defeat ISP DNS poisoning
                    } else if is_allowed_dns {
                        let _ = wd_net.send(pkt, &addr);
                        continue;
                    } else {
                        // Drop non-DNS UDP (QUIC/WebRTC) so browsers/apps strictly exit via Exit Node TCP!
                        continue;
                    }
                }

                // 5) Route matched app TCP/UDP packet into BoringTun (WARP / AmneziaWG / Multi-Hop WG)
                if proto == 6 {
                    let known_or_syn = is_tcp_syn
                        || wd_tcp_nat_wd
                            .lock()
                            .contains_key(&(src_port, dst_v4, dst_port));
                    if !known_or_syn {
                        // Reset pre-existing ISP TCP socket so app reopens cleanly inside tunnel
                        if let Some(mut rst) = build_ipv4_tcp_rst_reply(pkt) {
                            let mut in_addr = WinDivertAddress::default();
                            in_addr.set_outbound(false);
                            in_addr.set_impostor(true);
                            in_addr.set_network(orig_if_idx, orig_sub_if_idx);
                            wd_net.calc_checksums(&mut rst, &mut in_addr);
                            let _ = wd_net.send(&rst, &in_addr);
                        }
                        continue;
                    }
                    wd_tcp_nat_wd.lock().insert(
                        (src_port, dst_v4, dst_port),
                        (orig_src, orig_if_idx, orig_sub_if_idx, Instant::now()),
                    );
                } else {
                    let mut effective_dst_v4 = dst_v4;
                    if dst_port == 53 && !dns_set.is_empty() && dst_v4 != dns_set[0] {
                        dns_rewrite_tx
                            .lock()
                            .insert(src_port, (dst_v4, Instant::now()));
                        pkt[16..20].copy_from_slice(&dns_set[0].octets());
                        effective_dst_v4 = dns_set[0];
                    }
                    wd_udp_nat_wd.lock().insert(
                        (src_port, effective_dst_v4, dst_port),
                        (orig_src, orig_if_idx, orig_sub_if_idx, Instant::now()),
                    );
                    if dst_port != 53 {
                        wd_udp_port_wd.lock().insert(
                            src_port,
                            (orig_src, orig_if_idx, orig_sub_if_idx, Instant::now()),
                        );
                    }
                }

                pkt[12..16].copy_from_slice(&effective_tun_ipv4.octets());
                if proto == 6 {
                    let _ = recompute_ipv4_and_tcp_checksum(pkt);
                } else {
                    let _ = recompute_ipv4_and_udp_checksum(pkt);
                }

                if src_port != 0 || dst_port != 0 {
                    active_flow_map.insert((proto, src_port, dst_v4, dst_port), Instant::now());
                    metrics_wd
                        .tun_active_flows
                        .store(active_flow_map.len() as u64, Ordering::Relaxed);
                    metrics_wd.refresh_total_flows();
                }

                if let (Some(ref tunn_tx), Some(ref tx_sender)) = (&tunn_tx_opt, &tx_sender_opt) {
                    let payload_for_outer: Option<Vec<u8>> =
                        if let (Some(ref in_tunn), Some((in_ep_v4, in_ep_port, in_res))) =
                            (&inner_tx, inner_meta)
                        {
                            let mut g = in_tunn.lock();
                            match g.encapsulate(pkt, &mut inner_enc_buf) {
                                TunnResult::WriteToNetwork(inner_wg) => {
                                    let mut v = inner_wg.to_vec();
                                    stamp_warp_reserved(&mut v, in_res);
                                    ip_ident = ip_ident.wrapping_add(1);
                                    Some(wrap_ipv4_udp(
                                        outer_tun_ipv4,
                                        MULTIHOP_INNER_SRC_PORT,
                                        in_ep_v4,
                                        in_ep_port,
                                        &v,
                                        ip_ident,
                                    ))
                                }
                                _ => None,
                            }
                        } else {
                            Some(pkt.to_vec())
                        };

                    if let Some(outer_plain) = payload_for_outer {
                        let encrypted: Option<Vec<u8>> = {
                            let mut guard = tunn_tx.lock();
                            match guard.encapsulate(&outer_plain, &mut enc_buf) {
                                TunnResult::WriteToNetwork(wg_pkt) => Some(
                                    apply_amnezia_tx_obfuscation(
                                        wg_pkt.to_vec(),
                                        awg_tx.as_ref(),
                                        warp_reserved,
                                    ),
                                ),
                                _ => None,
                            }
                        };
                        if let Some(wg_pkt) = encrypted {
                            let _ = tx_sender.try_send(wg_pkt);
                        }
                    }
                }
            }
        });
    }

    // 7c-proxy. Start the Local Mixed SOCKS5 + HTTP/HTTPS Proxy (`127.0.0.1:<bound_port>`) BEFORE Step 7d
    //           so Step 7d genuinely tests real end-to-end Exit Node chaining THROUGH `127.0.0.1:<bound_port>`!
    let self_exe_proxy: Option<String> = std::env::current_exe().ok().map(|p| {
        let s = p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    });
    if let Some(listener) = listener_opt.take() {
        let running_p = running.clone();
        let gen_p = session_gen.clone();
        let mut shutdown_p = shutdown_rx.clone();
        let rules_p = live_split_rules.clone();
        let exit_slot_p = active_exit_node.clone();
        let ns_slot_p = active_netstack.clone();
        let m_p = metrics.clone();
        let dns_p = dns_list_arc.clone();
        let self_p = self_exe_proxy.clone();
        tokio::spawn(async move {
            while running_p.load(Ordering::SeqCst) && gen_p.load(Ordering::SeqCst) == my_gen {
                tokio::select! {
                    _ = shutdown_p.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((socket, peer_addr)) = accepted else {
                            continue;
                        };
                        let _ = socket.set_nodelay(true);
                        let rules = rules_p.clone();
                        let exit = exit_slot_p.read().clone();
                        let ns_c = ns_slot_p.read().clone();
                        let m = m_p.clone();
                        let dns_c = dns_p.clone();
                        let sys_proxy = m.system_proxy_active.load(Ordering::Relaxed);
                        let self_c = self_p.clone();
                        tokio::spawn(async move {
                            m.proxy_active_flows.fetch_add(1, Ordering::Relaxed);
                            m.refresh_total_flows();
                            let proc_chain = resolve_windows_tcp_process_chain(
                                peer_addr.port(),
                                Some(Ipv4Addr::LOCALHOST),
                                None,
                                None,
                                false,
                            );
                            let _ = handle_mixed_proxy_flow(
                                socket,
                                proc_chain,
                                self_c,
                                rules,
                                exit,
                                proxy_exit_active,
                                phys_if,
                                tun_if_idx,
                                effective_tun_ipv4,
                                dns_c,
                                ns_c,
                                sys_proxy,
                                m.clone(),
                            )
                            .await;
                            m.proxy_active_flows.fetch_sub(1, Ordering::Relaxed);
                            m.refresh_total_flows();
                        });
                    }
                }
            }
        });
    }

    // 7d. REAL End-to-End Traffic Verification BEFORE reporting Connected (eliminates Fake Connects & Silent WARP Leaks!)
    //     - If Exit Node Proxy is active: verifies BOTH the Exit Node directly AND live egress THROUGH `127.0.0.1:<bound_port>`!
    //     - If Direct / Multi-Hop WG is active: verifies real HTTP trace packet round-trip through Wintun OR WgNetStack!
    //     - If Wintun fails real traffic check and `auto_fallback_local_proxy` is ON, seamlessly falls back to
    //       No-Wintun WgNetStack Local Proxy (127.0.0.1:10808) and verifies real traffic before connecting!
    let mut pre_verified_exit_ip: Option<String> = None;
    let mut pre_verified_direct_ip: Option<String> = None;

    if proxy_exit_active {
        if let Some(selected) = exit_node.clone() {
            if metrics.wintun_active.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(320)).await;
            }

            let mut candidates: Vec<ExitNode> = Vec::with_capacity(9);
            candidates.push(selected.clone());

            let mut push_pool = |pool: &[ExitNode]| {
                for pass in 0..2 {
                    for n in pool {
                        if candidates.len() >= 9 {
                            return;
                        }
                        if !crate::chaining::is_supported_proxy_exit(&n.protocol) {
                            continue;
                        }
                        if candidates.iter().any(|c| c.id == n.id) {
                            continue;
                        }
                        let has_ping = n.warp_latency_ms.is_some() || n.latency_ms.is_some();
                        if (pass == 0 && has_ping) || (pass == 1 && !has_ping) {
                            candidates.push(n.clone());
                        }
                    }
                }
            };
            push_pool(&fallback_private_nodes);
            push_pool(&fallback_public_nodes);

            let mut verified_pair: Option<(ExitNode, String)> = None;
            let mut first_err: Option<String> = None;

            for (idx, cand) in candidates.iter().enumerate() {
                if session_gen.load(Ordering::SeqCst) != my_gen {
                    return Ok(());
                }
                *status_detail.write() = if idx == 0 {
                    format!(
                        "Verifying Exit Node ({} · {}) egress IP...",
                        cand.name, cand.protocol
                    )
                } else {
                    format!(
                        "Primary Exit failed — auto-testing failover #{idx} ({} · {})...",
                        cand.name, cand.protocol
                    )
                };
                let timeout = if idx == 0 { 7500 } else { 4500 };
                match verify_exit_node_egress_ip(cand, phys_if, timeout).await {
                    Ok(real_exit_ip) => {
                        verified_pair = Some((cand.clone(), real_exit_ip));
                        break;
                    }
                    Err(err) => {
                        if idx == 0 {
                            first_err = Some(err.to_string());
                        }
                    }
                }
            }

            if let Some((working_node, _direct_probe_ip)) = verified_pair {
                if working_node.id != selected.id {
                    synced_update.exit_node = Some(working_node.clone());
                    *synced_config.lock() = Some(synced_update.clone());
                }
                // Only bypass Exit Node IP onto physical NIC if there is NO WG/WARP tunnel (preserves WARP -> Exit Node double-hop!)
                if !has_verified_wg {
                    if let Ok(v4) = working_node.host.trim().parse::<Ipv4Addr>() {
                        if !v4.is_loopback() && !v4.is_unspecified() {
                            net_guard.lock().add_dynamic_host_bypass(v4);
                        }
                    } else if let Ok(Ok(addrs)) = tokio::time::timeout(
                        Duration::from_millis(1200),
                        tokio::net::lookup_host((working_node.host.as_str(), working_node.port)),
                    )
                    .await
                    {
                        let mut guard = net_guard.lock();
                        for addr in addrs {
                            if let IpAddr::V4(v4) = addr.ip() {
                                if !v4.is_loopback() && !v4.is_unspecified() {
                                    guard.add_dynamic_host_bypass(v4);
                                }
                            }
                        }
                    }
                }
                *active_exit_node.write() = Some(working_node.clone());

                // MANDATORY End-to-End Local Chain Proxy Verification (`127.0.0.1:<bound_port>`)
                // Refuses to report Connected or silently fall back to WARP if the local proxy chain fails!
                *status_detail.write() = format!(
                    "Verifying Exit Chain proxy (127.0.0.1:{bound_port}) -> {}...",
                    working_node.name
                );
                let chained_ip = if bound_port > 0 {
                    resolve_chained_exit_ip(bound_port).await
                } else {
                    None
                };
                let Some(real_chained_ip) = chained_ip else {
                    return Err(anyhow!(
                        "Exit Node '{}' responded directly, but Exit Chain proxy (127.0.0.1:{bound_port}) failed end-to-end verification. Refusing to fall back to direct WARP IP.",
                        working_node.name
                    ));
                };

                exit_node = Some(working_node);
                pre_verified_exit_ip = Some(real_chained_ip);

                // Only apply Windows System Proxy in FullTunnel + non-AllowedOnly mode;
                // in SplitTunnel / AllowedOnly / LocalProxyOnly keep OS System Proxy 100% untouched!
                if conn_mode == ConnectionMode::FullTunnel
                    && !is_allowed_only
                    && wintun_session.is_some()
                {
                    let mut guard_lock = net_guard.lock();
                    enable_windows_system_proxy(
                        bound_port,
                        &effective_split.disallowed_domains,
                        &mut guard_lock,
                    );
                    metrics.system_proxy_active.store(true, Ordering::Relaxed);
                }
            } else {
                let reason = first_err.unwrap_or_else(|| "all candidate nodes unreachable".into());
                return Err(anyhow!(
                    "Exit Node '{}' ({}) failed verification ({reason}) and no healthy failover node responded. Run Batch Ping in Exit Node tab or uncheck Chain Exit Node.",
                    selected.name,
                    selected.protocol
                ));
            }
        }
    } else if has_verified_wg {
        *status_detail.write() = "Verifying real tunnel data flow (anti-Fake-Connect check)...".into();
        if wintun_session.is_some() {
            tokio::time::sleep(Duration::from_millis(280)).await;
            match verify_wintun_real_egress(tun_if_idx, effective_tun_ipv4, 5500).await {
                Ok(ip) => {
                    pre_verified_direct_ip = Some(ip.clone());
                    pre_verified_exit_ip = Some(ip);
                }
                Err(wintun_verify_err) => {
                    // NEVER show Fake Connect! Cleanly tear down broken Wintun routes immediately.
                    metrics.wintun_active.store(false, Ordering::Relaxed);
                    *wintun_tx_slot.write() = None;
                    drop(wintun_session.take());
                    net_guard.lock().restore_all();
                    tun_if_idx = None;

                    if config.auto_fallback_local_proxy {
                        *status_detail.write() =
                            "Wintun data flow blocked — activating No-Wintun Local Proxy fallback (127.0.0.1:10808)..."
                                .into();
                        let stack = WgNetStack::new(
                            effective_tun_ipv4,
                            ns_pkt_tx.clone(),
                            shutdown_rx.clone(),
                        );
                        *active_netstack.write() = Some(stack.clone());
                        if bound_port == 0 {
                            let (l, p) = bind_relay_listener(preferred_proxy_port)?;
                            metrics.bound_relay_port.store(p, Ordering::Relaxed);
                            listener_opt = Some(l);
                            bound_port = p;
                        }
                        match stack.verify_real_egress(&dns_list, 6000).await {
                            Ok(ip) => {
                                pre_verified_direct_ip = Some(ip.clone());
                                pre_verified_exit_ip = Some(ip);
                                fallback_to_local_proxy_note = Some(format!(
                                    "Wintun blocked -> No-Wintun Proxy ({wintun_verify_err})"
                                ));
                            }
                            Err(ns_err) => {
                                return Err(anyhow!(
                                    "Tunnel handshake succeeded, but real data failed to pass (Wintun: {wintun_verify_err}; Local Proxy: {ns_err}). Run Amnezia Scan for a clean endpoint or enable Exit Node."
                                ));
                            }
                        }
                    } else {
                        return Err(anyhow!(
                            "{wintun_verify_err}. Switch Connection Mode to 'Local Proxy Only' (127.0.0.1:10808) or run Amnezia Scan."
                        ));
                    }
                }
            }
        } else {
            let stack_opt = active_netstack.read().clone();
            if let Some(stack) = stack_opt {
                match stack.verify_real_egress(&dns_list, 6500).await {
                    Ok(ip) => {
                        pre_verified_direct_ip = Some(ip.clone());
                        pre_verified_exit_ip = Some(ip);
                    }
                    Err(ns_err) => {
                        return Err(anyhow!(
                            "{ns_err}. Endpoint handshake succeeded but data packets were dropped by ISP — run Amnezia Scan or select an Exit Node."
                        ));
                    }
                }
            }
        }
    }

    // 7e. Real-time Throughput Speed Sampler (TX/RX bytes/sec)
    let metrics_spd = metrics.clone();
    let running_spd = running.clone();
    let mut shutdown_spd = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut prev_tx = metrics_spd.tx_bytes.load(Ordering::Relaxed);
        let mut prev_rx = metrics_spd.rx_bytes.load(Ordering::Relaxed);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        while running_spd.load(Ordering::SeqCst) {
            tokio::select! {
                _ = shutdown_spd.changed() => break,
                _ = tick.tick() => {
                    let cur_tx = metrics_spd.tx_bytes.load(Ordering::Relaxed);
                    let cur_rx = metrics_spd.rx_bytes.load(Ordering::Relaxed);
                    metrics_spd.tx_bps.store(cur_tx.saturating_sub(prev_tx), Ordering::Relaxed);
                    metrics_spd.rx_bps.store(cur_rx.saturating_sub(prev_rx), Ordering::Relaxed);
                    prev_tx = cur_tx;
                    prev_rx = cur_rx;
                }
            }
        }
    });

    // 8. Mark Connected now that primary handshake AND real end-to-end traffic are genuinely verified
    let entry_ip = active_endpoint_addr.to_string();
    let proto_label = if config.protocol == PrimaryProtocol::AmneziaWG {
        format!("AmneziaWG ({})", config.amnezia.version.short_label())
    } else {
        config.protocol.label().to_string()
    };
    let split_suffix = if conn_mode == ConnectionMode::SplitTunnel {
        if metrics.windivert_active.load(Ordering::Relaxed) {
            " · WinDivert Per-App Split (Zero NIC)"
        } else if metrics.wintun_active.load(Ordering::Relaxed) {
            " · Transparent Split (Selected Only)"
        } else {
            " · Isolated Split (No NIC)"
        }
    } else if config.split_enabled && is_allowed_only {
        " · Split: Selected Only"
    } else {
        ""
    };
    let local_proxy_suffix = if bound_port > 0 {
        format!(" · Proxy 127.0.0.1:{bound_port}")
    } else {
        String::new()
    };
    let transport_mode = if fallback_to_local_proxy_note.is_some() {
        format!("Local Proxy Fallback (127.0.0.1:{bound_port}) · {proto_label}")
    } else if metrics.windivert_active.load(Ordering::Relaxed) {
        match (inner_multihop.is_some(), proxy_exit_active) {
            (true, _) => {
                format!("WinDivert Split (Zero NIC) · Multi-Hop WG-in-WG · {proto_label}{local_proxy_suffix}")
            }
            (false, true) => {
                format!("WinDivert Split (Zero NIC) + Exit Chain (127.0.0.1:{bound_port}) · QUIC-Guard")
            }
            (false, false) => {
                format!("WinDivert Per-App Split (Zero NIC) · {proto_label}{local_proxy_suffix}")
            }
        }
    } else {
        match (
            metrics.wintun_active.load(Ordering::Relaxed),
            inner_multihop.is_some(),
            proxy_exit_active,
        ) {
            (true, true, _) => {
                format!("Wintun NIC ({ADAPTER_NAME}) · Multi-Hop WG-in-WG · {proto_label}{local_proxy_suffix}{split_suffix}")
            }
            (true, false, true) => {
                format!("Wintun ({ADAPTER_NAME}) + Exit Chain (127.0.0.1:{bound_port}) · QUIC-Guard{split_suffix}")
            }
            (true, false, false) => {
                format!("Wintun NIC ({ADAPTER_NAME}) · {proto_label}{local_proxy_suffix}{split_suffix}")
            }
            (false, _, true) => {
                format!("No-NIC Exit Proxy (127.0.0.1:{bound_port}) · {proto_label}{split_suffix}")
            }
            (false, _, false) => {
                format!("No-NIC {proto_label} Userspace Proxy (127.0.0.1:{bound_port}){split_suffix}")
            }
        }
    };

    if session_gen.load(Ordering::SeqCst) != my_gen {
        return Ok(());
    }

    *status_detail.write() = String::new();
    *ips.write() = TunnelIpSnapshot {
        entry_ip: Some(entry_ip.clone()),
        direct_without_exit_ip: Some(
            pre_verified_direct_ip
                .clone()
                .unwrap_or_else(|| "Checking...".into()),
        ),
        exit_outbound_ip: Some(
            pre_verified_exit_ip
                .clone()
                .unwrap_or_else(|| "Checking...".into()),
        ),
        exit_location: None,
        transport_mode: transport_mode.clone(),
    };
    *connected_since.write() = Some(Instant::now());
    *status.write() = TunnelStatus::Connected;

    // 8b. Immediately reset stale/stuck ISP TCP sockets belonging to matched Split-Tunnel apps
    //     (e.g. already-open Telegram.exe stuck in "Connecting...") so they reconnect straight into the tunnel!
    if wintun_session.is_some() || wd_net_handle.is_some() {
        let initial_rules = effective_split.clone();
        let live_rules_reset = live_split_rules.clone();
        let running_reset = running.clone();
        let gen_reset = session_gen.clone();
        let reset_tun_ip = if wintun_session.is_some() {
            effective_tun_ipv4
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        tokio::spawn(async move {
            let _ = tokio::task::spawn_blocking(move || {
                reset_stale_tcp_connections_for_split_apps(&initial_rules, reset_tun_ip)
            })
            .await;
            tokio::time::sleep(Duration::from_millis(650)).await;
            if running_reset.load(Ordering::SeqCst) && gen_reset.load(Ordering::SeqCst) == my_gen {
                let snap = live_rules_reset.read().clone();
                let _ = tokio::task::spawn_blocking(move || {
                    reset_stale_tcp_connections_for_split_apps(&snap, reset_tun_ip)
                })
                .await;
            }
        });
    }

    // 9. Background GeoIP + 3-IP confirmation (Entry IP, Direct WARP IP, Verified Final Exit IP + GeoIP)
    let ips_probe = ips.clone();
    let gen_probe = session_gen.clone();
    let exit_node_probe = exit_node.clone();
    let multihop_active = inner_multihop.is_some();
    let wintun_on = metrics.wintun_active.load(Ordering::Relaxed);
    let ns_probe = active_netstack.read().clone();
    let dns_probe = dns_list.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(350)).await;
        if gen_probe.load(Ordering::SeqCst) != my_gen {
            return;
        }
        let direct_ip = if let Some(ip) = pre_verified_direct_ip {
            ip
        } else if let Some(ref stack) = ns_probe {
            stack
                .verify_real_egress(&dns_probe, 4500)
                .await
                .unwrap_or_else(|_| "Direct WARP".into())
        } else if wintun_on {
            resolve_direct_ip_no_proxy()
                .await
                .unwrap_or_else(|| "Unavailable".into())
        } else {
            resolve_direct_ip_no_proxy()
                .await
                .unwrap_or_else(|| "Direct ISP".into())
        };

        let (final_exit_ip, extra_note) = if multihop_active {
            (direct_ip.clone(), None)
        } else if proxy_exit_active {
            let live_chained = if bound_port > 0 {
                resolve_chained_exit_ip(bound_port).await
            } else {
                None
            };
            match live_chained {
                Some(ip) => (ip, None),
                None => (
                    "Exit Chain Failed".into(),
                    Some(format!(
                        "Exit Chain via 127.0.0.1:{bound_port} failed — check Exit Node ({})",
                        exit_node_probe
                            .as_ref()
                            .map(|n| n.name.as_str())
                            .unwrap_or("unknown")
                    )),
                ),
            }
        } else {
            (pre_verified_exit_ip.unwrap_or_else(|| direct_ip.clone()), None)
        };

        let loc = if extra_note.is_some() {
            extra_note
        } else if final_exit_ip.parse::<IpAddr>().is_ok() {
            let geo_map = lookup_geoip_batch(std::slice::from_ref(&final_exit_ip)).await;
            geo_map.get(&final_exit_ip).map(|(_, l)| l.clone())
        } else {
            None
        };

        if gen_probe.load(Ordering::SeqCst) == my_gen {
            *ips_probe.write() = TunnelIpSnapshot {
                entry_ip: Some(entry_ip),
                direct_without_exit_ip: Some(if multihop_active {
                    "Outer WARP Hop".into()
                } else {
                    direct_ip
                }),
                exit_outbound_ip: Some(final_exit_ip),
                exit_location: loc,
                transport_mode,
            };
        }
    });

    // 10. Serve any fallback-bound Local Proxy listener (or keep session alive until disconnect)
    if let Some(listener) = listener_opt.take() {
        while running.load(Ordering::SeqCst) && session_gen.load(Ordering::SeqCst) == my_gen {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    break;
                }
                accepted = listener.accept() => {
                    let Ok((socket, peer_addr)) = accepted else {
                        continue;
                    };
                    let _ = socket.set_nodelay(true);
                    let rules = live_split_rules.clone();
                    let exit = active_exit_node.read().clone();
                    let m = metrics.clone();
                    let dns_c = dns_list_arc.clone();
                    let ns_c = active_netstack.read().clone();
                    let sys_proxy = m.system_proxy_active.load(Ordering::Relaxed);
                    let self_c = self_exe_proxy.clone();
                    tokio::spawn(async move {
                        m.proxy_active_flows.fetch_add(1, Ordering::Relaxed);
                        m.refresh_total_flows();
                        let proc_chain = resolve_windows_tcp_process_chain(
                            peer_addr.port(),
                            Some(Ipv4Addr::LOCALHOST),
                            None,
                            None,
                            false,
                        );
                        let _ = handle_mixed_proxy_flow(
                            socket,
                            proc_chain,
                            self_c,
                            rules,
                            exit,
                            proxy_exit_active,
                            phys_if,
                            tun_if_idx,
                            effective_tun_ipv4,
                            dns_c,
                            ns_c,
                            sys_proxy,
                            m.clone(),
                        )
                        .await;
                        m.proxy_active_flows.fetch_sub(1, Ordering::Relaxed);
                        m.refresh_total_flows();
                    });
                }
            }
        }
        drop(listener);
    } else {
        while running.load(Ordering::SeqCst) && session_gen.load(Ordering::SeqCst) == my_gen {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    }

    if let Some(ref h) = wd_net_handle {
        h.shutdown();
    }
    if let Some(ref f) = wd_flow_handle {
        f.shutdown();
    }
    drop(wd_net_handle);
    drop(wd_flow_handle);
    drop(wintun_session);
    Ok(())
}

fn build_boringtun(config: &WireSockConfig) -> Result<Box<Tunn>> {
    build_boringtun_raw(
        &config.private_key,
        &config.public_key,
        &config.preshared_key,
        config.persistent_keepalive,
    )
}

pub(crate) fn build_boringtun_raw(
    private_key: &str,
    public_key: &str,
    preshared_key: &str,
    persistent_keepalive: u16,
) -> Result<Box<Tunn>> {
    let priv_bytes = base64::engine::general_purpose::STANDARD.decode(private_key.trim())?;
    let pub_bytes = base64::engine::general_purpose::STANDARD.decode(public_key.trim())?;
    let priv_arr: [u8; 32] = priv_bytes
        .try_into()
        .map_err(|_| anyhow!("Invalid 32-byte PrivateKey"))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| anyhow!("Invalid 32-byte PublicKey"))?;
    let psk = if !preshared_key.trim().is_empty() {
        let b = base64::engine::general_purpose::STANDARD.decode(preshared_key.trim())?;
        let arr: [u8; 32] = b
            .try_into()
            .map_err(|_| anyhow!("Invalid 32-byte PresharedKey"))?;
        Some(arr)
    } else {
        None
    };

    let static_private = boringtun::x25519::StaticSecret::from(priv_arr);
    let peer_public = boringtun::x25519::PublicKey::from(pub_arr);

    Tunn::new(
        static_private,
        peer_public,
        psk,
        Some(persistent_keepalive),
        0,
        None,
    )
    .map(Box::new)
    .map_err(|e| anyhow!("BoringTun init failed: {e}"))
}

/// Handles BOTH SOCKS5 (0x05) and HTTP CONNECT / HTTP Proxy requests on the same local port (`127.0.0.1:10808`),
/// routing through the verified Exit Node (when chaining is enabled) or directly through the Wintun tunnel
/// (with tunnel DNS resolution to defeat ISP DNS poisoning), and enforcing Split Tunneling cleanly.
#[allow(clippy::too_many_arguments)]
async fn handle_mixed_proxy_flow(
    mut client: TcpStream,
    process_chain: Vec<String>,
    self_exe_lower: Option<String>,
    rules: Arc<RwLock<SplitTunnelRules>>,
    exit_node: Option<ExitNode>,
    proxy_exit_required: bool,
    phys_if: Option<u32>,
    tun_if: Option<u32>,
    tun_ipv4: Ipv4Addr,
    tun_dns: Arc<Vec<Ipv4Addr>>,
    wg_netstack: Option<Arc<WgNetStack>>,
    system_proxy_enforced: bool,
    metrics: Arc<TunnelMetrics>,
) -> Result<()> {
    let mut first = [0u8; 1];
    client.read_exact(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5_inner(
            client,
            process_chain,
            self_exe_lower,
            rules,
            exit_node,
            proxy_exit_required,
            phys_if,
            tun_if,
            tun_ipv4,
            tun_dns,
            wg_netstack,
            system_proxy_enforced,
            metrics,
        )
        .await
    } else {
        handle_http_proxy_inner(
            client,
            first[0],
            process_chain,
            self_exe_lower,
            rules,
            exit_node,
            proxy_exit_required,
            phys_if,
            tun_if,
            tun_ipv4,
            tun_dns,
            wg_netstack,
            system_proxy_enforced,
            metrics,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_socks5_inner(
    mut client: TcpStream,
    process_chain: Vec<String>,
    self_exe_lower: Option<String>,
    rules: Arc<RwLock<SplitTunnelRules>>,
    exit_node: Option<ExitNode>,
    proxy_exit_required: bool,
    phys_if: Option<u32>,
    tun_if: Option<u32>,
    tun_ipv4: Ipv4Addr,
    tun_dns: Arc<Vec<Ipv4Addr>>,
    wg_netstack: Option<Arc<WgNetStack>>,
    system_proxy_enforced: bool,
    metrics: Arc<TunnelMetrics>,
) -> Result<()> {
    let mut nmethods = [0u8; 1];
    client.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    client.read_exact(&mut methods).await?;
    client.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[1] != 0x01 {
        return Err(anyhow!("Only SOCKS5 CONNECT supported"));
    }

    let (target_host, literal_ip): (String, Option<IpAddr>) = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            let addr = IpAddr::from(ip);
            (addr.to_string(), Some(addr))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            client.read_exact(&mut dom).await?;
            let domain = String::from_utf8_lossy(&dom).to_string();
            let parsed_ip = domain.parse::<IpAddr>().ok();
            (domain, parsed_ip)
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            let addr = IpAddr::from(ip);
            (addr.to_string(), Some(addr))
        }
        _ => return Err(anyhow!("Unsupported SOCKS5 address type")),
    };

    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    // When Windows System Proxy forces all apps through 127.0.0.1:<port>, enforce full per-app Split Tunnel rules;
    // when a browser/app (or Vortex-RS's own verification probe) explicitly chooses 127.0.0.1:<port>, tunnel it while respecting disallowed IPs/domains.
    let is_self_req = is_self_exe_path(
        process_chain.first().map(|s| s.as_str()),
        self_exe_lower.as_deref(),
    );
    let use_tunnel = if is_self_req {
        true
    } else {
        let r = rules.read();
        if system_proxy_enforced {
            match literal_ip {
                Some(ip) => r.should_tunnel_chain(&process_chain, ip, None),
                None => r.should_tunnel_domain_chain(&process_chain, &target_host),
            }
        } else {
            r.should_tunnel_local_proxy(
                literal_ip,
                if literal_ip.is_none() {
                    Some(target_host.as_str())
                } else {
                    None
                },
            )
        }
    };

    let exit_conn = if use_tunnel {
        if proxy_exit_required {
            let Some(ref node) = exit_node else {
                return Err(anyhow!(
                    "Exit Node Chain active but no verified Exit Node available (refusing fallback to WARP)"
                ));
            };
            connect_via_exit_node_with_fallback(node, &target_host, port, 9000, phys_if).await?
        } else if let Some(ref stack) = wg_netstack {
            let vstream = stack
                .connect_tcp_host(&target_host, port, &tun_dns, 10_000)
                .await?;
            ExitConnection {
                transport: RawTransport::Virtual(vstream),
                framing: ExitFraming::Raw,
            }
        } else {
            let tunneled =
                connect_tcp_via_tunnel(&target_host, port, tun_if, tun_ipv4, &tun_dns).await?;
            ExitConnection {
                transport: RawTransport::Plain(tunneled),
                framing: ExitFraming::Raw,
            }
        }
    } else {
        let bypassed = connect_tcp_physical_bypass(&target_host, port, phys_if).await?;
        ExitConnection {
            transport: RawTransport::Plain(bypassed),
            framing: ExitFraming::Raw,
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    relay_bidirectional(
        client,
        exit_conn,
        metrics.tx_bytes.clone(),
        metrics.rx_bytes.clone(),
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_proxy_inner(
    mut client: TcpStream,
    first_byte: u8,
    process_chain: Vec<String>,
    self_exe_lower: Option<String>,
    rules: Arc<RwLock<SplitTunnelRules>>,
    exit_node: Option<ExitNode>,
    proxy_exit_required: bool,
    phys_if: Option<u32>,
    tun_if: Option<u32>,
    tun_ipv4: Ipv4Addr,
    tun_dns: Arc<Vec<Ipv4Addr>>,
    wg_netstack: Option<Arc<WgNetStack>>,
    system_proxy_enforced: bool,
    metrics: Arc<TunnelMetrics>,
) -> Result<()> {
    let mut header_buf = vec![first_byte];
    let mut byte = [0u8; 1];
    while header_buf.len() < 16384 {
        client.read_exact(&mut byte).await?;
        header_buf.push(byte[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let req_str = String::from_utf8_lossy(&header_buf).to_string();
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    let (target_host, target_port) = if is_connect {
        if target.starts_with('[') {
            if let Some(end) = target.find(']') {
                let h = target[1..end].to_string();
                let p = target[end + 1..]
                    .strip_prefix(':')
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(443);
                (h, p)
            } else {
                (target.to_string(), 443)
            }
        } else if let Some((h, p)) = target.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(443))
        } else {
            (target.to_string(), 443)
        }
    } else if let Ok(url) = Url::parse(target) {
        let h = url
            .host_str()
            .unwrap_or("")
            .trim_matches(&['[', ']'][..])
            .to_string();
        let p = url.port_or_known_default().unwrap_or(80);
        (h, p)
    } else {
        // Fallback: extract Host header for non-absolute HTTP requests
        let host_hdr = req_str
            .lines()
            .skip(1)
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("host") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        if let Some((h, p)) = host_hdr.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(80))
        } else {
            (host_hdr, 80)
        }
    };

    if target_host.is_empty() {
        return Err(anyhow!("Empty target host"));
    }

    let parsed_ip = target_host.parse::<IpAddr>().ok();
    let is_self_req = is_self_exe_path(
        process_chain.first().map(|s| s.as_str()),
        self_exe_lower.as_deref(),
    );
    let use_tunnel = if is_self_req {
        true
    } else {
        let r = rules.read();
        if system_proxy_enforced {
            match parsed_ip {
                Some(ip) => r.should_tunnel_chain(&process_chain, ip, None),
                None => r.should_tunnel_domain_chain(&process_chain, &target_host),
            }
        } else {
            r.should_tunnel_local_proxy(
                parsed_ip,
                if parsed_ip.is_none() {
                    Some(target_host.as_str())
                } else {
                    None
                },
            )
        }
    };

    let mut exit_conn = if use_tunnel {
        if proxy_exit_required {
            let Some(ref node) = exit_node else {
                return Err(anyhow!(
                    "Exit Node Chain active but no verified Exit Node available (refusing fallback to WARP)"
                ));
            };
            connect_via_exit_node_with_fallback(node, &target_host, target_port, 9000, phys_if)
                .await?
        } else if let Some(ref stack) = wg_netstack {
            let vstream = stack
                .connect_tcp_host(&target_host, target_port, &tun_dns, 10_000)
                .await?;
            ExitConnection {
                transport: RawTransport::Virtual(vstream),
                framing: ExitFraming::Raw,
            }
        } else {
            let tunneled =
                connect_tcp_via_tunnel(&target_host, target_port, tun_if, tun_ipv4, &tun_dns)
                    .await?;
            ExitConnection {
                transport: RawTransport::Plain(tunneled),
                framing: ExitFraming::Raw,
            }
        }
    } else {
        let bypassed = connect_tcp_physical_bypass(&target_host, target_port, phys_if).await?;
        ExitConnection {
            transport: RawTransport::Plain(bypassed),
            framing: ExitFraming::Raw,
        }
    };

    if is_connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
    } else {
        let path = if let Ok(url) = Url::parse(target) {
            match url.query() {
                Some(q) => format!("{}?{q}", url.path()),
                None => url.path().to_string(),
            }
        } else {
            target.to_string()
        };
        let mut rebuilt = format!("{method} {path} HTTP/1.1\r\n");
        for line in req_str.lines().skip(1) {
            if line.is_empty() {
                break;
            }
            if line
                .split_once(':')
                .map(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-connection"))
                .unwrap_or(false)
            {
                continue;
            }
            rebuilt.push_str(line);
            rebuilt.push_str("\r\n");
        }
        rebuilt.push_str("\r\n");
        send_exit_payload(&mut exit_conn, rebuilt.as_bytes()).await?;
    }

    relay_bidirectional(
        client,
        exit_conn,
        metrics.tx_bytes.clone(),
        metrics.rx_bytes.clone(),
    )
    .await?;
    Ok(())
}

/// Maps NT device paths (`\Device\HarddiskVolume4\Telegram\Telegram.exe`) to standard Win32 drive paths (`D:\Telegram\Telegram.exe`).
#[cfg(target_os = "windows")]
fn resolve_nt_device_prefix_to_drive(raw: &str) -> String {
    use std::sync::OnceLock;
    static DRIVE_MAP: OnceLock<Vec<(String, String)>> = OnceLock::new();

    let clean = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\??\"))
        .unwrap_or(raw);
    if !clean.starts_with(r"\Device\") && !clean.starts_with(r"\device\") {
        return clean.to_string();
    }

    let map = DRIVE_MAP.get_or_init(|| {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLogicalDriveStringsW(n_buffer_length: u32, lp_buffer: *mut u16) -> u32;
            fn QueryDosDeviceW(
                lp_device_name: *const u16,
                lp_target_path: *mut u16,
                ucch_max: u32,
            ) -> u32;
        }
        let mut out = Vec::new();
        let mut buf = [0u16; 512];
        let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
        if len > 0 && len <= buf.len() {
            let mut i = 0;
            while i < len {
                let start = i;
                while i < len && buf[i] != 0 {
                    i += 1;
                }
                if i > start {
                    let s = String::from_utf16_lossy(&buf[start..i]);
                    let drive = s.trim_end_matches('\\').to_string();
                    if drive.len() == 2 && drive.ends_with(':') {
                        let wide: Vec<u16> =
                            drive.encode_utf16().chain(std::iter::once(0)).collect();
                        let mut target = [0u16; 512];
                        let tlen = unsafe {
                            QueryDosDeviceW(wide.as_ptr(), target.as_mut_ptr(), target.len() as u32)
                        } as usize;
                        if tlen > 0 {
                            let nul = target.iter().position(|&c| c == 0).unwrap_or(tlen);
                            let dev = String::from_utf16_lossy(&target[..nul]);
                            if !dev.is_empty() {
                                out.push((dev.to_ascii_lowercase(), drive));
                            }
                        }
                    }
                }
                i += 1;
            }
        }
        // Sort longest device prefix first so HarddiskVolume10 matches before HarddiskVolume1
        out.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        out
    });

    let lower = clean.to_ascii_lowercase();
    for (dev_prefix, drive) in map {
        if lower.starts_with(dev_prefix) {
            let rest = &clean[dev_prefix.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                return format!("{drive}{rest}");
            }
        }
    }
    clean.to_string()
}

/// Queries the parent PID (`InheritedFromUniqueProcessId`) for a Windows process in O(1) via `NtQueryInformationProcess`.
#[cfg(target_os = "windows")]
fn query_parent_pid(pid: u32) -> Option<u32> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    #[repr(C)]
    struct ProcessBasicInformation {
        exit_status: i32,
        peb_base_address: *mut std::ffi::c_void,
        affinity_mask: usize,
        base_priority: i32,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: *mut std::ffi::c_void,
            process_information_class: u32,
            process_information: *mut std::ffi::c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    if pid <= 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut pbi: ProcessBasicInformation = std::mem::zeroed();
        let mut ret_len: u32 = 0;
        let status = NtQueryInformationProcess(
            handle,
            0, // ProcessBasicInformation
            (&mut pbi as *mut ProcessBasicInformation) as *mut std::ffi::c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        );
        CloseHandle(handle);
        if status == 0 {
            let ppid = pbi.inherited_from_unique_process_id as u32;
            if ppid > 4 && ppid != pid {
                return Some(ppid);
            }
        }
        None
    }
}

/// Resolves the full executable path chain `[self_exe, parent_exe, grandparent_exe, ...]` (up to 4 levels)
/// so child/helper/updater/background processes spawned by an app or folder (e.g. `D:\Telegram`) inherit Split Tunnel rules!
#[cfg(target_os = "windows")]
fn resolve_process_chain_by_pid(pid: u32) -> Vec<String> {
    let mut chain = Vec::with_capacity(4);
    let mut visited = [0u32; 5];
    let mut visited_len = 0usize;
    let mut cur_pid = pid;

    for _ in 0..4 {
        if cur_pid <= 4 || visited[..visited_len].contains(&cur_pid) {
            break;
        }
        visited[visited_len] = cur_pid;
        visited_len += 1;

        if let Some(p) = query_process_path_by_pid(cur_pid) {
            if !chain.iter().any(|x: &String| x.eq_ignore_ascii_case(&p)) {
                chain.push(p);
            }
        }
        match query_parent_pid(cur_pid) {
            Some(ppid) => cur_pid = ppid,
            None => break,
        }
    }
    chain
}

/// Resolves the Windows process executable path owning a local TCP source port.
#[cfg(target_os = "windows")]
#[allow(dead_code)]
pub fn resolve_windows_process_by_local_port(local_port: u16) -> Option<String> {
    resolve_windows_process_by_local_port_with_ip(local_port, None)
}

/// Resolves the Windows process executable path owning a local TCP source port,
/// preferring an exact `(dwLocalAddr, dwLocalPort)` match when `preferred_local_ip` is provided.
#[cfg(target_os = "windows")]
pub fn resolve_windows_process_by_local_port_with_ip(
    local_port: u16,
    preferred_local_ip: Option<Ipv4Addr>,
) -> Option<String> {
    resolve_windows_tcp_process_chain(local_port, preferred_local_ip, None, None, false)
        .into_iter()
        .next()
}

/// Resolves the full process ancestry chain `[self, parent, ...]` owning a Windows TCP flow,
/// matching exact 4-tuple `(local_port, remote_ip, remote_port)` first, then `(local_port, local_ip)`,
/// then `local_port`, with a 2ms anti-race retry on brand-new TCP `SYN` packets.
#[cfg(target_os = "windows")]
pub fn resolve_windows_tcp_process_chain(
    local_port: u16,
    preferred_local_ip: Option<Ipv4Addr>,
    remote_ip: Option<Ipv4Addr>,
    remote_port: Option<u16>,
    retry_on_syn: bool,
) -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let attempts = if retry_on_syn { 2 } else { 1 };
    let target_lport = local_port.to_be() as u32;
    let pref_lip = preferred_local_ip.map(|ip| u32::from_ne_bytes(ip.octets()));
    let want_rip = remote_ip.map(|ip| u32::from_ne_bytes(ip.octets()));
    let want_rport = remote_port.map(|p| p.to_be() as u32);

    for attempt in 0..attempts {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
        let found_pid: Option<u32> = unsafe {
            let mut size: u32 = 0;
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                None
            } else {
                let mut buffer = vec![0u8; size as usize];
                if GetExtendedTcpTable(
                    buffer.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ) != 0
                {
                    None
                } else {
                    let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(
                        table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                        table.dwNumEntries as usize,
                    );
                    let mut exact_4tuple_pid: Option<u32> = None;
                    let mut local_ip_pid: Option<u32> = None;
                    let mut fallback_pid: Option<u32> = None;

                    for row in rows {
                        if (row.dwLocalPort & 0xFFFF) != target_lport {
                            continue;
                        }
                        if row.dwOwningPid <= 4 {
                            continue;
                        }
                        if let (Some(rip), Some(rport)) = (want_rip, want_rport) {
                            if row.dwRemoteAddr == rip && (row.dwRemotePort & 0xFFFF) == rport {
                                exact_4tuple_pid = Some(row.dwOwningPid);
                                break;
                            }
                        }
                        if let Some(lip) = pref_lip {
                            if row.dwLocalAddr == lip && local_ip_pid.is_none() {
                                local_ip_pid = Some(row.dwOwningPid);
                            }
                        }
                        if fallback_pid.is_none() {
                            fallback_pid = Some(row.dwOwningPid);
                        }
                    }
                    exact_4tuple_pid.or(local_ip_pid).or(fallback_pid)
                }
            }
        };

        if let Some(pid) = found_pid {
            let chain = resolve_process_chain_by_pid(pid);
            if !chain.is_empty() {
                return chain;
            }
        }
    }
    Vec::new()
}

/// Resolves the Windows process executable path owning a local UDP source port.
#[cfg(target_os = "windows")]
#[allow(dead_code)]
pub fn resolve_windows_udp_process_by_local_port(local_port: u16) -> Option<String> {
    resolve_windows_udp_process_chain(local_port, None)
        .into_iter()
        .next()
}

/// Resolves the full process ancestry chain `[self, parent, ...]` owning a local UDP source port,
/// preferring an exact local IP match, then wildcard `0.0.0.0`, then any port match.
#[cfg(target_os = "windows")]
pub fn resolve_windows_udp_process_chain(
    local_port: u16,
    preferred_local_ip: Option<Ipv4Addr>,
) -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let found_pid: Option<u32> = unsafe {
        let mut size: u32 = 0;
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size == 0 {
            return Vec::new();
        }
        let mut buffer = vec![0u8; size as usize];
        if GetExtendedUdpTable(
            buffer.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != 0
        {
            return Vec::new();
        }
        let table = &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(
            table.table.as_ptr() as *const MIB_UDPROW_OWNER_PID,
            table.dwNumEntries as usize,
        );
        let target_be = local_port.to_be() as u32;
        let pref_ip_ne = preferred_local_ip.map(|ip| u32::from_ne_bytes(ip.octets()));
        let mut exact_pid: Option<u32> = None;
        let mut wildcard_pid: Option<u32> = None;
        let mut fallback_pid: Option<u32> = None;
        for row in rows {
            if (row.dwLocalPort & 0xFFFF) == target_be && row.dwOwningPid > 4 {
                if let Some(want_ip) = pref_ip_ne {
                    if row.dwLocalAddr == want_ip {
                        exact_pid = Some(row.dwOwningPid);
                        break;
                    }
                    if row.dwLocalAddr == 0 && wildcard_pid.is_none() {
                        wildcard_pid = Some(row.dwOwningPid);
                    } else if fallback_pid.is_none() {
                        fallback_pid = Some(row.dwOwningPid);
                    }
                } else {
                    exact_pid = Some(row.dwOwningPid);
                    break;
                }
            }
        }
        exact_pid.or(wildcard_pid).or(fallback_pid)
    };

    found_pid
        .map(resolve_process_chain_by_pid)
        .unwrap_or_default()
}

/// Fast IPHelper lookup resolving only the owning Windows PID for a TCP/UDP socket.
#[cfg(target_os = "windows")]
fn resolve_windows_socket_pid(
    proto: u8,
    local_port: u16,
    preferred_local_ip: Option<Ipv4Addr>,
    remote_ip: Option<Ipv4Addr>,
    remote_port: Option<u16>,
    retry_on_syn: bool,
) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    if local_port == 0 {
        return None;
    }

    if proto == 6 {
        let attempts = if retry_on_syn { 2 } else { 1 };
        let target_lport = local_port.to_be() as u32;
        let pref_lip = preferred_local_ip.map(|ip| u32::from_ne_bytes(ip.octets()));
        let want_rip = remote_ip.map(|ip| u32::from_ne_bytes(ip.octets()));
        let want_rport = remote_port.map(|p| p.to_be() as u32);

        for attempt in 0..attempts {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(2));
            }
            let pid = unsafe {
                let mut size: u32 = 0;
                GetExtendedTcpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if size == 0 {
                    None
                } else {
                    let mut buffer = vec![0u8; size as usize];
                    if GetExtendedTcpTable(
                        buffer.as_mut_ptr() as *mut _,
                        &mut size,
                        0,
                        AF_INET as u32,
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    ) != 0
                    {
                        None
                    } else {
                        let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                        let rows = std::slice::from_raw_parts(
                            table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                            table.dwNumEntries as usize,
                        );
                        let mut exact_4tuple_pid: Option<u32> = None;
                        let mut local_ip_pid: Option<u32> = None;
                        let mut fallback_pid: Option<u32> = None;

                        for row in rows {
                            if (row.dwLocalPort & 0xFFFF) != target_lport || row.dwOwningPid <= 4 {
                                continue;
                            }
                            if let (Some(rip), Some(rport)) = (want_rip, want_rport) {
                                if row.dwRemoteAddr == rip && (row.dwRemotePort & 0xFFFF) == rport {
                                    exact_4tuple_pid = Some(row.dwOwningPid);
                                    break;
                                }
                            }
                            if let Some(lip) = pref_lip {
                                if row.dwLocalAddr == lip && local_ip_pid.is_none() {
                                    local_ip_pid = Some(row.dwOwningPid);
                                }
                            }
                            if fallback_pid.is_none() {
                                fallback_pid = Some(row.dwOwningPid);
                            }
                        }
                        exact_4tuple_pid.or(local_ip_pid).or(fallback_pid)
                    }
                }
            };
            if pid.is_some() {
                return pid;
            }
        }
        None
    } else if proto == 17 {
        unsafe {
            let mut size: u32 = 0;
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if size == 0 {
                return None;
            }
            let mut buffer = vec![0u8; size as usize];
            if GetExtendedUdpTable(
                buffer.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) != 0
            {
                return None;
            }
            let table = &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr() as *const MIB_UDPROW_OWNER_PID,
                table.dwNumEntries as usize,
            );
            let target_be = local_port.to_be() as u32;
            let pref_ip_ne = preferred_local_ip.map(|ip| u32::from_ne_bytes(ip.octets()));
            let mut exact_pid: Option<u32> = None;
            let mut wildcard_pid: Option<u32> = None;
            let mut fallback_pid: Option<u32> = None;
            for row in rows {
                if (row.dwLocalPort & 0xFFFF) == target_be && row.dwOwningPid > 4 {
                    if let Some(want_ip) = pref_ip_ne {
                        if row.dwLocalAddr == want_ip {
                            exact_pid = Some(row.dwOwningPid);
                            break;
                        }
                        if row.dwLocalAddr == 0 && wildcard_pid.is_none() {
                            wildcard_pid = Some(row.dwOwningPid);
                        } else if fallback_pid.is_none() {
                            fallback_pid = Some(row.dwOwningPid);
                        }
                    } else {
                        exact_pid = Some(row.dwOwningPid);
                        break;
                    }
                }
            }
            exact_pid.or(wildcard_pid).or(fallback_pid)
        }
    } else {
        None
    }
}

/// Immediately resets stale/stuck non-tunnel TCP sockets (e.g. half-open ISP `SYN_SENT` or dead `ESTABLISHED`
/// sockets on already-open `Telegram.exe`) belonging to matched Split-Tunnel apps/folders via Windows `SetTcpEntry`
/// (`MIB_TCP_STATE_DELETE_TCB`), forcing those already-running apps to open fresh sockets straight into the tunnel!
#[cfg(target_os = "windows")]
pub fn reset_stale_tcp_connections_for_split_apps(
    rules: &SplitTunnelRules,
    tun_ipv4: Ipv4Addr,
) -> usize {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    #[repr(C)]
    struct MibTcpRowDelete {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn SetTcpEntry(p_tcp_row: *const MibTcpRowDelete) -> u32;
    }

    const MIB_TCP_STATE_DELETE_TCB: u32 = 12;

    if rules.app_mode == SplitAppMode::AllowedOnly
        && rules.allowed_apps.is_empty()
        && rules.allowed_folders.is_empty()
    {
        return 0;
    }

    let self_pid = std::process::id();
    let tun_ip_ne = u32::from_ne_bytes(tun_ipv4.octets());
    let mut pid_cache: HashMap<u32, bool> = HashMap::new();
    let mut reset_count = 0usize;

    unsafe {
        let mut size: u32 = 0;
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return 0;
        }
        let mut buffer = vec![0u8; size as usize];
        if GetExtendedTcpTable(
            buffer.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != 0
        {
            return 0;
        }
        let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(
            table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
            table.dwNumEntries as usize,
        );

        for row in rows {
            // Skip LISTEN (2), CLOSED (1), TIME_WAIT (11), DELETE_TCB (12)
            if !(3..=10).contains(&row.dwState) {
                continue;
            }
            if row.dwOwningPid <= 4 || row.dwOwningPid == self_pid {
                continue;
            }
            // Only reset sockets NOT already bound to our Wintun tunnel IP and NOT targeting loopback/LAN
            if row.dwLocalAddr == tun_ip_ne {
                continue;
            }
            let local_v4 = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let remote_v4 = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            if local_v4.is_loopback()
                || remote_v4.is_loopback()
                || remote_v4.is_unspecified()
                || remote_v4.is_private()
                || remote_v4.is_link_local()
            {
                continue;
            }

            let is_target_app = *pid_cache.entry(row.dwOwningPid).or_insert_with(|| {
                let chain = resolve_process_chain_by_pid(row.dwOwningPid);
                rules.should_tunnel_app_chain(&chain)
            });

            if is_target_app {
                let del_row = MibTcpRowDelete {
                    dw_state: MIB_TCP_STATE_DELETE_TCB,
                    dw_local_addr: row.dwLocalAddr,
                    dw_local_port: row.dwLocalPort,
                    dw_remote_addr: row.dwRemoteAddr,
                    dw_remote_port: row.dwRemotePort,
                };
                if SetTcpEntry(&del_row) == 0 {
                    reset_count += 1;
                }
            }
        }
    }
    reset_count
}

#[cfg(target_os = "windows")]
fn query_process_path_by_pid(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid <= 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut path_buf = [0u16; 1024];
        let mut path_len = path_buf.len() as u32;
        let mut ok = QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut path_len);
        if ok == 0 || path_len == 0 {
            // Fallback to NT native path (PROCESS_NAME_NATIVE = 1) and map \Device\HarddiskVolumeX -> D:\
            path_len = path_buf.len() as u32;
            ok = QueryFullProcessImageNameW(handle, 1, path_buf.as_mut_ptr(), &mut path_len);
        }
        CloseHandle(handle);
        if ok != 0 && path_len > 0 {
            let raw = String::from_utf16_lossy(&path_buf[..path_len as usize]);
            Some(resolve_nt_device_prefix_to_drive(&raw))
        } else {
            None
        }
    }
}

/// Lists active Windows networked applications (both TCP and UDP) so the user can add them to Split Tunnel in 1 click.
#[cfg(target_os = "windows")]
pub fn list_running_windows_apps() -> Vec<String> {
    use std::collections::HashSet;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut record_pid = |pid: u32| {
        if let Some(full) = query_process_path_by_pid(pid) {
            let name = full
                .rsplit('\\')
                .next()
                .unwrap_or(&full)
                .trim_end_matches(".exe")
                .trim_end_matches(".EXE")
                .to_string();
            let key = name.to_ascii_lowercase();
            if !name.is_empty() && !seen.contains(&key) {
                seen.insert(key);
                out.push(name);
            }
        }
    };

    unsafe {
        let mut size: u32 = 0;
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size > 0 {
            let mut buffer = vec![0u8; size as usize];
            if GetExtendedTcpTable(
                buffer.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    record_pid(row.dwOwningPid);
                }
            }
        }

        let mut udp_size: u32 = 0;
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut udp_size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if udp_size > 0 {
            let mut buffer = vec![0u8; udp_size as usize];
            if GetExtendedUdpTable(
                buffer.as_mut_ptr() as *mut _,
                &mut udp_size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == 0
            {
                let table = &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr() as *const MIB_UDPROW_OWNER_PID,
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    record_pid(row.dwOwningPid);
                }
            }
        }
    }
    out.sort_by_key(|a| a.to_ascii_lowercase());
    out
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
pub fn resolve_windows_process_by_local_port(_local_port: u16) -> Option<String> {
    None
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
pub fn resolve_windows_process_by_local_port_with_ip(
    _local_port: u16,
    _preferred_local_ip: Option<Ipv4Addr>,
) -> Option<String> {
    None
}

#[cfg(not(target_os = "windows"))]
pub fn resolve_windows_tcp_process_chain(
    _local_port: u16,
    _preferred_local_ip: Option<Ipv4Addr>,
    _remote_ip: Option<Ipv4Addr>,
    _remote_port: Option<u16>,
    _retry_on_syn: bool,
) -> Vec<String> {
    Vec::new()
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
pub fn resolve_windows_udp_process_by_local_port(_local_port: u16) -> Option<String> {
    None
}

#[cfg(not(target_os = "windows"))]
pub fn resolve_windows_udp_process_chain(
    _local_port: u16,
    _preferred_local_ip: Option<Ipv4Addr>,
) -> Vec<String> {
    Vec::new()
}

#[cfg(not(target_os = "windows"))]
fn resolve_process_chain_by_pid(_pid: u32) -> Vec<String> {
    Vec::new()
}

#[cfg(not(target_os = "windows"))]
fn resolve_windows_socket_pid(
    _proto: u8,
    _local_port: u16,
    _preferred_local_ip: Option<Ipv4Addr>,
    _remote_ip: Option<Ipv4Addr>,
    _remote_port: Option<u16>,
    _retry_on_syn: bool,
) -> Option<u32> {
    None
}

#[cfg(not(target_os = "windows"))]
pub fn reset_stale_tcp_connections_for_split_apps(
    _rules: &SplitTunnelRules,
    _tun_ipv4: Ipv4Addr,
) -> usize {
    0
}

#[cfg(not(target_os = "windows"))]
pub fn list_running_windows_apps() -> Vec<String> {
    Vec::new()
}

/// Launches a selected application or `.exe` directly through Vortex-RS's isolated local proxy
/// (`127.0.0.1:<proxy_port>`) with ZERO impact on any other Windows application or network adapter.
pub fn launch_app_with_local_proxy(app_or_exe: &str, proxy_port: u16) -> Result<String> {
    let raw = app_or_exe.trim().trim_matches('"');
    if raw.is_empty() {
        return Err(anyhow!("No application specified"));
    }
    let port = if proxy_port > 0 { proxy_port } else { 10808 };
    let http_proxy = format!("http://127.0.0.1:{port}");
    let socks_proxy = format!("socks5://127.0.0.1:{port}");

    let resolved_path = resolve_launchable_exe(raw);
    let lower_name = resolved_path.to_ascii_lowercase();
    let is_chromium = [
        "chrome", "msedge", "brave", "opera", "vivaldi", "discord", "code", "cursor", "slack",
        "spotify", "electron",
    ]
    .iter()
    .any(|k| lower_name.contains(k));

    let mut cmd = std::process::Command::new(&resolved_path);
    cmd.env("HTTP_PROXY", &http_proxy)
        .env("HTTPS_PROXY", &http_proxy)
        .env("http_proxy", &http_proxy)
        .env("https_proxy", &http_proxy)
        .env("ALL_PROXY", &socks_proxy)
        .env("all_proxy", &socks_proxy);
    if lower_name.ends_with(r"\discord\update.exe") || lower_name.ends_with("/discord/update.exe") {
        cmd.arg("--processStart").arg("Discord.exe");
    } else if is_chromium {
        cmd.arg(format!("--proxy-server={socks_proxy}"));
    }

    cmd.spawn()
        .map_err(|e| anyhow!("Failed to launch '{resolved_path}': {e}"))?;
    Ok(format!("Launched {resolved_path} via 127.0.0.1:{port}"))
}

fn resolve_launchable_exe(input: &str) -> String {
    let p = std::path::Path::new(input);
    if p.is_file() {
        return input.to_string();
    }
    let key = input
        .trim_end_matches(".exe")
        .trim_end_matches(".EXE")
        .to_ascii_lowercase();

    #[cfg(target_os = "windows")]
    {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let pf86 = std::env::var("ProgramFiles(x86)")
            .unwrap_or_else(|_| r"C:\Program Files (x86)".into());
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let roaming = std::env::var("APPDATA").unwrap_or_default();

        let candidates: Vec<String> = match key.as_str() {
            "chrome" => vec![
                format!(r"{pf}\Google\Chrome\Application\chrome.exe"),
                format!(r"{pf86}\Google\Chrome\Application\chrome.exe"),
                format!(r"{local}\Google\Chrome\Application\chrome.exe"),
            ],
            "msedge" | "edge" => vec![
                format!(r"{pf86}\Microsoft\Edge\Application\msedge.exe"),
                format!(r"{pf}\Microsoft\Edge\Application\msedge.exe"),
            ],
            "brave" => vec![
                format!(r"{pf}\BraveSoftware\Brave-Browser\Application\brave.exe"),
                format!(r"{local}\BraveSoftware\Brave-Browser\Application\brave.exe"),
            ],
            "firefox" => vec![
                format!(r"{pf}\Mozilla Firefox\firefox.exe"),
                format!(r"{pf86}\Mozilla Firefox\firefox.exe"),
            ],
            "telegram" => vec![
                format!(r"{roaming}\Telegram Desktop\Telegram.exe"),
                format!(r"{local}\Telegram Desktop\Telegram.exe"),
            ],
            "discord" => vec![format!(r"{local}\Discord\Update.exe")],
            "code" | "vscode" => vec![
                format!(r"{local}\Programs\Microsoft VS Code\Code.exe"),
                format!(r"{pf}\Microsoft VS Code\Code.exe"),
            ],
            _ => vec![format!("{input}.exe")],
        };

        for cand in candidates {
            if std::path::Path::new(&cand).is_file() {
                return cand;
            }
        }
    }

    if !key.is_empty() && !input.contains('\\') && !input.contains('/') && !input.ends_with(".exe") {
        format!("{input}.exe")
    } else {
        input.to_string()
    }
}
