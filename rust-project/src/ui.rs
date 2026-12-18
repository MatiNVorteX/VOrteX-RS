use crate::chaining::{
    batch_test_exit_nodes, fetch_subscription, parse_subscription_text, BatchPingProgress,
    ChainConfig, ChainRelayMode, ExitNode, ExitPingMode, ExitSource, PUBLIC_PATTERNIHA_SUB_URL,
};
use crate::config::{
    AmneziaParams, AmneziaVersion, ConnectionMode, MasqueOpener, PersistedAppState,
    PrimaryProtocol, SplitAppMode, SplitTunnelRules, WireSockConfig,
};
use crate::scanner::{
    run_scan, top_10_results, ScanMode, ScanRequest, ScanResult, ScanTargetProtocol,
    ScannerProgress, WgProbeCredentials, CANONICAL_WG_WARP_PORTS, CLOUDFLARE_EDGE_CIDRS,
    CLOUDFLARE_MASQUE_SNIS, CURATED_MASQUE_ENDPOINTS, DEFAULT_MASQUE_SNI,
    DEFAULT_MASQUE_UDP_PORTS, DEFAULT_SNI_LIST, DEFAULT_STUN_SERVER, DEFAULT_TLS_PORTS,
    DEFAULT_WARP_CIDRS, DEFAULT_WG_PORTS, IRAN_CF_TESTED_SNIS, IRAN_WHITELIST_SNIS,
    REALITY_HIGH_TRUST_SNIS, STUN_OPENER_SERVERS, VORTEX_SEED_ENDPOINTS,
};
use crate::tunnel::{
    launch_app_with_local_proxy, list_running_windows_apps, TunnelStatus, WireSockEngine,
};
use crate::warp::{register_warp_account_smart, WarpAccount, WarpRegisterContext};
use crate::wintun_drv::is_running_as_admin;
use eframe::egui::{self, Color32, Pos2, RichText, Rounding, Stroke, Vec2};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Connect,
    Scan,
    SplitTunnel,
    ExitNode,
    Config,
}

#[derive(Debug, Clone, Copy)]
struct UiPalette {
    bg_canvas: Color32,
    bg_header: Color32,
    bg_surface: Color32,
    bg_recessed: Color32,
    bg_seg_active: Color32,
    border: Color32,
    border_input: Color32,
    text_primary: Color32,
    text_muted: Color32,
    text_dim: Color32,
    accent_green: Color32,
    accent_green_bright: Color32,
    accent_amber: Color32,
    accent_blue: Color32,
    accent_red: Color32,
}

impl UiPalette {
    fn for_mode(dark: bool) -> Self {
        if dark {
            Self {
                bg_canvas: Color32::from_rgb(11, 14, 20),       // #0B0E14
                bg_header: Color32::from_rgb(15, 19, 27),       // #0F131B
                bg_surface: Color32::from_rgb(17, 21, 30),      // #11151E
                bg_recessed: Color32::from_rgb(11, 14, 20),     // #0B0E14
                bg_seg_active: Color32::from_rgb(27, 34, 48),   // #1B2230
                border: Color32::from_rgb(30, 37, 51),          // #1E2533
                border_input: Color32::from_rgb(40, 49, 66),    // #283142
                text_primary: Color32::from_rgb(241, 245, 249), // #F1F5F9
                text_muted: Color32::from_rgb(148, 163, 184),   // #94A3B8
                text_dim: Color32::from_rgb(100, 116, 139),     // #64748B
                accent_green: Color32::from_rgb(16, 185, 129),  // #10B981
                accent_green_bright: Color32::from_rgb(52, 211, 153), // #34D399
                accent_amber: Color32::from_rgb(245, 158, 11),  // #F59E0B
                accent_blue: Color32::from_rgb(59, 130, 246),   // #3B82F6
                accent_red: Color32::from_rgb(239, 68, 68),     // #EF4444
            }
        } else {
            Self {
                bg_canvas: Color32::from_rgb(248, 250, 252),    // #F8FAFC
                bg_header: Color32::from_rgb(255, 255, 255),    // #FFFFFF
                bg_surface: Color32::from_rgb(255, 255, 255),   // #FFFFFF
                bg_recessed: Color32::from_rgb(241, 245, 249),  // #F1F5F9
                bg_seg_active: Color32::from_rgb(255, 255, 255),
                border: Color32::from_rgb(226, 232, 240),       // #E2E8F0
                border_input: Color32::from_rgb(203, 213, 225), // #CBD5E1
                text_primary: Color32::from_rgb(15, 23, 42),    // #0F172A
                text_muted: Color32::from_rgb(100, 116, 139),   // #64748B
                text_dim: Color32::from_rgb(148, 163, 184),     // #94A3B8
                accent_green: Color32::from_rgb(5, 150, 105),   // #059669
                accent_green_bright: Color32::from_rgb(5, 150, 105),
                accent_amber: Color32::from_rgb(217, 119, 6),   // #D97706
                accent_blue: Color32::from_rgb(37, 99, 235),    // #2563EB
                accent_red: Color32::from_rgb(220, 38, 38),     // #DC2626
            }
        }
    }
}

const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);
const ACCENT_GREEN: Color32 = Color32::from_rgb(16, 185, 129);
const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
const ACCENT_RED: Color32 = Color32::from_rgb(239, 68, 68);

pub struct WireSockApp {
    rt: tokio::runtime::Runtime,
    tab: ActiveTab,
    is_admin: bool,
    config: WireSockConfig,
    chain: ChainConfig,
    engine: WireSockEngine,
    applied_dark_mode: bool,

    // Persistent disk auto-save tracking
    dirty: bool,
    bg_dirty: Arc<AtomicBool>,
    last_saved: Instant,
    split_changed_while_connected: bool,
    launch_feedback: String,

    // WARP real registration state
    warp_busy: Arc<Mutex<bool>>,
    warp_result: Arc<Mutex<Option<Result<WarpAccount, String>>>>,
    warp_live_status: Arc<Mutex<String>>,
    warp_status_msg: String,

    // Split Tunneling state
    new_app_input: String,
    new_folder_input: String,
    new_ip_input: String,
    new_domain_input: String,
    running_apps_cache: Vec<String>,
    raw_import_buffer: String,

    // Exit Node Chaining + Batch Ping state
    public_nodes: Arc<Mutex<Vec<ExitNode>>>,
    private_nodes: Arc<Mutex<Vec<ExitNode>>>,
    sub_status: Arc<Mutex<String>>,
    node_search: String,
    batch_pinging: Arc<Mutex<bool>>,
    batch_progress: Arc<BatchPingProgress>,

    // Simplified Scan + 1-Click Auto-Connect + Collapsible Advanced state
    scan_target_proto: ScanTargetProtocol,
    scan_mode: ScanMode,
    scan_amnezia_version: Option<AmneziaVersion>,
    scan_stun_opener: String,
    cidr_input: String,
    port_input: String,
    sni_input: String,
    sni_fixed_ip_input: String,
    max_samples: usize,
    concurrency: usize,
    scan_results: Arc<Mutex<Vec<ScanResult>>>,
    scan_progress: Arc<ScannerProgress>,
    scanning: Arc<Mutex<bool>>,
    scan_run_seq: Arc<AtomicU64>,
    auto_connect_pending: Arc<AtomicBool>,
    combo_ip: String,
    combo_port: String,
    combo_sni: String,
}

impl Drop for WireSockApp {
    fn drop(&mut self) {
        self.save_state_now();
    }
}

impl WireSockApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to initialize Tokio runtime");

        // Restore all persisted settings, keys, subscriptions, pinged Exit Nodes, scan results & Split Tunnel rules
        let saved = PersistedAppState::load_from_disk();
        let dark_mode = saved.config.dark_mode;
        apply_wiresock_theme(&cc.egui_ctx, dark_mode);

        let warp_msg = if !saved.config.private_key.is_empty() {
            "Saved WARP Key Ready".to_string()
        } else {
            "Auto-registers WARP key on 1-Click Connect".to_string()
        };

        Self {
            rt,
            tab: ActiveTab::Connect,
            is_admin: is_running_as_admin(),
            config: saved.config,
            chain: saved.chain,
            engine: WireSockEngine::new(),
            applied_dark_mode: dark_mode,
            dirty: false,
            bg_dirty: Arc::new(AtomicBool::new(false)),
            last_saved: Instant::now(),
            split_changed_while_connected: false,
            launch_feedback: String::new(),
            warp_busy: Arc::new(Mutex::new(false)),
            warp_result: Arc::new(Mutex::new(None)),
            warp_live_status: Arc::new(Mutex::new(String::new())),
            warp_status_msg: warp_msg,
            new_app_input: String::new(),
            new_folder_input: String::new(),
            new_ip_input: String::new(),
            new_domain_input: String::new(),
            running_apps_cache: Vec::new(),
            raw_import_buffer: String::new(),
            public_nodes: Arc::new(Mutex::new(saved.public_nodes)),
            private_nodes: Arc::new(Mutex::new(saved.private_nodes)),
            sub_status: Arc::new(Mutex::new(String::new())),
            node_search: String::new(),
            batch_pinging: Arc::new(Mutex::new(false)),
            batch_progress: Arc::new(BatchPingProgress::default()),
            scan_target_proto: saved.scan_target_proto,
            scan_mode: saved.scan_mode,
            scan_amnezia_version: saved.scan_amnezia_version,
            scan_stun_opener: saved.scan_stun_opener,
            cidr_input: saved.cidr_input,
            port_input: saved.port_input,
            sni_input: saved.sni_input,
            sni_fixed_ip_input: saved.sni_fixed_ip_input,
            max_samples: saved.max_samples,
            concurrency: saved.concurrency,
            scan_results: Arc::new(Mutex::new(saved.scan_results)),
            scan_progress: Arc::new(ScannerProgress::default()),
            scanning: Arc::new(Mutex::new(false)),
            scan_run_seq: Arc::new(AtomicU64::new(0)),
            auto_connect_pending: Arc::new(AtomicBool::new(false)),
            combo_ip: String::new(),
            combo_port: String::new(),
            combo_sni: String::new(),
        }
    }

    fn build_persisted_snapshot(&self) -> PersistedAppState {
        PersistedAppState {
            config: self.config.clone(),
            chain: self.chain.clone(),
            public_nodes: self.public_nodes.lock().clone(),
            private_nodes: self.private_nodes.lock().clone(),
            scan_results: self.scan_results.lock().clone(),
            scan_target_proto: self.scan_target_proto,
            scan_mode: self.scan_mode,
            scan_amnezia_version: self.scan_amnezia_version,
            scan_stun_opener: self.scan_stun_opener.clone(),
            cidr_input: self.cidr_input.clone(),
            port_input: self.port_input.clone(),
            sni_input: self.sni_input.clone(),
            sni_fixed_ip_input: self.sni_fixed_ip_input.clone(),
            max_samples: self.max_samples,
            concurrency: self.concurrency,
        }
    }

    fn save_state_now(&mut self) {
        let snap = self.build_persisted_snapshot();
        let _ = snap.save_to_disk();
        self.dirty = false;
        self.bg_dirty.store(false, Ordering::Relaxed);
        self.last_saved = Instant::now();
    }

    fn save_state_if_needed(&mut self) {
        if self.bg_dirty.swap(false, Ordering::Relaxed) {
            self.dirty = true;
        }
        if self.dirty && self.last_saved.elapsed() >= Duration::from_millis(800) {
            self.save_state_now();
        }
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    fn mark_split_dirty(&mut self) {
        self.dirty = true;
        if self.engine.is_running() {
            self.split_changed_while_connected = true;
        }
    }

    fn apply_live_split_rules(&mut self) {
        self.dirty = true;
        if !self.engine.is_running() {
            return;
        }
        let mut eff = if self.config.split_enabled
            || self.config.connection_mode == ConnectionMode::SplitTunnel
        {
            self.config.split.clone()
        } else {
            SplitTunnelRules::default()
        };
        if self.config.connection_mode == ConnectionMode::SplitTunnel
            && eff.app_mode == SplitAppMode::AllApps
        {
            eff.app_mode = SplitAppMode::AllowedOnly;
        }
        let reset_n = self.engine.update_live_split_rules(eff);
        if self.engine.metrics.wintun_active.load(Ordering::Relaxed)
            || self.engine.metrics.windivert_active.load(Ordering::Relaxed)
        {
            self.launch_feedback = if reset_n > 0 {
                format!(
                    "Live Split Tunnel rules applied · refreshed {reset_n} active socket(s) of selected apps"
                )
            } else {
                "Live Split Tunnel rules applied immediately (no reconnect needed)".into()
            };
        } else {
            self.split_changed_while_connected = true;
        }
    }

    fn build_warp_register_context(&self, with_sink: bool) -> WarpRegisterContext {
        let relay_port = self.engine.metrics.bound_relay_port.load(Ordering::Relaxed);
        WarpRegisterContext {
            local_proxy_port: if self.engine.is_running() && relay_port > 0 {
                Some(relay_port)
            } else {
                None
            },
            configured_endpoint: if self.config.endpoint.trim().is_empty() {
                None
            } else {
                Some(self.config.endpoint.clone())
            },
            scanned_targets: self.scan_results.lock().clone(),
            selected_exit_node: self.chain.selected_node.clone(),
            private_exit_nodes: self.private_nodes.lock().clone(),
            public_exit_nodes: self.public_nodes.lock().clone(),
            status_sink: if with_sink {
                Some(self.warp_live_status.clone())
            } else {
                None
            },
        }
    }

    fn start_connection(&mut self) {
        self.split_changed_while_connected = false;
        self.save_state_now();
        let warp_ctx = self.build_warp_register_context(false);
        self.engine.start_with_warp_context(
            self.rt.handle(),
            self.config.clone(),
            self.chain.clone(),
            warp_ctx,
        );
    }

    fn poll_background_events(&mut self) {
        // 1. Poll explicit WARP registration button result (release MutexGuard before mutably borrowing self)
        let warp_res = { self.warp_result.lock().take() };
        if let Some(res) = warp_res {
            match res {
                Ok(acct) => {
                    self.config.private_key = acct.private_key;
                    self.config.public_key = acct.peer_public_key;
                    self.config.address = format!("{}/32, {}/128", acct.ipv4, acct.ipv6);
                    self.config.warp_license = acct.license;
                    self.config.warp_client_id = acct.client_id;
                    if self.config.endpoint.trim().is_empty() {
                        self.config.endpoint = acct.endpoint;
                    }
                    self.warp_status_msg = if acct.via_route.is_empty() {
                        format!("WARP Ready ({})", acct.ipv4)
                    } else {
                        format!("WARP Ready ({}) · via {}", acct.ipv4, acct.via_route)
                    };
                    self.warp_live_status.lock().clear();
                    self.save_state_now();
                }
                Err(err) => {
                    self.warp_live_status.lock().clear();
                    self.warp_status_msg = format!("WARP Error: {err}");
                }
            }
        }

        // 2. Sync auto-registered WARP key, working failover endpoint, Amnezia profile, or healthy failover Exit Node from Engine
        if let Some(sync) = self.engine.take_synced_config() {
            let warp_updated = sync.private_key.is_some() || sync.endpoint.is_some();
            if let Some(ep) = sync.endpoint {
                self.config.endpoint = ep;
            }
            if let Some(pk) = sync.private_key {
                self.config.private_key = pk;
            }
            if let Some(pubk) = sync.public_key {
                self.config.public_key = pubk;
            }
            if let Some(addr) = sync.address {
                self.config.address = addr;
            }
            if let Some(cid) = sync.warp_client_id {
                self.config.warp_client_id = cid;
            }
            if let Some(lic) = sync.warp_license {
                self.config.warp_license = lic;
            }
            if let Some(prof) = sync.amnezia_profile {
                let is_warp = self.config.is_cloudflare_warp_peer();
                self.config.amnezia.apply_scan_profile(&prof, is_warp);
            }
            if let Some(node) = sync.exit_node {
                self.chain.selected_node = Some(node);
            }
            if warp_updated {
                self.warp_status_msg = "Saved WARP Key & Working Endpoint".into();
            }
            self.save_state_now();
        }

        // 2b. Sync auto-acquired WARP key from Amnezia/WireGuard Scanner (release MutexGuard before mutating self)
        let scanned_warp = { self.scan_progress.auto_warp_account.lock().take() };
        if let Some(acct) = scanned_warp {
            if self.config.private_key.trim().is_empty() {
                self.config.private_key = acct.private_key;
                self.config.public_key = acct.peer_public_key;
                self.config.address = format!("{}/32, {}/128", acct.ipv4, acct.ipv6);
                self.config.warp_license = acct.license;
                self.config.warp_client_id = acct.client_id;
                if self.config.endpoint.trim().is_empty() {
                    self.config.endpoint = acct.endpoint;
                }
                self.warp_status_msg = format!("WARP Ready ({}) · Auto-Scanner", acct.ipv4);
                self.save_state_now();
            }
        }

        // 3. Complete 1-Click Scan & Auto-Connect as soon as scan finishes
        let is_scanning = *self.scanning.lock();
        if !is_scanning && self.auto_connect_pending.swap(false, Ordering::SeqCst) {
            let best_opt = {
                let all = self.scan_results.lock();
                top_10_results(&all).into_iter().next()
            };
            if let Some(best) = best_opt {
                self.apply_scan_result(&best);
                self.tab = ActiveTab::Connect;
                self.start_connection();
            }
        }
    }

    fn apply_scan_result(&mut self, item: &ScanResult) {
        self.config.endpoint = item.endpoint.clone();
        self.combo_ip = item.ip.clone();
        self.combo_port = item.port.to_string();
        if let Some(ref sni) = item.sni {
            if !sni.trim().is_empty() {
                self.config.masque.sni = sni.clone();
                self.combo_sni = sni.clone();
            }
        }
        if let Some(ref op) = item.recommended_opener {
            self.config.masque.opener = MasqueOpener::from_conf_value(op);
        }
        if !self.scan_stun_opener.trim().is_empty()
            && !self.scan_stun_opener.trim().eq_ignore_ascii_case("off")
        {
            self.config.masque.stun_server = self.scan_stun_opener.trim().to_string();
        }

        let is_warp = self.config.is_cloudflare_warp_peer();
        let decoy_sni = item
            .sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(Some(self.config.masque.sni.as_str()));

        let prof_lower = item
            .recommended_amnezia_profile
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if prof_lower.starts_with("awg") {
            self.config
                .amnezia
                .apply_scan_profile_with_sni(&prof_lower, is_warp, decoy_sni);
            self.config.protocol = PrimaryProtocol::AmneziaWG;
        } else if prof_lower == "wg-standard" {
            self.config.protocol = PrimaryProtocol::WireGuard;
        } else if prof_lower == "masque-h3" {
            self.config.protocol = PrimaryProtocol::MasqueH3;
        } else if prof_lower == "masque-h2" {
            self.config.protocol = PrimaryProtocol::MasqueH2;
        } else if self.scan_mode == ScanMode::AmneziaEndpointScan
            || item.protocol_tag.starts_with("AWG")
            || (self.scan_mode == ScanMode::WireGuardEndpoint
                && self.scan_target_proto == ScanTargetProtocol::AmneziaWG)
        {
            let fallback_prof = self
                .scan_amnezia_version
                .map(|v| v.as_conf_value())
                .unwrap_or("awg-2.0");
            self.config
                .amnezia
                .apply_scan_profile_with_sni(fallback_prof, is_warp, decoy_sni);
            self.config.protocol = PrimaryProtocol::AmneziaWG;
        } else if self.scan_mode == ScanMode::WireGuardEndpoint
            || item.protocol_tag.starts_with("WG")
        {
            self.config.protocol = PrimaryProtocol::WireGuard;
        } else if self.scan_mode.is_masque_mode()
            || self.scan_target_proto == ScanTargetProtocol::Masque
        {
            if item.alpn.as_deref() == Some("h3")
                || item.protocol_tag.contains("H3")
                || self.scan_mode == ScanMode::MasqueH3Quic
            {
                self.config.protocol = PrimaryProtocol::MasqueH3;
            } else {
                self.config.protocol = PrimaryProtocol::MasqueH2;
            }
        }
        self.save_state_now();
    }

    fn trigger_warp_keygen(&mut self) {
        if *self.warp_busy.lock() {
            return;
        }
        *self.warp_busy.lock() = true;
        *self.warp_live_status.lock() =
            "WARP Key: Starting automatic Iran-bypass registration...".into();
        self.warp_status_msg = "Registering real WARP key (Auto-Bypass)...".into();

        let ctx = self.build_warp_register_context(true);
        let busy = self.warp_busy.clone();
        let dest = self.warp_result.clone();
        self.rt.spawn(async move {
            let outcome = register_warp_account_smart(ctx)
                .await
                .map_err(|e| e.to_string());
            *dest.lock() = Some(outcome);
            *busy.lock() = false;
        });
    }

    fn launch_scan(&mut self, auto_connect: bool) {
        if *self.scanning.lock() {
            return;
        }
        let run_id = self.scan_run_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.auto_connect_pending
            .store(auto_connect, Ordering::SeqCst);

        let fixed_ip = if self.sni_fixed_ip_input.trim().is_empty() {
            None
        } else {
            Some(self.sni_fixed_ip_input.trim().to_string())
        };
        let req = ScanRequest {
            target_protocol: self.scan_target_proto,
            mode: self.scan_mode,
            cidrs: self
                .cidr_input
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect(),
            ports: self
                .port_input
                .split(',')
                .filter_map(|p| p.trim().parse::<u16>().ok())
                .collect(),
            sni_hosts: self
                .sni_input
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            sni_target_ip: fixed_ip,
            max_samples: self.max_samples,
            concurrency: self.concurrency,
            timeout_ms: 2200,
            probes_per_target: 2,
            wg_probe: Some(WgProbeCredentials {
                private_key: self.config.private_key.clone(),
                public_key: self.config.public_key.clone(),
                preshared_key: self.config.preshared_key.clone(),
                reserved: self.config.warp_reserved_bytes(),
                is_warp_peer: self.config.is_cloudflare_warp_peer(),
                custom_amnezia: Some(self.config.amnezia.clone()),
            }),
            amnezia_version_filter: self.scan_amnezia_version,
            stun_opener: self.scan_stun_opener.clone(),
            vortex_sni: if self.config.masque.sni.trim().is_empty() {
                DEFAULT_MASQUE_SNI.to_string()
            } else {
                self.config.masque.sni.trim().to_string()
            },
        };

        self.scan_progress.cancelled.store(false, Ordering::SeqCst);
        self.scan_progress.completed.store(0, Ordering::SeqCst);
        self.scan_progress.total.store(0, Ordering::SeqCst);
        self.scan_progress.live_results.lock().clear();
        *self.scan_progress.warp_context.lock() = Some(self.build_warp_register_context(false));
        let prog = self.scan_progress.clone();
        let dest = self.scan_results.clone();
        let flag = self.scanning.clone();
        let seq = self.scan_run_seq.clone();
        let bg_dirty = self.bg_dirty.clone();
        *flag.lock() = true;

        self.rt.spawn(async move {
            let out = run_scan(req, prog).await;
            if seq.load(Ordering::SeqCst) == run_id {
                *dest.lock() = out;
                bg_dirty.store(true, Ordering::Relaxed);
                *flag.lock() = false;
            }
        });
    }

    fn trigger_batch_ping(&mut self, list: Arc<Mutex<Vec<ExitNode>>>, mode: ExitPingMode) {
        if *self.batch_pinging.lock() {
            return;
        }
        let snapshot = list.lock().clone();
        if snapshot.is_empty() {
            *self.sub_status.lock() = "Load Exit Nodes first before batch testing.".into();
            return;
        }

        *self.batch_pinging.lock() = true;
        self.batch_progress.cancelled.store(false, Ordering::SeqCst);
        *self.sub_status.lock() = match mode {
            ExitPingMode::DirectWithoutWarp => {
                format!("Batch testing {} nodes (Direct / No WARP)...", snapshot.len())
            }
            ExitPingMode::ViaWarp => {
                format!("Batch testing {} nodes (Via WARP)...", snapshot.len())
            }
        };

        let flag = self.batch_pinging.clone();
        let prog = self.batch_progress.clone();
        let status = self.sub_status.clone();
        let bg_dirty = self.bg_dirty.clone();
        let warp_ep = Some(self.config.endpoint.clone());
        let warp_active = self.engine.metrics.wintun_active.load(Ordering::Relaxed);
        let phys_if = self.engine.physical_if_index();

        self.rt.spawn(async move {
            let tested = batch_test_exit_nodes(
                snapshot,
                mode,
                warp_ep,
                warp_active,
                phys_if,
                2000,
                prog,
            )
            .await;
            let ok_count = tested
                .iter()
                .filter(|n| match mode {
                    ExitPingMode::DirectWithoutWarp => n.latency_ms.is_some(),
                    ExitPingMode::ViaWarp => n.warp_latency_ms.is_some(),
                })
                .count();
            *list.lock() = tested;
            *status.lock() = format!("Batch complete · {ok_count} reachable (sorted fastest first)");
            bg_dirty.store(true, Ordering::Relaxed);
            *flag.lock() = false;
        });
    }

    fn render_top_nav(&mut self, ctx: &egui::Context) {
        let pal = UiPalette::for_mode(self.config.dark_mode);
        egui::TopBottomPanel::top("wiresock_nav")
            .frame(
                egui::Frame::none()
                    .fill(pal.bg_header)
                    .inner_margin(egui::Margin::symmetric(20.0, 10.0))
                    .stroke(Stroke::new(1.0_f32, pal.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    crate::logo::paint_vortex_logo(ui, 26.0_f32);
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Vortex-RS")
                            .size(16.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.add_space(22.0);

                    nav_tab_btn(ui, &mut self.tab, ActiveTab::Connect, "Connect", pal);
                    nav_tab_btn(ui, &mut self.tab, ActiveTab::Scan, "Scan", pal);
                    nav_tab_btn(ui, &mut self.tab, ActiveTab::SplitTunnel, "Split Tunnel", pal);
                    nav_tab_btn(ui, &mut self.tab, ActiveTab::ExitNode, "Exit Node", pal);
                    nav_tab_btn(ui, &mut self.tab, ActiveTab::Config, "Config", pal);

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let theme_lbl = if self.config.dark_mode {
                            "Light"
                        } else {
                            "Dark"
                        };
                        let theme_btn = egui::Button::new(
                            RichText::new(theme_lbl).size(11.5).color(pal.text_muted),
                        )
                        .fill(pal.bg_recessed)
                        .stroke(Stroke::new(1.0_f32, pal.border))
                        .rounding(Rounding::same(6.0));
                        if ui.add(theme_btn).clicked() {
                            self.config.dark_mode = !self.config.dark_mode;
                            self.mark_dirty();
                        }

                        ui.add_space(10.0);
                        let proto_txt = if self.config.protocol.is_masque() {
                            format!(
                                "{} · {}",
                                self.config.connection_mode.short_label(),
                                self.config.protocol.label()
                            )
                        } else if self.config.protocol == PrimaryProtocol::AmneziaWG {
                            format!(
                                "{} · {}",
                                self.config.connection_mode.short_label(),
                                self.config.amnezia.version.short_label()
                            )
                        } else {
                            format!(
                                "{} · {}",
                                self.config.connection_mode.short_label(),
                                self.config.protocol.label()
                            )
                        };
                        ui.label(
                            RichText::new(proto_txt)
                                .monospace()
                                .size(11.5)
                                .color(pal.text_muted),
                        );
                        if !self.is_admin && self.config.connection_mode == ConnectionMode::FullTunnel {
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("Standard User (Local Proxy works without Admin)")
                                    .size(11.0)
                                    .color(pal.accent_amber),
                            );
                        }
                    });
                });
            });
    }

    /// AI Studio Preview-Matched 1-Click Connect Dashboard with Full User Freedom (On/Off & Switch)
    fn render_connect_tab(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let pal = UiPalette::for_mode(self.config.dark_mode);
        let status = self.engine.status.read().clone();
        let detail = self.engine.status_detail.read().clone();
        let is_connected = status == TunnelStatus::Connected;
        let is_connecting = status == TunnelStatus::Connecting;
        let is_running = self.engine.is_running();
        let ip_snap = self.engine.ips.read().clone();

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(6.0);

            // Hero Center Stage (Matches AI Studio Preview ConnectPanel.tsx)
            themed_card(ui, pal, 12.0, 22.0, |ui| {
                ui.vertical_centered(|ui| {
                    let time = ctx.input(|i| i.time) as f32;
                    let btn_size = Vec2::splat(176.0);
                    let (rect, response) = ui.allocate_exact_size(btn_size, egui::Sense::click());
                    let center = rect.center();
                    let painter = ui.painter();

                    let (accent, glow_rgb, disc_fill_idle) = if is_connected {
                        (
                            pal.accent_green_bright,
                            (16u8, 185u8, 129u8),
                            if self.config.dark_mode {
                                Color32::from_rgb(15, 30, 26) // #0F1E1A
                            } else {
                                Color32::from_rgb(236, 253, 245)
                            },
                        )
                    } else if is_connecting {
                        (
                            pal.accent_amber,
                            (245u8, 158u8, 11u8),
                            if self.config.dark_mode {
                                Color32::from_rgb(31, 26, 15) // #1F1A0F
                            } else {
                                Color32::from_rgb(255, 251, 235)
                            },
                        )
                    } else if matches!(status, TunnelStatus::Error(_)) {
                        (
                            pal.accent_red,
                            (239u8, 68u8, 68u8),
                            if self.config.dark_mode {
                                Color32::from_rgb(34, 18, 22)
                            } else {
                                Color32::from_rgb(254, 242, 242)
                            },
                        )
                    } else {
                        (
                            if response.hovered() {
                                pal.accent_blue
                            } else {
                                Color32::from_rgb(148, 163, 184)
                            },
                            (59u8, 130u8, 246u8),
                            if self.config.dark_mode {
                                Color32::from_rgb(21, 27, 39) // #151B27
                            } else {
                                Color32::from_rgb(255, 255, 255)
                            },
                        )
                    };

                    let pulse = if is_connecting {
                        (time * 4.2).sin() * 0.5 + 0.5
                    } else if is_connected {
                        (time * 1.7).sin() * 0.5 + 0.5
                    } else if response.hovered() {
                        0.55
                    } else {
                        0.15
                    };

                    // Soft radial aura layers
                    for layer in 1..=4 {
                        let radius = 64.0 + (layer as f32 * 6.5) + pulse * (layer as f32 * 2.0);
                        let alpha = ((30.0 / layer as f32) * (0.40 + pulse * 0.60)) as u8;
                        painter.circle_filled(
                            center,
                            radius,
                            Color32::from_rgba_unmultiplied(
                                glow_rgb.0, glow_rgb.1, glow_rgb.2, alpha,
                            ),
                        );
                    }

                    // Expanding subtle ping ring when connected (matches animate-ping in ConnectPanel.tsx)
                    if is_connected {
                        let ping_phase = (time * 0.65).fract();
                        let ping_r = 64.0 + ping_phase * 22.0;
                        let ping_alpha = ((1.0 - ping_phase) * 75.0) as u8;
                        painter.circle_stroke(
                            center,
                            ping_r,
                            Stroke::new(
                                1.5_f32,
                                Color32::from_rgba_unmultiplied(52, 211, 153, ping_alpha),
                            ),
                        );
                    }

                    // Spinning amber progress arc when connecting
                    if is_connecting {
                        let start_angle = time * 4.4;
                        let steps = 26;
                        let mut pts = Vec::with_capacity(steps);
                        for i in 0..steps {
                            let a = start_angle + (i as f32 / steps as f32) * 2.4;
                            pts.push(Pos2::new(
                                center.x + a.cos() * 72.0,
                                center.y + a.sin() * 72.0,
                            ));
                        }
                        painter.add(egui::Shape::line(pts, Stroke::new(2.5_f32, pal.accent_amber)));
                    }

                    let disc_stroke = if is_connected {
                        pal.accent_green_bright
                    } else if is_connecting {
                        pal.accent_amber
                    } else if matches!(status, TunnelStatus::Error(_)) {
                        pal.accent_red
                    } else if response.hovered() {
                        pal.accent_blue
                    } else if self.config.dark_mode {
                        Color32::from_rgb(43, 54, 76) // #2B364C
                    } else {
                        Color32::from_rgb(203, 213, 225)
                    };

                    painter.circle_filled(center, 64.0, disc_fill_idle);
                    painter.circle_stroke(center, 64.0, Stroke::new(2.0_f32, disc_stroke));

                    // Clean Power Glyph shifted slightly up to make room for label inside disc (matches ConnectPanel.tsx)
                    let glyph_center = Pos2::new(center.x, center.y - 10.0);
                    let icon_r = 15.0;
                    let mut arc_pts = Vec::with_capacity(28);
                    for i in 0..=27 {
                        let a = -std::f32::consts::FRAC_PI_2
                            + 0.55
                            + (i as f32 / 27.0) * (std::f32::consts::TAU - 1.1);
                        arc_pts.push(Pos2::new(
                            glyph_center.x + a.cos() * icon_r,
                            glyph_center.y + a.sin() * icon_r,
                        ));
                    }
                    painter.add(egui::Shape::line(arc_pts, Stroke::new(2.6_f32, accent)));
                    painter.line_segment(
                        [
                            Pos2::new(glyph_center.x, glyph_center.y - 18.0),
                            Pos2::new(glyph_center.x, glyph_center.y - 2.0),
                        ],
                        Stroke::new(2.6_f32, accent),
                    );

                    // Action label inside the 128px circle ("Connect" / "Connecting" / "Disconnect")
                    let disc_label = if is_connected {
                        "DISCONNECT"
                    } else if is_connecting {
                        "CONNECTING"
                    } else {
                        "CONNECT"
                    };
                    painter.text(
                        Pos2::new(center.x, center.y + 24.0),
                        egui::Align2::CENTER_CENTER,
                        disc_label,
                        egui::FontId::proportional(11.0),
                        accent,
                    );

                    if response.clicked() {
                        if is_running {
                            self.engine.disconnect();
                        } else {
                            self.start_connection();
                        }
                    }

                    ui.add_space(6.0);
                    let status_label = match &status {
                        TunnelStatus::Disconnected => format!(
                            "Ready · {} · {}",
                            self.config.connection_mode.label(),
                            if self.config.protocol == PrimaryProtocol::AmneziaWG {
                                self.config.amnezia.version.short_label()
                            } else {
                                self.config.protocol.label()
                            }
                        ),
                        TunnelStatus::Connecting => {
                            if detail.is_empty() {
                                "Verifying handshake & real data flow...".to_string()
                            } else {
                                detail.clone()
                            }
                        }
                        TunnelStatus::Connected => {
                            let proto_disp = if self.config.protocol == PrimaryProtocol::AmneziaWG {
                                self.config.amnezia.version.short_label().to_string()
                            } else {
                                self.config.protocol.label().to_string()
                            };
                            format!(
                                "Connected (Verified) · {} · {:02}:{:02}",
                                proto_disp,
                                self.engine.uptime_secs() / 60,
                                self.engine.uptime_secs() % 60
                            )
                        }
                        TunnelStatus::Error(e) => format!("Error: {e}"),
                    };
                    ui.label(
                        RichText::new(status_label)
                            .size(14.5)
                            .strong()
                            .color(if matches!(status, TunnelStatus::Error(_)) {
                                pal.accent_red
                            } else if is_connected {
                                pal.accent_green_bright
                            } else if is_connecting {
                                pal.accent_amber
                            } else {
                                pal.text_primary
                            }),
                    );

                    ui.add_space(2.0);
                    if is_connected && !ip_snap.transport_mode.is_empty() {
                        ui.label(
                            RichText::new(&ip_snap.transport_mode)
                                .monospace()
                                .size(11.5)
                                .color(pal.text_muted),
                        );
                    } else if matches!(status, TunnelStatus::Error(_))
                        && self.config.connection_mode != ConnectionMode::LocalProxyOnly
                    {
                        ui.add_space(6.0);
                        let fb_btn = egui::Button::new(
                            RichText::new("Switch to Local Proxy Only (127.0.0.1:10808 · No Driver)")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(pal.accent_blue)
                        .stroke(Stroke::new(1.0_f32, pal.accent_blue))
                        .rounding(Rounding::same(6.0));
                        if ui.add(fb_btn).clicked() {
                            self.config.connection_mode = ConnectionMode::LocalProxyOnly;
                            self.config.local_proxy_enabled = true;
                            self.mark_dirty();
                            self.start_connection();
                        }
                    } else if !is_connecting {
                        ui.label(
                            RichText::new(
                                "Real end-to-end verification (Zero Fake Connect) · Portable static build · Auto-saved",
                            )
                            .size(11.0)
                            .color(pal.text_muted),
                        );
                    }

                    if self.split_changed_while_connected && is_running {
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Mode or settings changed while connected:")
                                    .size(11.5)
                                    .color(pal.accent_amber),
                            );
                            let apply_btn = egui::Button::new(
                                RichText::new("Apply & Reconnect")
                                    .size(11.5)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(pal.accent_green)
                            .stroke(Stroke::new(1.0_f32, pal.accent_green))
                            .rounding(Rounding::same(6.0));
                            if ui.add(apply_btn).clicked() {
                                self.start_connection();
                            }
                        });
                    }
                });
            });

            ui.add_space(12.0);

            // 3 Transparent IP Readout Cards (Matches ConnectPanel.tsx)
            let entry_display = ip_snap
                .entry_ip
                .unwrap_or_else(|| self.config.endpoint.clone());
            let direct_display = ip_snap
                .direct_without_exit_ip
                .unwrap_or_else(|| "—".into());
            let exit_display = ip_snap.exit_outbound_ip.unwrap_or_else(|| {
                if self.chain.enabled {
                    self.chain
                        .selected_node
                        .as_ref()
                        .map(|n| {
                            n.resolved_ip
                                .clone()
                                .unwrap_or_else(|| format!("{} ({})", n.host, n.protocol))
                        })
                        .unwrap_or_else(|| "Select Exit Node".into())
                } else {
                    "—".into()
                }
            });
            let exit_sub = if let Some(ref loc) = ip_snap.exit_location {
                loc.clone()
            } else if self.chain.enabled {
                self.chain
                    .selected_node
                    .as_ref()
                    .map(|n| format!("Chained: {}", n.name))
                    .unwrap_or_else(|| "Chained Exit Enabled".into())
            } else if self.config.connection_mode.uses_wintun() {
                "Direct Wintun Egress".into()
            } else {
                "Verified Userspace Proxy Egress".into()
            };

            ui.columns(3, |cols| {
                metric_card_themed(
                    &mut cols[0],
                    pal,
                    "ENTRY / INBOUND IP",
                    &entry_display,
                    "Primary Tunnel Endpoint",
                    pal.text_primary,
                );
                metric_card_themed(
                    &mut cols[1],
                    pal,
                    "WITHOUT EXIT NODE IP",
                    &direct_display,
                    "Direct / WARP Egress",
                    pal.text_primary,
                );
                metric_card_themed(
                    &mut cols[2],
                    pal,
                    "EXIT / OUTBOUND IP",
                    &exit_display,
                    &exit_sub,
                    if is_connected {
                        pal.accent_green_bright
                    } else {
                        pal.text_primary
                    },
                );
            });

            ui.add_space(12.0);

            // 5-Column Live Telemetry Card (Matches ConnectPanel.tsx)
            let tx_total = self.engine.metrics.tx_bytes.load(Ordering::Relaxed);
            let rx_total = self.engine.metrics.rx_bytes.load(Ordering::Relaxed);
            let tx_spd = self.engine.metrics.tx_bps.load(Ordering::Relaxed);
            let rx_spd = self.engine.metrics.rx_bps.load(Ordering::Relaxed);
            let hs = self.engine.metrics.handshake_count.load(Ordering::Relaxed);
            let flows = self.engine.metrics.active_flows.load(Ordering::Relaxed);
            let wintun_on = self.engine.metrics.wintun_active.load(Ordering::Relaxed);
            let windivert_on = self.engine.metrics.windivert_active.load(Ordering::Relaxed);
            let proxy_on = self.engine.metrics.system_proxy_active.load(Ordering::Relaxed);
            let relay_p = self.engine.metrics.bound_relay_port.load(Ordering::Relaxed);

            themed_card(ui, pal, 10.0, 14.0, |ui| {
                ui.columns(5, |cols| {
                    stat_cell_themed(
                        &mut cols[0],
                        pal,
                        "UPLOAD (TX)",
                        &format!("{} ({}/s)", format_bytes(tx_total), format_bytes(tx_spd)),
                    );
                    stat_cell_themed(
                        &mut cols[1],
                        pal,
                        "DOWNLOAD (RX)",
                        &format!("{} ({}/s)", format_bytes(rx_total), format_bytes(rx_spd)),
                    );
                    stat_cell_themed(&mut cols[2], pal, "HANDSHAKES", &hs.to_string());
                    stat_cell_themed(&mut cols[3], pal, "ACTIVE FLOWS", &flows.to_string());
                    let plane_str = if wintun_on && proxy_on {
                        format!("Wintun + Sys:{relay_p}")
                    } else if wintun_on && relay_p > 0 {
                        format!("Wintun + :{relay_p}")
                    } else if wintun_on {
                        "Wintun NIC".into()
                    } else if windivert_on && relay_p > 0 {
                        format!("WinDivert + :{relay_p}")
                    } else if windivert_on {
                        "WinDivert Split".into()
                    } else if relay_p > 0 {
                        format!("No-NIC :{relay_p}")
                    } else {
                        "Idle".into()
                    };
                    stat_cell_themed(&mut cols[4], pal, "DATA PLANE", &plane_str);
                });
            });

            ui.add_space(12.0);

            // Full-Freedom Controls Card (Recessed Segmented Bars + Independent On/Off Toggles)
            themed_card(ui, pal, 10.0, 16.0, |ui| {
                // Row 1: Connection Mode Segmented Control (Full Tunnel | Split Tunnel No-NIC | Local Proxy Only)
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Connection Mode")
                            .size(12.0)
                            .strong()
                            .color(pal.text_muted),
                    );
                    ui.add_space(6.0);
                    segmented_bar(ui, pal, |ui| {
                        for mode in ConnectionMode::ALL {
                            let active = self.config.connection_mode == mode;
                            if seg_btn(ui, pal, active, mode.label()).clicked() && !active {
                                self.config.connection_mode = mode;
                                if mode == ConnectionMode::SplitTunnel {
                                    self.config.split_enabled = true;
                                    self.config.split.app_mode = SplitAppMode::AllowedOnly;
                                    self.config.local_proxy_enabled = true;
                                } else if mode == ConnectionMode::LocalProxyOnly {
                                    self.config.local_proxy_enabled = true;
                                }
                                self.mark_split_dirty();
                            }
                        }
                    });
                });

                ui.add_space(8.0);

                // Row 2: Protocol Segmented Switcher (Matches ConnectPanel.tsx)
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Protocol")
                            .size(12.0)
                            .strong()
                            .color(pal.text_muted),
                    );
                    ui.add_space(6.0);
                    segmented_bar(ui, pal, |ui| {
                        for proto in [
                            PrimaryProtocol::AmneziaWG,
                            PrimaryProtocol::WireGuard,
                            PrimaryProtocol::MasqueH2,
                            PrimaryProtocol::MasqueH3,
                        ] {
                            let active = self.config.protocol == proto;
                            if seg_btn(ui, pal, active, proto.label()).clicked() && !active {
                                self.config.protocol = proto;
                                self.mark_split_dirty();
                            }
                        }
                    });

                    if self.config.protocol == PrimaryProtocol::AmneziaWG {
                        ui.add_space(10.0);
                        ui.label(RichText::new("Version").size(12.0).color(pal.text_muted));
                        let is_warp = self.config.is_cloudflare_warp_peer();
                        segmented_bar(ui, pal, |ui| {
                            for ver in AmneziaVersion::ALL {
                                let active = self.config.amnezia.version == ver;
                                if seg_btn(ui, pal, active, ver.version_tag()).clicked() && !active
                                {
                                    self.config.amnezia.apply_version_preset(ver, is_warp);
                                    self.mark_split_dirty();
                                }
                            }
                        });
                    }
                });

                ui.add_space(10.0);

                // Row 3: Independent On/Off Feature Switches (Exit Node, Split Tunnel, Local Proxy, Auto-Fallback)
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(&mut self.chain.enabled, "Chain Exit Node")
                        .changed()
                    {
                        self.mark_split_dirty();
                    }
                    if let Some(ref node) = self.chain.selected_node {
                        let tag = match &node.location {
                            Some(loc) => format!("{} ({loc})", node.name),
                            None => node.name.clone(),
                        };
                        ui.label(
                            RichText::new(tag)
                                .size(11.5)
                                .color(if self.chain.enabled {
                                    pal.accent_green_bright
                                } else {
                                    pal.text_muted
                                }),
                        );
                    }
                    if ui.small_button("Choose Exit").clicked() {
                        self.tab = ActiveTab::ExitNode;
                    }

                    ui.separator();

                    if ui
                        .checkbox(&mut self.config.split_enabled, "Split Tunnel")
                        .changed()
                    {
                        self.apply_live_split_rules();
                    }
                    if ui.small_button("Configure Rules").clicked() {
                        self.tab = ActiveTab::SplitTunnel;
                    }

                    ui.separator();

                    if ui
                        .checkbox(
                            &mut self.config.auto_fallback_local_proxy,
                            "Auto-Fallback to Local Proxy",
                        )
                        .changed()
                    {
                        self.mark_dirty();
                    }
                });

                ui.add_space(8.0);

                // Row 4: Local Proxy (127.0.0.1:10808) + Copy
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(
                            &mut self.config.local_proxy_enabled,
                            "Local Proxy (SOCKS5 + HTTP)",
                        )
                        .changed()
                    {
                        self.mark_split_dirty();
                    }
                    ui.label(
                        RichText::new("127.0.0.1:")
                            .monospace()
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                    if ui
                        .add(
                            egui::DragValue::new(&mut self.config.local_proxy_port)
                                .range(1..=65535),
                        )
                        .changed()
                    {
                        self.chain.local_socks_port = self.config.local_proxy_port;
                        self.mark_split_dirty();
                    }
                    let active_port = if relay_p > 0 {
                        relay_p
                    } else {
                        self.config.local_proxy_port
                    };
                    let addr_str = format!("127.0.0.1:{active_port}");
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(addr_str.clone());
                    }
                    let status_note = if is_connected && relay_p > 0 {
                        format!("Active on {addr_str} (SOCKS5 + HTTP)")
                    } else if self.config.local_proxy_enabled
                        || !self.config.connection_mode.uses_wintun()
                    {
                        format!("Ready on {addr_str}")
                    } else {
                        "Off".into()
                    };
                    ui.label(
                        RichText::new(status_note)
                            .monospace()
                            .size(11.0)
                            .color(if is_connected && relay_p > 0 {
                                pal.accent_green_bright
                            } else {
                                pal.text_muted
                            }),
                    );
                });

                ui.add_space(10.0);

                // Row 5: 1-Click WARP Key Registration (Matches ConnectPanel.tsx Emerald Action Row)
                ui.horizontal_wrapped(|ui| {
                    let busy = *self.warp_busy.lock();
                    let label = if busy {
                        "Getting WARP Key (Auto-Bypass)..."
                    } else if self.config.private_key.is_empty() {
                        "1-Click Get WARP Key (No VPN)"
                    } else {
                        "Regenerate WARP Key"
                    };
                    let btn = if self.config.private_key.is_empty() && !busy {
                        egui::Button::new(RichText::new(label).strong().color(Color32::WHITE))
                            .fill(pal.accent_green)
                            .stroke(Stroke::new(1.0_f32, pal.accent_green))
                            .rounding(Rounding::same(6.0))
                    } else {
                        egui::Button::new(label)
                    };
                    if ui.add_enabled(!busy, btn).clicked() {
                        self.trigger_warp_keygen();
                    }

                    if !self.config.private_key.is_empty() {
                        let preview = if self.config.private_key.len() > 14 {
                            format!("{}...", &self.config.private_key[..14])
                        } else {
                            self.config.private_key.clone()
                        };
                        ui.label(
                            RichText::new(format!("Key: {preview}"))
                                .monospace()
                                .size(11.5)
                                .color(pal.accent_green_bright),
                        );
                    }

                    let status_text = if busy {
                        let live = self.warp_live_status.lock().clone();
                        if live.is_empty() {
                            self.warp_status_msg.clone()
                        } else {
                            live
                        }
                    } else {
                        self.warp_status_msg.clone()
                    };
                    if !status_text.is_empty() {
                        ui.label(
                            RichText::new(status_text).size(11.5).color(if busy {
                                pal.accent_amber
                            } else if self.warp_status_msg.starts_with("WARP Error:") {
                                pal.accent_red
                            } else {
                                pal.text_muted
                            }),
                        );
                    }
                });

                if self.config.protocol.is_masque() {
                    ui.add_space(6.0);
                    egui::CollapsingHeader::new(
                        RichText::new("Advanced (PattN MASQUE Settings)")
                            .size(12.0)
                            .color(pal.text_muted),
                    )
                    .default_open(false)
                    .show(ui, |ui| {
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("PattN Opener").color(pal.text_muted).size(12.0));
                            egui::ComboBox::from_id_salt("pattn_opener_combo")
                                .selected_text(self.config.masque.opener.label())
                                .show_ui(ui, |ui| {
                                    for opt in [
                                        MasqueOpener::Auto,
                                        MasqueOpener::Stun,
                                        MasqueOpener::QuicV2,
                                        MasqueOpener::DnsPrime,
                                        MasqueOpener::TlsFragment,
                                        MasqueOpener::Off,
                                    ] {
                                        if ui
                                            .selectable_value(
                                                &mut self.config.masque.opener,
                                                opt,
                                                opt.label(),
                                            )
                                            .changed()
                                        {
                                            self.mark_dirty();
                                        }
                                    }
                                });
                            ui.label(RichText::new("SNI").color(pal.text_muted).size(12.0));
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.config.masque.sni)
                                        .desired_width(210.0)
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                            ui.label(RichText::new("STUN").color(pal.text_muted).size(12.0));
                            if ui
                                .add(
                                    egui::TextEdit::singleline(
                                        &mut self.config.masque.stun_server,
                                    )
                                    .desired_width(165.0)
                                    .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                        });
                    });
                }
            });
        });
    }

    /// Minimalist Protocol-First Scanner (AmneziaWG · WireGuard · MASQUE H2 · MASQUE H3) + 1-Click Auto-Connect
    fn render_scan_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            card_frame(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Fast Server Finder")
                            .size(14.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(8.0);
                    let mode_hint = match self.scan_mode {
                        ScanMode::VortexFullMatrix => {
                            "VorteX v4.0 Matrix: tests WG + Amnezia 1/1.5/2/3.1 + MASQUE H3/H2 with STUN Opener & picks the best"
                        }
                        ScanMode::AmneziaEndpointScan => {
                            "VorteX AWG Engine: tests Amnezia 1 / 1.5 / 2 / 3.1 with STUN Opener + TLS/QUIC/DNS CPS decoys"
                        }
                        ScanMode::WireGuardEndpoint => {
                            "Tests real WireGuard Noise_IK handshakes with RFC 5389 STUN Opener hole-punching"
                        }
                        ScanMode::MasqueH2Connect => {
                            "Tests TLS 1.3 + HTTP/2 ALPN h2 MASQUE endpoints & SNIs"
                        }
                        ScanMode::MasqueH3Quic => {
                            "Tests GREASE QUIC HTTP/3 MASQUE UDP endpoints with RFC 5389 STUN Opener"
                        }
                        ScanMode::MasqueOpenerProbe => {
                            "Benchmarks STUN / QUIC-v2 / DNS-Prime / TLS-Fragment openers"
                        }
                        ScanMode::MasqueEndpointMatrix => {
                            "Sweeps 44 curated MASQUE endpoints against top Cloudflare SNIs"
                        }
                        ScanMode::SniDeepScan => {
                            "Deep-scans clean SNI hostnames (DNS poisoning filter + TLS 1.3 + ALPN h2 + QUIC)"
                        }
                        ScanMode::TlsSniCleanIp => {
                            "Finds clean Cloudflare Edge IP + SNI pairs for MASQUE H2"
                        }
                        ScanMode::PortSweep => {
                            "Sweeps open UDP/TCP ports on clean endpoints"
                        }
                    };
                    ui.label(RichText::new(mode_hint).size(11.5).color(TEXT_MUTED));
                });

                ui.add_space(10.0);

                // Clean Protocol-First Selector (VorteX Engine)
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Protocol:").color(TEXT_MUTED).size(12.0));

                    let is_awg = self.scan_mode == ScanMode::AmneziaEndpointScan;
                    if ui.selectable_label(is_awg, "AmneziaWG").clicked() {
                        self.scan_mode = ScanMode::AmneziaEndpointScan;
                        self.scan_target_proto = ScanTargetProtocol::AmneziaWG;
                        self.cidr_input = DEFAULT_WARP_CIDRS.join("\n");
                        self.port_input = CANONICAL_WG_WARP_PORTS
                            .iter()
                            .take(24)
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        self.mark_dirty();
                    }

                    let is_vortex = self.scan_mode == ScanMode::VortexFullMatrix;
                    if ui
                        .selectable_label(is_vortex, "VorteX All (AWG+WG+H3+H2)")
                        .clicked()
                    {
                        self.scan_mode = ScanMode::VortexFullMatrix;
                        self.scan_target_proto = ScanTargetProtocol::AmneziaWG;
                        self.cidr_input = DEFAULT_WARP_CIDRS.join("\n");
                        self.port_input = CANONICAL_WG_WARP_PORTS
                            .iter()
                            .take(24)
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        self.mark_dirty();
                    }

                    let is_wg = self.scan_mode == ScanMode::WireGuardEndpoint;
                    if ui.selectable_label(is_wg, "WireGuard").clicked() {
                        self.scan_mode = ScanMode::WireGuardEndpoint;
                        self.scan_target_proto = ScanTargetProtocol::WireGuard;
                        self.cidr_input = DEFAULT_WARP_CIDRS.join("\n");
                        self.port_input = CANONICAL_WG_WARP_PORTS
                            .iter()
                            .take(24)
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        self.mark_dirty();
                    }

                    let is_h2 = self.scan_mode == ScanMode::MasqueH2Connect;
                    if ui.selectable_label(is_h2, "MASQUE H2").clicked() {
                        self.scan_mode = ScanMode::MasqueH2Connect;
                        self.scan_target_proto = ScanTargetProtocol::Masque;
                        self.cidr_input = CLOUDFLARE_EDGE_CIDRS.join("\n");
                        self.port_input = "443, 8443, 2053, 2083, 2087, 2096".into();
                        self.sni_input = CLOUDFLARE_MASQUE_SNIS.join(", ");
                        self.mark_dirty();
                    }

                    let is_h3 = self.scan_mode == ScanMode::MasqueH3Quic;
                    if ui.selectable_label(is_h3, "MASQUE H3").clicked() {
                        self.scan_mode = ScanMode::MasqueH3Quic;
                        self.scan_target_proto = ScanTargetProtocol::Masque;
                        self.cidr_input = DEFAULT_WARP_CIDRS.join("\n");
                        self.port_input =
                            "443, 8443, 2053, 2083, 2087, 2096, 500, 1701, 4500, 2408, 9443".into();
                        self.sni_input = CLOUDFLARE_MASQUE_SNIS.join(", ");
                        self.mark_dirty();
                    }
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if self.scan_mode == ScanMode::AmneziaEndpointScan {
                        ui.label(
                            RichText::new("Amnezia Versions:")
                                .color(TEXT_MUTED)
                                .size(12.0),
                        );
                        if ui
                            .selectable_label(
                                self.scan_amnezia_version.is_none(),
                                "All (1 / 1.5 / 2 / 3.1)",
                            )
                            .clicked()
                        {
                            self.scan_amnezia_version = None;
                            self.mark_dirty();
                        }
                        for ver in AmneziaVersion::ALL {
                            let sel = self.scan_amnezia_version == Some(ver);
                            if ui
                                .selectable_label(sel, format!("v{}", ver.version_tag()))
                                .clicked()
                            {
                                self.scan_amnezia_version = Some(ver);
                                self.mark_dirty();
                            }
                        }
                        ui.separator();
                    }

                    ui.label(RichText::new("STUN Opener:").color(TEXT_MUTED).size(12.0));
                    let stun_is_off = self.scan_stun_opener.trim().is_empty()
                        || self.scan_stun_opener.trim().eq_ignore_ascii_case("off");
                    if ui
                        .selectable_label(
                            self.scan_stun_opener.trim() == DEFAULT_STUN_SERVER,
                            "CF 162.159",
                        )
                        .clicked()
                    {
                        self.scan_stun_opener = DEFAULT_STUN_SERVER.to_string();
                        self.mark_dirty();
                    }
                    if ui
                        .selectable_label(
                            self.scan_stun_opener.trim() == STUN_OPENER_SERVERS[1],
                            "stun.cloudflare",
                        )
                        .clicked()
                    {
                        self.scan_stun_opener = STUN_OPENER_SERVERS[1].to_string();
                        self.mark_dirty();
                    }
                    if ui
                        .selectable_label(
                            self.scan_stun_opener.trim() == STUN_OPENER_SERVERS[2],
                            "CF 188.114",
                        )
                        .clicked()
                    {
                        self.scan_stun_opener = STUN_OPENER_SERVERS[2].to_string();
                        self.mark_dirty();
                    }
                    if ui.selectable_label(stun_is_off, "Off").clicked() {
                        self.scan_stun_opener = "off".to_string();
                        self.mark_dirty();
                    }
                });

                ui.add_space(10.0);

                let is_scanning = *self.scanning.lock();
                let active_label = match self.scan_mode {
                    ScanMode::VortexFullMatrix => "VorteX All (AWG+WG+H3+H2)",
                    ScanMode::AmneziaEndpointScan => match self.scan_amnezia_version {
                        Some(v) => v.short_label(),
                        None => "Amnezia 1/1.5/2/3.1",
                    },
                    ScanMode::WireGuardEndpoint => "WireGuard",
                    ScanMode::MasqueH2Connect => "MASQUE H2",
                    ScanMode::MasqueH3Quic => "MASQUE H3",
                    ScanMode::MasqueOpenerProbe => "MASQUE Opener",
                    ScanMode::MasqueEndpointMatrix => "MASQUE Matrix",
                    ScanMode::SniDeepScan => "Best SNI",
                    ScanMode::TlsSniCleanIp => "Clean IP + SNI",
                    ScanMode::PortSweep => "Port Sweep",
                };

                ui.horizontal_wrapped(|ui| {
                    if !is_scanning {
                        let primary_btn = egui::Button::new(
                            RichText::new(format!("1-Click Scan & Auto-Connect ({active_label})"))
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(ACCENT_GREEN)
                        .stroke(Stroke::new(1.0_f32, ACCENT_GREEN))
                        .rounding(Rounding::same(7.0));
                        if ui.add(primary_btn).clicked() {
                            self.launch_scan(true);
                        }

                        if ui.button("Scan Only").clicked() {
                            self.launch_scan(false);
                        }
                    } else {
                        let stop_btn = egui::Button::new(
                            RichText::new("Stop Scan").strong().color(Color32::WHITE),
                        )
                        .fill(ACCENT_RED)
                        .stroke(Stroke::new(1.0_f32, ACCENT_RED))
                        .rounding(Rounding::same(7.0));
                        if ui.add(stop_btn).clicked() {
                            self.auto_connect_pending.store(false, Ordering::SeqCst);
                            self.scan_run_seq.fetch_add(1, Ordering::SeqCst);
                            self.scan_progress.cancel();
                            let partial = self.scan_progress.live_results.lock().clone();
                            if !partial.is_empty() {
                                *self.scan_results.lock() = partial;
                            }
                            *self.scanning.lock() = false;
                            self.mark_dirty();
                        }
                    }

                    let done = self.scan_progress.completed.load(Ordering::Relaxed);
                    let total = self.scan_progress.total.load(Ordering::Relaxed);
                    let hint = self.scan_progress.status_hint.lock().clone();
                    if is_scanning {
                        if total > 0 {
                            let pct = ((done as f32 / total as f32) * 100.0).min(100.0);
                            ui.label(
                                RichText::new(format!("Scanning {done}/{total} ({pct:.0}%)"))
                                    .monospace()
                                    .color(ACCENT_AMBER),
                            );
                        }
                        if !hint.is_empty() {
                            ui.label(RichText::new(hint).size(11.5).color(TEXT_MUTED));
                        }
                    } else if total > 0 || !hint.is_empty() {
                        let healthy_cnt = self.scan_results.lock().len();
                        ui.label(
                            RichText::new(format!("Found {healthy_cnt} working endpoints"))
                                .monospace()
                                .color(if healthy_cnt > 0 {
                                    Color32::from_rgb(52, 211, 153)
                                } else {
                                    ACCENT_AMBER
                                }),
                        );
                        if !hint.is_empty() {
                            ui.label(RichText::new(hint).size(11.0).color(TEXT_MUTED));
                        }
                    }
                });

                ui.add_space(8.0);

                // Collapsible Advanced Modes & Repositories (keeps Scan tab ultra-clean)
                egui::CollapsingHeader::new(
                    RichText::new("Advanced Scan Modes & Repositories")
                        .size(12.0)
                        .color(TEXT_MUTED),
                )
                .default_open(false)
                .show(ui, |ui| {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Extra Modes:").size(11.5).color(TEXT_MUTED));
                        if ui
                            .selectable_value(
                                &mut self.scan_mode,
                                ScanMode::MasqueOpenerProbe,
                                "MASQUE Opener",
                            )
                            .clicked()
                        {
                            self.scan_target_proto = ScanTargetProtocol::Masque;
                            self.port_input = "443".into();
                            self.sni_input = CLOUDFLARE_MASQUE_SNIS.join(", ");
                            self.mark_dirty();
                        }
                        if ui
                            .selectable_value(
                                &mut self.scan_mode,
                                ScanMode::MasqueEndpointMatrix,
                                format!("MASQUE Matrix ({})", CURATED_MASQUE_ENDPOINTS.len()),
                            )
                            .clicked()
                        {
                            self.scan_target_proto = ScanTargetProtocol::Masque;
                            self.cidr_input = CURATED_MASQUE_ENDPOINTS.join("\n");
                            self.port_input = "443, 8443, 2053, 2083, 2408".into();
                            self.sni_input = CLOUDFLARE_MASQUE_SNIS.join(", ");
                            self.mark_dirty();
                        }
                        if ui
                            .selectable_value(
                                &mut self.scan_mode,
                                ScanMode::SniDeepScan,
                                format!("Best SNI ({})", DEFAULT_SNI_LIST.len()),
                            )
                            .clicked()
                        {
                            self.scan_target_proto = ScanTargetProtocol::Masque;
                            self.port_input = "443".into();
                            self.sni_input = DEFAULT_SNI_LIST.join(", ");
                            self.mark_dirty();
                        }
                        if ui
                            .selectable_value(
                                &mut self.scan_mode,
                                ScanMode::TlsSniCleanIp,
                                "Clean IP + SNI",
                            )
                            .clicked()
                        {
                            self.scan_target_proto = ScanTargetProtocol::Masque;
                            self.cidr_input = CLOUDFLARE_EDGE_CIDRS.join("\n");
                            self.port_input = "443, 8443, 2053, 2083".into();
                            self.mark_dirty();
                        }
                        if ui
                            .selectable_value(
                                &mut self.scan_mode,
                                ScanMode::PortSweep,
                                "Port Sweep",
                            )
                            .clicked()
                        {
                            self.scan_target_proto = ScanTargetProtocol::AmneziaWG;
                            self.port_input = DEFAULT_WG_PORTS
                                .iter()
                                .take(28)
                                .map(|p| p.to_string())
                                .collect::<Vec<_>>()
                                .join(", ");
                            self.mark_dirty();
                        }
                    });

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Samples:").size(12.0).color(TEXT_MUTED));
                        if ui
                            .add(egui::DragValue::new(&mut self.max_samples).range(8..=512))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.label(RichText::new("Threads:").size(12.0).color(TEXT_MUTED));
                        if ui
                            .add(egui::DragValue::new(&mut self.concurrency).range(4..=64))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.separator();
                        ui.label(
                            RichText::new(format!(
                                "VorteX Pool: {} Seeds · {} WARP CIDRs · {} Edge CIDRs · {} SNIs",
                                VORTEX_SEED_ENDPOINTS.len(),
                                DEFAULT_WARP_CIDRS.len(),
                                CLOUDFLARE_EDGE_CIDRS.len(),
                                DEFAULT_SNI_LIST.len(),
                            ))
                            .size(11.0)
                            .color(TEXT_MUTED),
                        );
                    });

                    ui.add_space(6.0);
                    if matches!(
                        self.scan_mode,
                        ScanMode::SniDeepScan | ScanMode::MasqueOpenerProbe
                    ) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new("Target Clean IP (optional):")
                                    .size(12.0)
                                    .color(TEXT_MUTED),
                            );
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.sni_fixed_ip_input)
                                        .desired_width(140.0)
                                        .hint_text("162.159.192.1")
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                            ui.label(RichText::new("Port:").size(12.0).color(TEXT_MUTED));
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.port_input)
                                        .desired_width(70.0)
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                            if ui
                                .small_button(format!(
                                    "CF MASQUE ({})",
                                    CLOUDFLARE_MASQUE_SNIS.len()
                                ))
                                .clicked()
                            {
                                self.sni_input = CLOUDFLARE_MASQUE_SNIS.join(", ");
                                self.mark_dirty();
                            }
                            if ui
                                .small_button(format!("All {} SNIs", DEFAULT_SNI_LIST.len()))
                                .clicked()
                            {
                                self.sni_input = DEFAULT_SNI_LIST.join(", ");
                                self.mark_dirty();
                            }
                        });
                        ui.add_space(4.0);
                        if ui
                            .add(
                                egui::TextEdit::multiline(&mut self.sni_input)
                                    .desired_rows(3)
                                    .desired_width(f32::INFINITY)
                                    .font(egui::TextStyle::Monospace),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                    } else {
                        ui.columns(2, |cols| {
                            cols[0].horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("CIDR Ranges / Endpoints")
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                                if ui
                                    .small_button(format!("WARP ({})", DEFAULT_WARP_CIDRS.len()))
                                    .clicked()
                                {
                                    self.cidr_input = DEFAULT_WARP_CIDRS.join("\n");
                                    self.mark_dirty();
                                }
                                if ui
                                    .small_button(format!(
                                        "CF Edge ({})",
                                        CLOUDFLARE_EDGE_CIDRS.len()
                                    ))
                                    .clicked()
                                {
                                    self.cidr_input = CLOUDFLARE_EDGE_CIDRS.join("\n");
                                    self.mark_dirty();
                                }
                                if ui
                                    .small_button(format!(
                                        "Curated ({})",
                                        CURATED_MASQUE_ENDPOINTS.len()
                                    ))
                                    .clicked()
                                {
                                    self.cidr_input = CURATED_MASQUE_ENDPOINTS.join("\n");
                                    self.mark_dirty();
                                }
                            });
                            if cols[0]
                                .add(
                                    egui::TextEdit::multiline(&mut self.cidr_input)
                                        .desired_rows(4)
                                        .desired_width(f32::INFINITY)
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }

                            cols[1].horizontal_wrapped(|ui| {
                                ui.label(RichText::new("Ports").size(11.5).color(TEXT_MUTED));
                                if ui
                                    .small_button(format!("WG ({})", DEFAULT_WG_PORTS.len()))
                                    .clicked()
                                {
                                    self.port_input = DEFAULT_WG_PORTS
                                        .iter()
                                        .map(|p| p.to_string())
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    self.mark_dirty();
                                }
                                if ui
                                    .small_button(format!("H2 ({})", DEFAULT_TLS_PORTS.len()))
                                    .clicked()
                                {
                                    self.port_input = DEFAULT_TLS_PORTS
                                        .iter()
                                        .map(|p| p.to_string())
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    self.mark_dirty();
                                }
                                if ui
                                    .small_button(format!(
                                        "H3 ({})",
                                        DEFAULT_MASQUE_UDP_PORTS.len()
                                    ))
                                    .clicked()
                                {
                                    self.port_input = DEFAULT_MASQUE_UDP_PORTS
                                        .iter()
                                        .map(|p| p.to_string())
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    self.mark_dirty();
                                }
                            });
                            if cols[1]
                                .add(
                                    egui::TextEdit::singleline(&mut self.port_input)
                                        .desired_width(f32::INFINITY)
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }

                            cols[1].add_space(4.0);
                            cols[1].horizontal_wrapped(|ui| {
                                ui.label(RichText::new("SNI List").size(11.5).color(TEXT_MUTED));
                                if ui
                                    .small_button(format!(
                                        "CF ({})",
                                        CLOUDFLARE_MASQUE_SNIS.len()
                                    ))
                                    .clicked()
                                {
                                    self.sni_input = CLOUDFLARE_MASQUE_SNIS.join(", ");
                                    self.mark_dirty();
                                }
                                if ui
                                    .small_button(format!(
                                        "Iran CF ({})",
                                        IRAN_CF_TESTED_SNIS.len()
                                    ))
                                    .clicked()
                                {
                                    self.sni_input = IRAN_CF_TESTED_SNIS.join(", ");
                                    self.mark_dirty();
                                }
                                if ui
                                    .small_button(format!(
                                        "Iran WL ({})",
                                        IRAN_WHITELIST_SNIS.len()
                                    ))
                                    .clicked()
                                {
                                    self.sni_input = IRAN_WHITELIST_SNIS.join(", ");
                                    self.mark_dirty();
                                }
                                if ui
                                    .small_button(format!(
                                        "Reality ({})",
                                        REALITY_HIGH_TRUST_SNIS.len()
                                    ))
                                    .clicked()
                                {
                                    self.sni_input = REALITY_HIGH_TRUST_SNIS.join(", ");
                                    self.mark_dirty();
                                }
                                if ui
                                    .small_button(format!("All ({})", DEFAULT_SNI_LIST.len()))
                                    .clicked()
                                {
                                    self.sni_input = DEFAULT_SNI_LIST.join(", ");
                                    self.mark_dirty();
                                }
                            });
                            if cols[1]
                                .add(
                                    egui::TextEdit::singleline(&mut self.sni_input)
                                        .desired_width(f32::INFINITY)
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                        });
                    }

                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Custom Mix:").color(TEXT_MUTED).size(11.5));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.combo_ip)
                                .desired_width(120.0)
                                .hint_text("IP")
                                .font(egui::TextStyle::Monospace),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.combo_port)
                                .desired_width(55.0)
                                .hint_text("Port")
                                .font(egui::TextStyle::Monospace),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.combo_sni)
                                .desired_width(180.0)
                                .hint_text("SNI")
                                .font(egui::TextStyle::Monospace),
                        );
                        if ui.button("Apply & Connect").clicked() {
                            if !self.combo_ip.trim().is_empty()
                                && !self.combo_port.trim().is_empty()
                            {
                                self.config.endpoint =
                                    format!("{}:{}", self.combo_ip.trim(), self.combo_port.trim());
                            }
                            if !self.combo_sni.trim().is_empty() {
                                self.config.masque.sni = self.combo_sni.trim().to_string();
                            }
                            self.tab = ActiveTab::Connect;
                            self.start_connection();
                        }
                    });
                });
            });

            ui.add_space(12.0);

            // Clean Top 10 Ranked Servers Table (live updates during active scan)
            let is_scanning = *self.scanning.lock();
            let all_results = if is_scanning {
                let live = self.scan_progress.live_results.lock().clone();
                if live.is_empty() {
                    self.scan_results.lock().clone()
                } else {
                    live
                }
            } else {
                self.scan_results.lock().clone()
            };
            let top10 = top_10_results(&all_results);

            card_frame(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Top 10 Fastest Servers")
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    if top10.is_empty() {
                        ui.label(
                            RichText::new("· Choose a protocol above and click 1-Click Scan & Auto-Connect")
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                    }
                });

                if !top10.is_empty() {
                    ui.add_space(10.0);
                    egui::Grid::new("top10_scanner_grid")
                        .striped(true)
                        .num_columns(7)
                        .spacing([12.0, 7.0])
                        .show(ui, |ui| {
                            ui.strong("#");
                            ui.strong("Endpoint");
                            ui.strong("Protocol");
                            ui.strong("Versions / RTT");
                            ui.strong("Latency");
                            ui.strong("Quality");
                            ui.strong("Action");
                            ui.end_row();

                            for (rank, item) in top10.iter().enumerate() {
                                ui.label(
                                    RichText::new(format!("#{}", rank + 1))
                                        .monospace()
                                        .strong()
                                        .color(ACCENT_GREEN),
                                );
                                ui.monospace(&item.endpoint);
                                ui.label(
                                    RichText::new(&item.protocol_tag)
                                        .monospace()
                                        .size(11.0)
                                        .color(if item.handshake_verified {
                                            ACCENT_GREEN
                                        } else {
                                            ACCENT_BLUE
                                        }),
                                );
                                let detail_col = if !item.version_summary.is_empty() {
                                    item.version_summary.clone()
                                } else if !item.working_amnezia_versions.is_empty() {
                                    let best_v = item
                                        .recommended_amnezia_profile
                                        .as_deref()
                                        .unwrap_or("awg-2.0");
                                    format!(
                                        "{best_v} [{}]",
                                        item.working_amnezia_versions.join("/")
                                    )
                                } else {
                                    item.recommended_amnezia_profile
                                        .as_deref()
                                        .or(item.sni.as_deref())
                                        .unwrap_or("—")
                                        .to_string()
                                };
                                ui.label(
                                    RichText::new(detail_col)
                                        .monospace()
                                        .size(10.5)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.monospace(format!(
                                    "{} ms (±{} ms · {}% loss)",
                                    item.avg_latency_ms, item.jitter_ms, item.loss_percent
                                ));
                                ui.label(
                                    RichText::new(format!("{}/100", item.health_score))
                                        .monospace()
                                        .strong()
                                        .color(if item.health_score >= 80 {
                                            ACCENT_GREEN
                                        } else if item.health_score >= 55 {
                                            ACCENT_AMBER
                                        } else {
                                            TEXT_MUTED
                                        }),
                                );
                                ui.horizontal(|ui| {
                                    if ui.small_button("Connect").clicked() {
                                        self.apply_scan_result(item);
                                        self.tab = ActiveTab::Connect;
                                        self.start_connection();
                                    }
                                    if ui.small_button("+Mix").clicked() {
                                        self.combo_ip = item.ip.clone();
                                        self.combo_port = item.port.to_string();
                                        if let Some(ref s) = item.sni {
                                            self.combo_sni = s.clone();
                                        }
                                    }
                                });
                                ui.end_row();
                            }
                        });
                }
            });
        });
    }

    /// Isolated Zero-NIC Split Tunneling Tab (Matches AI Studio Preview + 1-Click Launch via Tunnel)
    fn render_split_tunnel_tab(&mut self, ui: &mut egui::Ui) {
        let pal = UiPalette::for_mode(self.config.dark_mode);
        let active_proxy_port = {
            let p = self.engine.metrics.bound_relay_port.load(Ordering::Relaxed);
            if p > 0 {
                p
            } else {
                self.config.local_proxy_port
            }
        };

        egui::ScrollArea::vertical().show(ui, |ui| {
            // Mode Selection & Transparent Split Tunnel Header Card
            themed_card(ui, pal, 10.0, 16.0, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(&mut self.config.split_enabled, "Split Tunnel Enabled")
                        .changed()
                    {
                        self.apply_live_split_rules();
                    }
                    ui.separator();
                    ui.label(RichText::new("Mode").size(12.0).color(pal.text_muted));
                    let is_split_mode = self.config.connection_mode == ConnectionMode::SplitTunnel;
                    let is_proxy_only =
                        self.config.connection_mode == ConnectionMode::LocalProxyOnly;
                    segmented_bar(ui, pal, |ui| {
                        if seg_btn(ui, pal, is_split_mode, "WinDivert Split (Selected Apps)")
                            .clicked()
                        {
                            self.config.connection_mode = ConnectionMode::SplitTunnel;
                            self.config.split_enabled = true;
                            self.config.split.app_mode = SplitAppMode::AllowedOnly;
                            self.config.local_proxy_enabled = true;
                            if self.engine.is_running()
                                && (self.engine.metrics.wintun_active.load(Ordering::Relaxed)
                                    || self.engine.metrics.windivert_active.load(Ordering::Relaxed))
                            {
                                self.apply_live_split_rules();
                            } else {
                                self.mark_split_dirty();
                            }
                        }
                        if seg_btn(ui, pal, is_proxy_only, "Local Proxy Only (No NIC)").clicked() {
                            self.config.connection_mode = ConnectionMode::LocalProxyOnly;
                            self.config.local_proxy_enabled = true;
                            self.mark_split_dirty();
                        }
                    });
                    ui.separator();
                    ui.label(RichText::new("Policy").strong().color(pal.text_primary));
                    segmented_bar(ui, pal, |ui| {
                        for (mode, lbl) in [
                            (SplitAppMode::AllApps, "All System Traffic"),
                            (SplitAppMode::AllowedOnly, "Tunnel Selected Only"),
                            (SplitAppMode::DisallowedBypass, "Bypass Selected"),
                        ] {
                            let active = self.config.split.app_mode == mode;
                            if seg_btn(ui, pal, active, lbl).clicked() && !active {
                                self.config.split.app_mode = mode;
                                self.apply_live_split_rules();
                            }
                        }
                    });
                    if self.engine.is_running()
                        && (self.engine.metrics.wintun_active.load(Ordering::Relaxed)
                            || self.engine.metrics.windivert_active.load(Ordering::Relaxed))
                    {
                        ui.separator();
                        if ui
                            .small_button("Reconnect Selected Apps")
                            .on_hover_text(
                                "Immediately drops stale ISP sockets on already-open apps (e.g. Telegram.exe) so they reconnect straight through the tunnel",
                            )
                            .clicked()
                        {
                            let n = self.engine.reset_selected_app_sockets_now();
                            self.launch_feedback = if n > 0 {
                                format!(
                                    "Refreshed {n} stale socket(s) — selected apps are reconnecting via tunnel"
                                )
                            } else {
                                "No stale ISP sockets found for selected apps (already on tunnel or idle)".into()
                            };
                        }
                    }
                });
                ui.add_space(6.0);
                let mode_desc = if self.config.connection_mode == ConnectionMode::LocalProxyOnly {
                    "Local Proxy Only (No NIC): NO Wintun adapter is created and NO Windows routes/DNS are modified. Only apps launched below or pointed to 127.0.0.1:10808 use the tunnel."
                } else if self.config.connection_mode == ConnectionMode::SplitTunnel {
                    "WinDivert Per-App Split Tunnel (Zero Wintun NIC): NO virtual network adapter is created and NO Windows routes/DNS are modified. ONLY selected apps, folders, and child processes enter the tunnel (including already-open apps like Telegram.exe), while all other apps stay untouched."
                } else {
                    match self.config.split.app_mode {
                        SplitAppMode::AllApps => {
                            "All system traffic is routed through the tunnel (except Bypass CIDRs/Domains)."
                        }
                        SplitAppMode::AllowedOnly => {
                            "Strict Include-Only: ONLY selected apps & folders enter the tunnel — all other apps and system DNS stay completely untouched."
                        }
                        SplitAppMode::DisallowedBypass => {
                            "All apps use the tunnel except the bypassed apps/folders below (forwarded directly out your physical NIC)."
                        }
                    }
                };
                ui.label(RichText::new(mode_desc).size(11.5).color(pal.text_muted));
                ui.add_space(2.0);
                ui.label(
                    RichText::new(format!(
                        "Active rules · {} Apps · {} Folders · {} Bypass CIDRs · {} Bypass Domains · Proxy 127.0.0.1:{active_proxy_port}",
                        match self.config.split.app_mode {
                            SplitAppMode::AllowedOnly => self.config.split.allowed_apps.len(),
                            _ => self.config.split.disallowed_apps.len(),
                        },
                        match self.config.split.app_mode {
                            SplitAppMode::AllowedOnly => self.config.split.allowed_folders.len(),
                            _ => self.config.split.disallowed_folders.len(),
                        },
                        self.config.split.disallowed_ips.len(),
                        self.config.split.disallowed_domains.len()
                    ))
                    .size(11.5)
                    .color(pal.text_muted),
                );

                if !self.launch_feedback.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&self.launch_feedback)
                            .monospace()
                            .size(11.5)
                            .color(if self.launch_feedback.starts_with("Launch error:") {
                                pal.accent_red
                            } else {
                                pal.accent_green_bright
                            }),
                    );
                }

                if self.split_changed_while_connected && self.engine.is_running() {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(
                                "Transport mode changed while connected — reconnect to activate the new mode:",
                            )
                            .size(11.5)
                            .color(pal.accent_amber),
                        );
                        if ui.small_button("Reconnect Now").clicked() {
                            self.start_connection();
                        }
                    });
                }
            });

            ui.add_space(12.0);

            // Row 1: Applications (with Presets & 1-Click Launch via Tunnel) | Folder Tunneling
            ui.columns(2, |cols| {
                // Left: Applications
                themed_card(&mut cols[0], pal, 10.0, 14.0, |ui| {
                    let heading = match self.config.split.app_mode {
                        SplitAppMode::AllowedOnly => "Allowed Applications (Tunnel Only These)",
                        _ => "Disallowed Applications (Bypass)",
                    };
                    ui.label(RichText::new(heading).strong().color(pal.text_primary));
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_app_input)
                                .desired_width(155.0)
                                .hint_text("chrome or Telegram.exe"),
                        );
                        if ui.button("Add").clicked() && !self.new_app_input.trim().is_empty() {
                            let val = self.new_app_input.trim().to_string();
                            match self.config.split.app_mode {
                                SplitAppMode::AllowedOnly => {
                                    SplitTunnelRules::add_unique(
                                        &mut self.config.split.allowed_apps,
                                        val,
                                    );
                                }
                                _ => {
                                    SplitTunnelRules::add_unique(
                                        &mut self.config.split.disallowed_apps,
                                        val,
                                    );
                                }
                            }
                            self.config.split_enabled = true;
                            self.new_app_input.clear();
                            self.apply_live_split_rules();
                        }
                        if ui.button("Browse .exe").clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("Executable", &["exe"])
                                .pick_file()
                            {
                                let p = path.display().to_string();
                                match self.config.split.app_mode {
                                    SplitAppMode::AllowedOnly => {
                                        SplitTunnelRules::add_unique(
                                            &mut self.config.split.allowed_apps,
                                            p,
                                        );
                                    }
                                    _ => {
                                        SplitTunnelRules::add_unique(
                                            &mut self.config.split.disallowed_apps,
                                            p,
                                        );
                                    }
                                }
                                self.config.split_enabled = true;
                                self.apply_live_split_rules();
                            }
                        }
                        if ui.button("Scan Running").clicked() {
                            self.running_apps_cache = list_running_windows_apps();
                        }
                    });

                    // Quick App Presets (matches SplitTunnelPanel.tsx)
                    ui.add_space(6.0);
                    let mut preset_added = false;
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Presets:").size(11.0).color(pal.text_muted));
                        for preset in ["chrome", "msedge", "firefox", "Telegram", "Discord", "code"] {
                            if ui.small_button(format!("+ {preset}")).clicked() {
                                let target = match self.config.split.app_mode {
                                    SplitAppMode::AllowedOnly => &mut self.config.split.allowed_apps,
                                    _ => &mut self.config.split.disallowed_apps,
                                };
                                SplitTunnelRules::add_unique(target, preset.to_string());
                                preset_added = true;
                            }
                        }
                    });
                    if preset_added {
                        self.config.split_enabled = true;
                        self.apply_live_split_rules();
                    }

                    if !self.running_apps_cache.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Running apps (click to add):")
                                .size(11.0)
                                .color(pal.text_muted),
                        );
                        let mut added_running = false;
                        ui.horizontal_wrapped(|ui| {
                            for app_name in self.running_apps_cache.clone().iter().take(12) {
                                if ui.small_button(format!("+ {app_name}")).clicked() {
                                    let target = match self.config.split.app_mode {
                                        SplitAppMode::AllowedOnly => {
                                            &mut self.config.split.allowed_apps
                                        }
                                        _ => &mut self.config.split.disallowed_apps,
                                    };
                                    SplitTunnelRules::add_unique(target, app_name.clone());
                                    added_running = true;
                                }
                            }
                        });
                        if added_running {
                            self.config.split_enabled = true;
                            self.apply_live_split_rules();
                        }
                    }

                    ui.add_space(8.0);
                    let mut rm_app = None;
                    let mut launch_req: Option<String> = None;
                    let is_allowed_list = self.config.split.app_mode == SplitAppMode::AllowedOnly;
                    {
                        let app_list = match self.config.split.app_mode {
                            SplitAppMode::AllowedOnly => &mut self.config.split.allowed_apps,
                            _ => &mut self.config.split.disallowed_apps,
                        };
                        for (i, app) in app_list.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.monospace(app);
                                if is_allowed_list
                                    && ui
                                        .small_button("Launch via Tunnel")
                                        .on_hover_text(format!(
                                            "Launch {app} isolated via 127.0.0.1:{active_proxy_port}"
                                        ))
                                        .clicked()
                                {
                                    launch_req = Some(app.clone());
                                }
                                if ui.small_button("×").clicked() {
                                    rm_app = Some(i);
                                }
                            });
                        }
                        if let Some(i) = rm_app {
                            app_list.remove(i);
                        }
                    }
                    if let Some(app_to_launch) = launch_req {
                        match launch_app_with_local_proxy(&app_to_launch, active_proxy_port) {
                            Ok(msg) => self.launch_feedback = msg,
                            Err(e) => self.launch_feedback = format!("Launch error: {e}"),
                        }
                    }
                    if rm_app.is_some() {
                        self.apply_live_split_rules();
                    }
                });

                // Right: Folder Tunneling
                card_frame(&mut cols[1], |ui| {
                    let heading = match self.config.split.app_mode {
                        SplitAppMode::AllowedOnly => "Folder Tunneling (Tunnel All .exe)",
                        _ => "Folder Bypass (Exclude All .exe)",
                    };
                    ui.label(RichText::new(heading).strong().color(TEXT_PRIMARY));
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_folder_input)
                                .desired_width(210.0)
                                .hint_text(r"C:\Games or C:\Program Files\App")
                                .font(egui::TextStyle::Monospace),
                        );
                        if ui.button("Add").clicked() && !self.new_folder_input.trim().is_empty() {
                            let val = self.new_folder_input.trim().to_string();
                            match self.config.split.app_mode {
                                SplitAppMode::AllowedOnly => {
                                    SplitTunnelRules::add_unique(
                                        &mut self.config.split.allowed_folders,
                                        val,
                                    );
                                }
                                _ => {
                                    SplitTunnelRules::add_unique(
                                        &mut self.config.split.disallowed_folders,
                                        val,
                                    );
                                }
                            }
                            self.config.split_enabled = true;
                            self.new_folder_input.clear();
                            self.apply_live_split_rules();
                        }
                        if ui.button("Pick Folder").clicked() {
                            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                let p = dir.display().to_string();
                                match self.config.split.app_mode {
                                    SplitAppMode::AllowedOnly => {
                                        SplitTunnelRules::add_unique(
                                            &mut self.config.split.allowed_folders,
                                            p,
                                        );
                                    }
                                    _ => {
                                        SplitTunnelRules::add_unique(
                                            &mut self.config.split.disallowed_folders,
                                            p,
                                        );
                                    }
                                }
                                self.config.split_enabled = true;
                                self.apply_live_split_rules();
                            }
                        }
                    });

                    ui.add_space(8.0);
                    let mut rm_folder = None;
                    {
                        let folder_list = match self.config.split.app_mode {
                            SplitAppMode::AllowedOnly => &mut self.config.split.allowed_folders,
                            _ => &mut self.config.split.disallowed_folders,
                        };
                        for (i, folder) in folder_list.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.monospace(folder);
                                if ui.small_button("×").clicked() {
                                    rm_folder = Some(i);
                                }
                            });
                        }
                        if let Some(i) = rm_folder {
                            folder_list.remove(i);
                        }
                    }
                    if rm_folder.is_some() {
                        self.apply_live_split_rules();
                    }
                });
            });

            ui.add_space(12.0);

            // Row 2: Bypass CIDRs | Bypass Domains
            ui.columns(2, |cols| {
                card_frame(&mut cols[0], |ui| {
                    ui.label(
                        RichText::new("Bypass IP / CIDR (Kernel Route Exclusions)")
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_ip_input)
                                .desired_width(210.0)
                                .hint_text("192.168.0.0/16 or 1.2.3.4")
                                .font(egui::TextStyle::Monospace),
                        );
                        if ui.button("Add CIDR").clicked() && !self.new_ip_input.trim().is_empty()
                        {
                            let val = self.new_ip_input.trim().to_string();
                            SplitTunnelRules::add_unique(
                                &mut self.config.split.disallowed_ips,
                                val,
                            );
                            self.new_ip_input.clear();
                            self.apply_live_split_rules();
                        }
                    });
                    ui.add_space(8.0);
                    let mut rm_ip = None;
                    ui.horizontal_wrapped(|ui| {
                        for (i, ip) in self.config.split.disallowed_ips.iter().enumerate() {
                            if ui.small_button(format!("{ip}  ×")).clicked() {
                                rm_ip = Some(i);
                            }
                        }
                    });
                    if let Some(i) = rm_ip {
                        self.config.split.disallowed_ips.remove(i);
                        self.apply_live_split_rules();
                    }
                });

                card_frame(&mut cols[1], |ui| {
                    ui.label(
                        RichText::new("Bypass Domains (Direct Connection)")
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_domain_input)
                                .desired_width(210.0)
                                .hint_text("ir or local or bank.ir")
                                .font(egui::TextStyle::Monospace),
                        );
                        if ui.button("Add Domain").clicked()
                            && !self.new_domain_input.trim().is_empty()
                        {
                            let val = self.new_domain_input.trim().to_string();
                            SplitTunnelRules::add_unique(
                                &mut self.config.split.disallowed_domains,
                                val,
                            );
                            self.new_domain_input.clear();
                            self.apply_live_split_rules();
                        }
                    });
                    ui.add_space(8.0);
                    let mut rm_dom = None;
                    ui.horizontal_wrapped(|ui| {
                        for (i, d) in self.config.split.disallowed_domains.iter().enumerate() {
                            if ui.small_button(format!("{d}  ×")).clicked() {
                                rm_dom = Some(i);
                            }
                        }
                    });
                    if let Some(i) = rm_dom {
                        self.config.split.disallowed_domains.remove(i);
                        self.apply_live_split_rules();
                    }
                });
            });
        });
    }

    /// Exit Node Chaining Tab with Dual-Mode Batch Ping (No WARP vs With WARP) & Real IP/Location
    fn render_exit_node_tab(&mut self, ui: &mut egui::Ui) {
        let pal = UiPalette::for_mode(self.config.dark_mode);
        let active_port = if self.chain.local_socks_port > 0 {
            self.chain.local_socks_port
        } else {
            self.config.local_proxy_port
        };

        themed_card(ui, pal, 10.0, 16.0, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .checkbox(
                        &mut self.chain.enabled,
                        RichText::new("Enable Exit Node Chaining")
                            .strong()
                            .color(pal.text_primary),
                    )
                    .changed()
                {
                    self.mark_dirty();
                }
                ui.add_space(6.0);
                segmented_bar(ui, pal, |ui| {
                    if seg_btn(
                        ui,
                        pal,
                        self.chain.relay_mode == ChainRelayMode::Socks5TunRelay,
                        "Proxy Chain (VLESS/Trojan/SS)",
                    )
                    .clicked()
                    {
                        self.chain.relay_mode = ChainRelayMode::Socks5TunRelay;
                        self.mark_dirty();
                    }
                    if seg_btn(
                        ui,
                        pal,
                        self.chain.relay_mode == ChainRelayMode::MultiHopWireGuard,
                        "Multi-Hop WireGuard",
                    )
                    .clicked()
                    {
                        self.chain.relay_mode = ChainRelayMode::MultiHopWireGuard;
                        self.mark_dirty();
                    }
                });
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Local Bridge Port:")
                        .color(pal.text_muted)
                        .size(11.5),
                );
                if ui
                    .add(egui::DragValue::new(&mut self.chain.local_socks_port).range(0..=65535))
                    .changed()
                {
                    if self.chain.local_socks_port > 0 {
                        self.config.local_proxy_port = self.chain.local_socks_port;
                    }
                    self.mark_dirty();
                }
            });

            ui.add_space(8.0);

            // 3-step Multi-Hop Topology Strip matching AI Studio Preview
            let exit_label = self
                .chain
                .selected_node
                .as_ref()
                .map(|n| format!("{} ({})", n.name, n.protocol))
                .unwrap_or_else(|| "Select an Exit Node below".to_string());
            egui::Frame::none()
                .fill(pal.bg_recessed)
                .stroke(Stroke::new(1.0_f32, pal.border))
                .rounding(Rounding::same(8.0))
                .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "1. Primary Tunnel ({})",
                                self.config.protocol.label()
                            ))
                            .size(11.0)
                            .strong()
                            .color(pal.accent_blue),
                        );
                        ui.label(RichText::new("→").size(11.0).color(pal.text_dim));
                        ui.label(
                            RichText::new(format!(
                                "2. Local Bridge (127.0.0.1:{active_port})"
                            ))
                            .monospace()
                            .size(11.0)
                            .color(pal.text_primary),
                        );
                        ui.label(RichText::new("→").size(11.0).color(pal.text_dim));
                        ui.label(
                            RichText::new(format!("3. Exit Node ({exit_label})"))
                                .size(11.0)
                                .strong()
                                .color(if self.chain.enabled && self.chain.selected_node.is_some() {
                                    pal.accent_green_bright
                                } else {
                                    pal.text_muted
                                }),
                        );
                    });
                });

            if let Some(ref node) = self.chain.selected_node {
                ui.add_space(6.0);
                let ip_disp = node.resolved_ip.as_deref().unwrap_or(node.host.as_str());
                let loc_disp = node.location.as_deref().unwrap_or("Location pending");
                ui.label(
                    RichText::new(format!(
                        "Active Exit Target: {} · {} · {} · {}",
                        node.name, node.protocol, ip_disp, loc_disp
                    ))
                    .monospace()
                    .size(11.0)
                    .color(pal.accent_green_bright),
                );
            }
        });

        ui.add_space(10.0);

        themed_card(ui, pal, 10.0, 16.0, |ui| {
            let active_list = match self.chain.active_source {
                ExitSource::Private => self.private_nodes.clone(),
                ExitSource::PublicPatterniha => self.public_nodes.clone(),
            };

            ui.horizontal_wrapped(|ui| {
                segmented_bar(ui, pal, |ui| {
                    if seg_btn(
                        ui,
                        pal,
                        self.chain.active_source == ExitSource::Private,
                        "Private Config / Sub",
                    )
                    .clicked()
                    {
                        self.chain.active_source = ExitSource::Private;
                        self.mark_dirty();
                    }
                    if seg_btn(
                        ui,
                        pal,
                        self.chain.active_source == ExitSource::PublicPatterniha,
                        "Public (Patterniha-F)",
                    )
                    .clicked()
                    {
                        self.chain.active_source = ExitSource::PublicPatterniha;
                        self.mark_dirty();
                    }
                });
                ui.add_space(6.0);

                let busy = *self.batch_pinging.lock();
                if !busy {
                    if ui.button("Batch Ping (No WARP)").clicked() {
                        self.trigger_batch_ping(
                            active_list.clone(),
                            ExitPingMode::DirectWithoutWarp,
                        );
                    }
                    if ui.button("Batch Ping (With WARP)").clicked() {
                        self.trigger_batch_ping(active_list.clone(), ExitPingMode::ViaWarp);
                    }
                } else {
                    if ui.button("Stop Batch Ping").clicked() {
                        self.batch_progress.cancelled.store(true, Ordering::SeqCst);
                    }
                    let done = self.batch_progress.completed.load(Ordering::Relaxed);
                    let total = self.batch_progress.total.load(Ordering::Relaxed);
                    ui.label(
                        RichText::new(format!("Testing {done}/{total}"))
                            .monospace()
                            .color(pal.accent_amber),
                    );
                }
            });

            ui.add_space(8.0);

            match self.chain.active_source {
                ExitSource::Private => {
                    if ui
                        .add(
                            egui::TextEdit::multiline(&mut self.chain.private_input)
                                .desired_rows(3)
                                .desired_width(f32::INFINITY)
                                .hint_text(
                                    "Paste vless://, trojan://, ss://, socks5://, http(s)://, wg:// or HTTPS sub URL",
                                )
                                .font(egui::TextStyle::Monospace),
                        )
                        .changed()
                    {
                        self.mark_dirty();
                    }
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Load Private Config / Sub").clicked() {
                            let input = self.chain.private_input.trim().to_string();
                            if input.starts_with("http://") || input.starts_with("https://") {
                                let dest = self.private_nodes.clone();
                                let status = self.sub_status.clone();
                                let bg_dirty = self.bg_dirty.clone();
                                *status.lock() = "Fetching private subscription...".into();
                                self.rt.spawn(async move {
                                    match fetch_subscription(&input, ExitSource::Private).await {
                                        Ok(nodes) => {
                                            *status.lock() =
                                                format!("Loaded {} private nodes", nodes.len());
                                            *dest.lock() = nodes;
                                            bg_dirty.store(true, Ordering::Relaxed);
                                        }
                                        Err(e) => *status.lock() = format!("Error: {e}"),
                                    }
                                });
                            } else {
                                let parsed = parse_subscription_text(&input, ExitSource::Private);
                                *self.sub_status.lock() =
                                    format!("Parsed {} node(s)", parsed.len());
                                *self.private_nodes.lock() = parsed;
                                self.save_state_now();
                            }
                        }
                        ui.label(RichText::new("Search:").color(TEXT_MUTED).size(12.0));
                        ui.text_edit_singleline(&mut self.node_search);
                        ui.label(
                            RichText::new(self.sub_status.lock().clone())
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                    });
                }
                ExitSource::PublicPatterniha => {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Fetch Patterniha-F List").clicked() {
                            let dest = self.public_nodes.clone();
                            let status = self.sub_status.clone();
                            let bg_dirty = self.bg_dirty.clone();
                            *status.lock() = "Fetching Patterniha-F...".into();
                            self.rt.spawn(async move {
                                match fetch_subscription(
                                    PUBLIC_PATTERNIHA_SUB_URL,
                                    ExitSource::PublicPatterniha,
                                )
                                .await
                                {
                                    Ok(nodes) => {
                                        *status.lock() =
                                            format!("Loaded {} public nodes", nodes.len());
                                        *dest.lock() = nodes;
                                        bg_dirty.store(true, Ordering::Relaxed);
                                    }
                                    Err(e) => *status.lock() = format!("Fetch error: {e}"),
                                }
                            });
                        }
                        ui.label(RichText::new("Search:").color(TEXT_MUTED).size(12.0));
                        ui.text_edit_singleline(&mut self.node_search);
                        ui.label(
                            RichText::new(self.sub_status.lock().clone())
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                    });
                }
            }

            ui.add_space(8.0);
            self.render_exit_node_list(ui, active_list);
        });
    }

    fn render_exit_node_list(&mut self, ui: &mut egui::Ui, list: Arc<Mutex<Vec<ExitNode>>>) {
        let query = self.node_search.to_ascii_lowercase();
        let snapshot = list.lock().clone();
        egui::ScrollArea::vertical().max_height(330.0).show(ui, |ui| {
            egui::Grid::new("exit_nodes_grid")
                .striped(true)
                .num_columns(7)
                .spacing([12.0, 5.0])
                .show(ui, |ui| {
                    ui.strong("Proto");
                    ui.strong("Name");
                    ui.strong("Real IP");
                    ui.strong("Location");
                    ui.strong("No WARP");
                    ui.strong("Via WARP");
                    ui.strong("Action");
                    ui.end_row();

                    for node in snapshot.iter() {
                        if !query.is_empty()
                            && !node.name.to_ascii_lowercase().contains(&query)
                            && !node.protocol.to_ascii_lowercase().contains(&query)
                            && !node.host.to_ascii_lowercase().contains(&query)
                            && !node
                                .location
                                .as_deref()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .contains(&query)
                        {
                            continue;
                        }
                        ui.monospace(&node.protocol);
                        let short_name = if node.name.chars().count() > 26 {
                            format!("{}...", node.name.chars().take(24).collect::<String>())
                        } else {
                            node.name.clone()
                        };
                        ui.label(short_name);
                        ui.monospace(node.resolved_ip.as_deref().unwrap_or(&node.host));
                        ui.label(
                            RichText::new(node.location.as_deref().unwrap_or("—"))
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );

                        let direct_txt = node
                            .latency_ms
                            .map(|m| format!("{m} ms"))
                            .unwrap_or_else(|| "—".into());
                        ui.label(
                            RichText::new(direct_txt).monospace().color(
                                if node.latency_ms.is_some() {
                                    ACCENT_GREEN
                                } else {
                                    TEXT_MUTED
                                },
                            ),
                        );

                        let warp_txt = node
                            .warp_latency_ms
                            .map(|m| format!("{m} ms"))
                            .unwrap_or_else(|| "—".into());
                        ui.label(
                            RichText::new(warp_txt).monospace().color(
                                if node.warp_latency_ms.is_some() {
                                    ACCENT_BLUE
                                } else {
                                    TEXT_MUTED
                                },
                            ),
                        );

                        let is_selected = self
                            .chain
                            .selected_node
                            .as_ref()
                            .map(|s| s.id == node.id)
                            .unwrap_or(false);
                        if ui
                            .small_button(if is_selected { "Active Exit" } else { "Select" })
                            .clicked()
                        {
                            self.chain.selected_node = Some(node.clone());
                            self.chain.enabled = true;
                            self.save_state_now();
                        }
                        ui.end_row();
                    }
                });
        });
    }

    fn render_config_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            card_frame(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Primary Tunnel Parameters")
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new("Auto-saved to disk")
                                .size(11.0)
                                .color(Color32::from_rgb(52, 211, 153)),
                        );
                    });
                });
                ui.add_space(6.0);
                egui::Grid::new("primary_cfg_grid")
                    .num_columns(2)
                    .spacing([14.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Endpoint (IP:Port)");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut self.config.endpoint)
                                    .desired_width(360.0)
                                    .font(egui::TextStyle::Monospace),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.end_row();

                        ui.label("Interface Address");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut self.config.address)
                                    .desired_width(360.0)
                                    .font(egui::TextStyle::Monospace),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.end_row();

                        ui.label("DNS Servers");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut self.config.dns)
                                    .desired_width(360.0)
                                    .font(egui::TextStyle::Monospace),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.end_row();

                        ui.label("PrivateKey");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut self.config.private_key)
                                    .password(true)
                                    .desired_width(360.0)
                                    .font(egui::TextStyle::Monospace),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.end_row();

                        ui.label("Peer PublicKey");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut self.config.public_key)
                                    .desired_width(360.0)
                                    .font(egui::TextStyle::Monospace),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.end_row();

                        ui.label("WARP ClientId (Reserved)");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut self.config.warp_client_id)
                                    .desired_width(360.0)
                                    .hint_text("Auto-populated by WARP registration")
                                    .font(egui::TextStyle::Monospace),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.end_row();

                        ui.label("MTU / Keepalive");
                        ui.horizontal(|ui| {
                            if ui
                                .add(egui::DragValue::new(&mut self.config.mtu).range(1200..=1500))
                                .changed()
                            {
                                self.mark_dirty();
                            }
                            ui.label("Keepalive (s):");
                            if ui
                                .add(
                                    egui::DragValue::new(&mut self.config.persistent_keepalive)
                                        .range(0..=120),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                        });
                        ui.end_row();
                    });

                if self.config.protocol == PrimaryProtocol::AmneziaWG {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(6.0);
                    let is_warp = self.config.is_cloudflare_warp_peer();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("AmneziaWG Version (1 / 1.5 / 2 / 3.1):")
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        for ver in AmneziaVersion::ALL {
                            let selected = self.config.amnezia.version == ver;
                            if ui.selectable_label(selected, ver.label()).clicked() {
                                self.config.amnezia.apply_version_preset(ver, is_warp);
                                self.mark_dirty();
                            }
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("WARP-Safe Presets:").size(11.5).color(TEXT_MUTED));
                        for ver in AmneziaVersion::ALL {
                            if ui
                                .small_button(format!("v{} (WARP)", ver.version_tag()))
                                .clicked()
                            {
                                self.config.amnezia = AmneziaParams::for_version(ver, true);
                                self.mark_dirty();
                            }
                        }
                        ui.separator();
                        ui.label(RichText::new("AWG Server:").size(11.5).color(TEXT_MUTED));
                        if ui.small_button("v1").clicked() {
                            self.config.amnezia = AmneziaParams::preset_awg_1_0();
                            self.mark_dirty();
                        }
                        if ui.small_button("v1.5 (QUIC)").clicked() {
                            self.config.amnezia = AmneziaParams::preset_awg_1_5_quic();
                            self.mark_dirty();
                        }
                        if ui.small_button("v1.5 (DNS)").clicked() {
                            self.config.amnezia = AmneziaParams::preset_awg_1_5_dns();
                            self.mark_dirty();
                        }
                        if ui.small_button("v2").clicked() {
                            self.config.amnezia = AmneziaParams::preset_awg_2_0();
                            self.mark_dirty();
                        }
                        if ui.small_button("v3.1").clicked() {
                            self.config.amnezia = AmneziaParams::preset_awg_3_1();
                            self.mark_dirty();
                        }
                    });

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Jitter (ms)");
                        if ui
                            .add(
                                egui::DragValue::new(&mut self.config.amnezia.packet_jitter_ms)
                                    .range(0..=50),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.label("Decoy Keepalive (s)");
                        if ui
                            .add(
                                egui::DragValue::new(
                                    &mut self.config.amnezia.decoy_keepalive_secs,
                                )
                                .range(0..=120),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                    });

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Jc");
                        if ui
                            .add(egui::DragValue::new(&mut self.config.amnezia.jc).range(0..=32))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.label("Jmin");
                        if ui
                            .add(
                                egui::DragValue::new(&mut self.config.amnezia.jmin).range(0..=1000),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.label("Jmax");
                        if ui
                            .add(
                                egui::DragValue::new(&mut self.config.amnezia.jmax).range(0..=1280),
                            )
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.separator();
                        ui.label("S1");
                        if ui
                            .add(egui::DragValue::new(&mut self.config.amnezia.s1).range(0..=256))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.label("S2");
                        if ui
                            .add(egui::DragValue::new(&mut self.config.amnezia.s2).range(0..=256))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.label("S3");
                        if ui
                            .add(egui::DragValue::new(&mut self.config.amnezia.s3).range(0..=256))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        ui.label("S4");
                        if ui
                            .add(egui::DragValue::new(&mut self.config.amnezia.s4).range(0..=64))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                    });

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label("H1");
                        if ui
                            .add(egui::DragValue::new(&mut self.config.amnezia.h1))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        if self.config.amnezia.version.supports_ranged_headers() {
                            ui.label("..H1max");
                            if ui
                                .add(egui::DragValue::new(&mut self.config.amnezia.h1_max))
                                .changed()
                            {
                                self.mark_dirty();
                            }
                        }
                        ui.label("H2");
                        if ui
                            .add(egui::DragValue::new(&mut self.config.amnezia.h2))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        if self.config.amnezia.version.supports_ranged_headers() {
                            ui.label("..H2max");
                            if ui
                                .add(egui::DragValue::new(&mut self.config.amnezia.h2_max))
                                .changed()
                            {
                                self.mark_dirty();
                            }
                        }
                        ui.label("H3");
                        if ui
                            .add(egui::DragValue::new(&mut self.config.amnezia.h3))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        if self.config.amnezia.version.supports_ranged_headers() {
                            ui.label("..H3max");
                            if ui
                                .add(egui::DragValue::new(&mut self.config.amnezia.h3_max))
                                .changed()
                            {
                                self.mark_dirty();
                            }
                        }
                        ui.label("H4");
                        if ui
                            .add(egui::DragValue::new(&mut self.config.amnezia.h4))
                            .changed()
                        {
                            self.mark_dirty();
                        }
                        if self.config.amnezia.version.supports_ranged_headers() {
                            ui.label("..H4max");
                            if ui
                                .add(egui::DragValue::new(&mut self.config.amnezia.h4_max))
                                .changed()
                            {
                                self.mark_dirty();
                            }
                        }
                    });

                    ui.add_space(6.0);
                    egui::Grid::new("awg_cps_grid")
                        .num_columns(2)
                        .spacing([12.0, 5.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("CPS I1").size(11.5).color(TEXT_MUTED));
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.config.amnezia.i1)
                                        .desired_width(420.0)
                                        .hint_text("<b 0xc00000000108><r 24>")
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                            ui.end_row();

                            ui.label(RichText::new("CPS I2").size(11.5).color(TEXT_MUTED));
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.config.amnezia.i2)
                                        .desired_width(420.0)
                                        .hint_text("Optional AWG 1.5 / 2 / 3.1 init packet #2")
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                            ui.end_row();

                            ui.label(RichText::new("CPS I3").size(11.5).color(TEXT_MUTED));
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.config.amnezia.i3)
                                        .desired_width(420.0)
                                        .hint_text("Optional AWG 1.5 / 2 / 3.1 init packet #3")
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                            ui.end_row();

                            ui.label(RichText::new("CPS I4").size(11.5).color(TEXT_MUTED));
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.config.amnezia.i4)
                                        .desired_width(420.0)
                                        .hint_text("Optional AWG 1.5 / 2 / 3.1 init packet #4")
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                            ui.end_row();

                            ui.label(RichText::new("CPS I5").size(11.5).color(TEXT_MUTED));
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.config.amnezia.i5)
                                        .desired_width(420.0)
                                        .hint_text("Optional AWG 1.5 / 2 / 3.1 init packet #5")
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed()
                            {
                                self.mark_dirty();
                            }
                            ui.end_row();
                        });
                }
            });

            ui.add_space(12.0);
            card_frame(ui, |ui| {
                ui.label(
                    RichText::new("Import / Export Vortex-RS (WireSock .conf)")
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(6.0);
                ui.add(
                    egui::TextEdit::multiline(&mut self.raw_import_buffer)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Parse & Apply .conf").clicked() {
                        if let Ok(parsed) = WireSockConfig::parse_conf(&self.raw_import_buffer) {
                            self.config = parsed;
                            self.save_state_now();
                        }
                    }
                    if ui.button("Export Current .conf").clicked() {
                        self.raw_import_buffer = self.config.to_wiresock_conf();
                    }
                });
            });
        });
    }
}

impl eframe::App for WireSockApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.applied_dark_mode != self.config.dark_mode {
            apply_wiresock_theme(ctx, self.config.dark_mode);
            self.applied_dark_mode = self.config.dark_mode;
        }
        let pal = UiPalette::for_mode(self.config.dark_mode);

        self.poll_background_events();
        self.save_state_if_needed();
        self.render_top_nav(ctx);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(pal.bg_canvas)
                    .inner_margin(egui::Margin::same(18.0)),
            )
            .show(ctx, |ui| match self.tab {
                ActiveTab::Connect => self.render_connect_tab(ctx, ui),
                ActiveTab::Scan => self.render_scan_tab(ui),
                ActiveTab::SplitTunnel => self.render_split_tunnel_tab(ui),
                ActiveTab::ExitNode => self.render_exit_node_tab(ui),
                ActiveTab::Config => self.render_config_tab(ui),
            });

        if self.engine.is_running()
            || *self.scanning.lock()
            || *self.warp_busy.lock()
            || *self.batch_pinging.lock()
        {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save_state_now();
        self.engine.disconnect();
    }
}

fn card_frame(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    let dark = ui.visuals().dark_mode;
    let pal = UiPalette::for_mode(dark);
    themed_card(ui, pal, 10.0, 16.0, add_contents);
}

fn themed_card(
    ui: &mut egui::Ui,
    pal: UiPalette,
    rounding: f32,
    margin: f32,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::none()
        .fill(pal.bg_surface)
        .stroke(Stroke::new(1.0_f32, pal.border))
        .rounding(Rounding::same(rounding))
        .inner_margin(egui::Margin::same(margin))
        .show(ui, add_contents);
}

fn segmented_bar(ui: &mut egui::Ui, pal: UiPalette, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(pal.bg_recessed)
        .stroke(Stroke::new(1.0_f32, pal.border))
        .rounding(Rounding::same(8.0))
        .inner_margin(egui::Margin::same(3.0))
        .show(ui, |ui| {
            ui.horizontal_wrapped(add_contents);
        });
}

fn seg_btn(ui: &mut egui::Ui, pal: UiPalette, active: bool, label: &str) -> egui::Response {
    let txt = RichText::new(label).size(12.0).color(if active {
        pal.text_primary
    } else {
        pal.text_muted
    });
    let btn = egui::Button::new(if active { txt.strong() } else { txt })
        .fill(if active {
            pal.bg_seg_active
        } else {
            Color32::TRANSPARENT
        })
        .stroke(if active {
            Stroke::new(1.0_f32, pal.border)
        } else {
            Stroke::NONE
        })
        .rounding(Rounding::same(6.0));
    ui.add(btn)
}

fn nav_tab_btn(
    ui: &mut egui::Ui,
    current: &mut ActiveTab,
    target: ActiveTab,
    label: &str,
    pal: UiPalette,
) {
    let selected = *current == target;
    let txt = RichText::new(label).size(13.0).color(if selected {
        pal.text_primary
    } else {
        pal.text_muted
    });
    let btn = egui::Button::new(if selected { txt.strong() } else { txt })
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(4.0));
    let resp = ui.add(btn);
    if selected {
        let r = resp.rect;
        ui.painter().line_segment(
            [
                Pos2::new(r.left() + 4.0, r.bottom() + 4.0),
                Pos2::new(r.right() - 4.0, r.bottom() + 4.0),
            ],
            Stroke::new(2.0_f32, pal.accent_green),
        );
    }
    if resp.clicked() {
        *current = target;
    }
}

fn metric_card_themed(
    ui: &mut egui::Ui,
    pal: UiPalette,
    title: &str,
    value: &str,
    subtitle: &str,
    val_color: Color32,
) {
    egui::Frame::none()
        .fill(pal.bg_surface)
        .stroke(Stroke::new(1.0_f32, pal.border))
        .rounding(Rounding::same(10.0))
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).size(10.5).strong().color(pal.text_muted));
            ui.add_space(4.0);
            ui.label(
                RichText::new(value)
                    .monospace()
                    .size(13.5)
                    .strong()
                    .color(val_color),
            );
            ui.add_space(2.0);
            ui.label(RichText::new(subtitle).size(10.5).color(pal.text_dim));
        });
}

fn stat_cell_themed(ui: &mut egui::Ui, pal: UiPalette, label: &str, value: &str) {
    ui.vertical(|ui| {
        ui.label(RichText::new(label).size(10.0).strong().color(pal.text_muted));
        ui.add_space(3.0);
        ui.label(
            RichText::new(value)
                .monospace()
                .size(12.5)
                .strong()
                .color(pal.text_primary),
        );
    });
}

fn apply_wiresock_theme(ctx: &egui::Context, dark: bool) {
    let pal = UiPalette::for_mode(dark);
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = pal.bg_canvas;
    visuals.window_fill = pal.bg_surface;
    visuals.extreme_bg_color = pal.bg_recessed;
    visuals.widgets.noninteractive.bg_fill = pal.bg_surface;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    visuals.widgets.inactive.bg_fill = pal.bg_seg_active;
    visuals.widgets.inactive.weak_bg_fill = pal.bg_recessed;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.border_input);
    visuals.widgets.inactive.rounding = Rounding::same(6.0);
    visuals.widgets.hovered.bg_fill = if dark {
        Color32::from_rgb(30, 41, 59)
    } else {
        Color32::from_rgb(241, 245, 249)
    };
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.accent_green);
    visuals.widgets.hovered.rounding = Rounding::same(6.0);
    visuals.widgets.active.bg_fill = pal.accent_green;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.selection.bg_fill = pal.accent_green;
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(11.0, 5.5);
    ctx.set_style(style);
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
