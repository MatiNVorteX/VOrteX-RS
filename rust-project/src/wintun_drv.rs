use anyhow::{anyhow, Result};
use std::collections::HashSet;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

pub const ADAPTER_NAME: &str = "WireSock-RS";
pub const WINTUN_DOWNLOAD_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";

/// Optional official signed `wintun.dll` embedded inside `vortex-rs.exe` at compile time by `build.rs`.
/// Empty slice when built offline without a local `wintun.dll` (falls back to runtime search/download).
const EMBEDDED_WINTUN_DLL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_wintun.bin"));

/// Checks the actual Windows process security token to determine whether WireSock-RS
/// is currently running with Administrator elevation (never triggers any UAC prompt).
#[cfg(target_os = "windows")]
pub fn is_running_as_admin() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION) as *mut std::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_running_as_admin() -> bool {
    true
}

/// Returns the expected PE Machine field (`IMAGE_FILE_MACHINE_*`) and Wintun archive folder name for this CPU target.
fn expected_wintun_arch() -> (u16, &'static str, &'static str) {
    if cfg!(target_arch = "aarch64") {
        (0xAA64, "arm64", "wintun/bin/arm64/wintun.dll")
    } else if cfg!(target_arch = "x86") {
        (0x014c, "x86", "wintun/bin/x86/wintun.dll")
    } else {
        (0x8664, "amd64", "wintun/bin/amd64/wintun.dll")
    }
}

/// Validates that a byte slice is a genuine Windows PE DLL matching the current CPU architecture
/// so corrupted, 0-byte, HTML-error, or wrong-architecture `wintun.dll` files are rejected cleanly.
fn validate_wintun_pe_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 65_536 {
        return Err(anyhow!(
            "file too small ({} bytes; expected >= 64 KB signed wintun.dll)",
            bytes.len()
        ));
    }
    if &bytes[0..2] != b"MZ" {
        return Err(anyhow!("invalid PE header (missing MZ signature)"));
    }
    let pe_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if pe_off + 6 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(anyhow!("invalid PE signature"));
    }
    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    let (expected_machine, arch_label, _) = expected_wintun_arch();
    if machine != expected_machine {
        return Err(anyhow!(
            "CPU architecture mismatch (DLL machine=0x{machine:04X}, expected {arch_label} 0x{expected_machine:04X})"
        ));
    }
    Ok(())
}

fn validate_wintun_pe_file(path: &std::path::Path) -> Result<()> {
    let bytes = std::fs::read(path)
        .map_err(|e| anyhow!("cannot read {}: {e}", path.display()))?;
    validate_wintun_pe_bytes(&bytes)
}

/// Normalizes a filesystem path into a clean canonical absolute Win32 path without the `\\?\` verbatim
/// prefix, which prevents SetupAPI / `LoadLibraryW` Win32 Error 2 issues on some Windows builds.
fn normalize_win_path(path: &std::path::Path) -> PathBuf {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(path)
        } else {
            path.to_path_buf()
        }
    });
    let s = abs.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        abs
    }
}

/// Collects all standard Windows search locations for `wintun.dll` in deterministic priority order:
/// 1. Beside the executable (`<exe_dir>\wintun.dll` and `<exe_dir>\bin\wintun.dll`)
/// 2. Current working directory (`<cwd>\wintun.dll`)
/// 3. `%LOCALAPPDATA%\Vortex-RS\wintun.dll` and legacy `%LOCALAPPDATA%\wiresock-rs\WireSockRS\data\wintun.dll`
/// 4. `%SystemRoot%\System32\wintun.dll` (and `C:\Windows\System32\wintun.dll`)
/// 5. Standard installed WireSock / AmneziaWG / WireGuard program directories
fn collect_wintun_search_paths() -> (PathBuf, PathBuf, Vec<PathBuf>) {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let local_dll = exe_dir.join("wintun.dll");

    let vortex_data_dir = std::env::var_os("LOCALAPPDATA")
        .map(|v| PathBuf::from(v).join("Vortex-RS"))
        .or_else(|| {
            directories::ProjectDirs::from("io", "vortex-rs", "VortexRS")
                .map(|p| p.data_local_dir().to_path_buf())
        })
        .unwrap_or_else(|| exe_dir.clone());
    let vortex_fallback_dll = vortex_data_dir.join("wintun.dll");

    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !candidates.iter().any(|existing| existing == &p) {
            candidates.push(p);
        }
    };

    push_unique(local_dll.clone());
    push_unique(exe_dir.join("bin").join("wintun.dll"));
    if let Ok(cwd) = std::env::current_dir() {
        push_unique(cwd.join("wintun.dll"));
    } else {
        push_unique(PathBuf::from("wintun.dll"));
    }
    push_unique(vortex_fallback_dll.clone());

    if let Some(legacy_dir) = directories::ProjectDirs::from("io", "wiresock-rs", "WireSockRS")
        .map(|p| p.data_local_dir().to_path_buf())
    {
        push_unique(legacy_dir.join("wintun.dll"));
    }

    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    push_unique(sys_root.join("System32").join("wintun.dll"));

    for pf_var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
        if let Some(pf) = std::env::var_os(pf_var).map(PathBuf::from) {
            push_unique(pf.join("WireSock VPN Client").join("bin").join("wintun.dll"));
            push_unique(pf.join("WireSock Secure Connect").join("bin").join("wintun.dll"));
            push_unique(pf.join("WireSock").join("bin").join("wintun.dll"));
            push_unique(pf.join("AmneziaWG").join("wintun.dll"));
            push_unique(pf.join("AmneziaVPN").join("wintun.dll"));
            push_unique(pf.join("WireGuard").join("wintun.dll"));
        }
    }

    (local_dll, vortex_fallback_dll, candidates)
}

/// Locates a valid, architecture-matched `wintun.dll` beside the executable, in `System32`, or in
/// standard Windows paths (auto-downloading the official signed 0.14.1 DLL if not present locally).
pub async fn ensure_wintun_dll() -> Result<PathBuf> {
    let (local_dll, fallback_dll, candidates) = collect_wintun_search_paths();
    let (_, arch_label, arch_entry) = expected_wintun_arch();
    let mut rejected_notes: Vec<String> = Vec::new();

    for cand in &candidates {
        if cand.is_file() {
            match validate_wintun_pe_file(cand) {
                Ok(()) => return Ok(normalize_win_path(cand)),
                Err(reason) => {
                    rejected_notes.push(format!("{} ({reason})", cand.display()));
                }
            }
        }
    }

    // Extract self-contained signed wintun.dll embedded inside vortex-rs.exe (zero external DLL dependency!)
    if !EMBEDDED_WINTUN_DLL.is_empty() && validate_wintun_pe_bytes(EMBEDDED_WINTUN_DLL).is_ok() {
        if std::fs::write(&local_dll, EMBEDDED_WINTUN_DLL).is_ok() {
            return Ok(normalize_win_path(&local_dll));
        }
        if let Some(parent) = fallback_dll.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::write(&fallback_dll, EMBEDDED_WINTUN_DLL).is_ok() {
            return Ok(normalize_win_path(&fallback_dll));
        }
        let temp_dll = std::env::temp_dir().join("Vortex-RS").join("wintun.dll");
        if let Some(parent) = temp_dll.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::write(&temp_dll, EMBEDDED_WINTUN_DLL).is_ok() {
            return Ok(normalize_win_path(&temp_dll));
        }
    }

    // Auto-download official signed Wintun 0.14.1 archive and extract architecture-matched DLL
    let download_res: Result<Vec<u8>> = async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(20))
            .user_agent("Vortex-RS/1.0")
            .build()?;

        let bytes = client
            .get(WINTUN_DOWNLOAD_URL)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;

        let cursor = std::io::Cursor::new(bytes.to_vec());
        let mut archive = zip::ZipArchive::new(cursor)?;
        let mut dll_file = archive
            .by_name(arch_entry)
            .map_err(|_| anyhow!("'{arch_entry}' not found in downloaded Wintun archive"))?;
        let mut dll_bytes = Vec::new();
        dll_file.read_to_end(&mut dll_bytes)?;
        validate_wintun_pe_bytes(&dll_bytes)?;
        Ok(dll_bytes)
    }
    .await;

    let dll_bytes = match download_res {
        Ok(b) => b,
        Err(dl_err) => {
            let searched_summary: String = candidates
                .iter()
                .take(6)
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join("; ");
            let rejected_info = if rejected_notes.is_empty() {
                String::new()
            } else {
                format!(" | Rejected invalid DLLs: {}", rejected_notes.join("; "))
            };
            return Err(anyhow!(
                "wintun.dll ({arch_label}) not found in standard paths [{searched_summary}]{rejected_info} and auto-download failed ({dl_err}). Copy the official {arch_label} wintun.dll next to vortex-rs.exe or into C:\\Windows\\System32."
            ));
        }
    };

    if std::fs::write(&local_dll, &dll_bytes).is_ok() {
        return Ok(normalize_win_path(&local_dll));
    }

    if let Some(parent) = fallback_dll.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&fallback_dll, &dll_bytes).map_err(|e| {
        anyhow!(
            "Downloaded wintun.dll ({arch_label}) but could not save to {} or {}: {e}",
            local_dll.display(),
            fallback_dll.display()
        )
    })?;
    Ok(normalize_win_path(&fallback_dll))
}

#[derive(Debug, Clone)]
pub struct PhysicalGateway {
    pub gateway_ip: Ipv4Addr,
    pub interface_index: u32,
}

#[derive(Debug, Clone, Default)]
pub struct SavedWindowsProxy {
    pub had_proxy_enable: bool,
    pub prev_proxy_enable: u32,
    pub prev_proxy_server: Option<String>,
    pub prev_proxy_override: Option<String>,
    pub winhttp_modified: bool,
}

/// Captures active Windows routing, firewall, and proxy changes so Disconnect / Drop restores everything cleanly.
#[derive(Debug, Clone, Default)]
pub struct SystemNetGuard {
    pub physical_gw: Option<PhysicalGateway>,
    pub tun_if_index: Option<u32>,
    pub host_bypass_routes: HashSet<String>,
    pub cidr_bypass_routes: Vec<(String, String)>,
    pub tun_routes_added: bool,
    pub saved_proxy: Option<SavedWindowsProxy>,
    pub split_bypass_fw_rules: Vec<String>,
}

impl SystemNetGuard {
    /// Dynamically adds a non-persistent `/32` physical-gateway bypass route for a destination IP.
    pub fn add_dynamic_host_bypass(&mut self, ip: Ipv4Addr) {
        #[cfg(target_os = "windows")]
        {
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
                return;
            }
            let ip_s = ip.to_string();
            if self.host_bypass_routes.contains(&ip_s) {
                return;
            }
            if let Some(ref phys) = self.physical_gw {
                let gw_str = phys.gateway_ip.to_string();
                let if_str = phys.interface_index.to_string();
                let _ = run_hidden_cmd(
                    "route",
                    &[
                        "add",
                        &ip_s,
                        "mask",
                        "255.255.255.255",
                        &gw_str,
                        "metric",
                        "1",
                        "if",
                        &if_str,
                    ],
                );
                self.host_bypass_routes.insert(ip_s);
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = ip;
        }
    }

    /// Adds a tightly-scoped local Windows Firewall allow rule for a Wintun NAT listener
    /// (`peer_ip -> tun_ipv4:listen_port`). Automatically removed on disconnect or drop.
    pub fn add_nat_firewall_rule(
        &mut self,
        rule_name: &str,
        tun_ipv4: Ipv4Addr,
        listen_port: u16,
        peer_ip: Ipv4Addr,
    ) {
        #[cfg(target_os = "windows")]
        {
            let _ = run_hidden_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    &format!("name={rule_name}"),
                ],
            );
            let local_ip_arg = if tun_ipv4.is_unspecified() {
                "localip=any".to_string()
            } else {
                format!("localip={tun_ipv4}")
            };
            let _ = run_hidden_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &format!("name={rule_name}"),
                    "dir=in",
                    "action=allow",
                    "protocol=TCP",
                    &local_ip_arg,
                    &format!("localport={listen_port}"),
                    &format!("remoteip={peer_ip}"),
                    "profile=any",
                    "enable=yes",
                ],
            );
            if !self.split_bypass_fw_rules.iter().any(|r| r == rule_name) {
                self.split_bypass_fw_rules.push(rule_name.to_string());
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (rule_name, tun_ipv4, listen_port, peer_ip);
        }
    }

    /// Adds a tightly-scoped local Windows Firewall allow rule solely for Vortex-RS's transparent
    /// Wintun Split-Tunnel physical bypass relay (`bypass_peer_ip -> tun_ipv4:listen_port`).
    pub fn add_split_bypass_firewall_rule(
        &mut self,
        tun_ipv4: Ipv4Addr,
        listen_port: u16,
        peer_ip: Ipv4Addr,
    ) {
        self.add_nat_firewall_rule("VortexRS-SplitBypass", tun_ipv4, listen_port, peer_ip);
    }

    pub fn restore_all(&mut self) {
        if self.tun_routes_added {
            remove_tun_default_routes(self.tun_if_index);
            self.tun_routes_added = false;
        }
        for ip in self.host_bypass_routes.drain() {
            let _ = run_hidden_cmd("route", &["delete", &ip]);
        }
        for (net, mask) in self.cidr_bypass_routes.drain(..) {
            let _ = run_hidden_cmd("route", &["delete", &net, "mask", &mask]);
        }
        if let Some(prev) = self.saved_proxy.take() {
            restore_windows_system_proxy(&prev);
        }
        for rule_name in self.split_bypass_fw_rules.drain(..) {
            let _ = run_hidden_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    &format!("name={rule_name}"),
                ],
            );
        }
        self.tun_if_index = None;
    }
}

impl Drop for SystemNetGuard {
    fn drop(&mut self) {
        self.restore_all();
    }
}

#[cfg(target_os = "windows")]
fn run_hidden_cmd(program: &str, args: &[&str]) -> Result<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        Err(anyhow!("{program} failed: {stderr} {stdout}"))
    }
}

#[cfg(not(target_os = "windows"))]
fn run_hidden_cmd(_program: &str, _args: &[&str]) -> Result<String> {
    Ok(String::new())
}

/// Binds a Windows TCP or UDP socket directly to a specific physical network interface index via `IP_UNICAST_IF`,
/// guaranteeing WireGuard outer UDP packets & bypassed Split-Tunnel sockets NEVER loop back into Wintun.
#[cfg(target_os = "windows")]
pub fn bind_raw_socket_to_if_index<S: std::os::windows::io::AsRawSocket>(
    sock: &S,
    if_index: u32,
) -> bool {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IP_UNICAST_IF, SOCKET,
    };
    if if_index == 0 {
        return false;
    }
    let val_be: u32 = if_index.to_be();
    unsafe {
        setsockopt(
            sock.as_raw_socket() as SOCKET,
            IPPROTO_IP as i32,
            IP_UNICAST_IF as i32,
            (&val_be as *const u32) as *const u8,
            std::mem::size_of::<u32>() as i32,
        ) == 0
    }
}

#[cfg(not(target_os = "windows"))]
pub fn bind_raw_socket_to_if_index<S>(_sock: &S, _if_index: u32) -> bool {
    false
}

/// Disables Windows `SIO_UDP_CONNRESET` (`WSAECONNRESET` 10054) on a UDP socket so ICMP Port Unreachable
/// replies NEVER abort active `recv_from` loops during STUN-opened WireGuard / AmneziaWG / QUIC probes.
#[cfg(target_os = "windows")]
pub fn disable_windows_udp_connreset<S: std::os::windows::io::AsRawSocket>(sock: &S) -> bool {
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const std::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut std::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
            lp_completion_routine: *const std::ffi::c_void,
        ) -> i32;
    }
    let disable: u32 = 0; // FALSE
    let mut bytes_returned: u32 = 0;
    unsafe {
        WSAIoctl(
            sock.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&disable as *const u32) as *const std::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned as *mut u32,
            std::ptr::null_mut(),
            std::ptr::null(),
        ) == 0
    }
}

#[cfg(not(target_os = "windows"))]
pub fn disable_windows_udp_connreset<S>(_sock: &S) -> bool {
    false
}

/// Discovers the current Windows physical IPv4 default gateway before modifying the routing table.
#[cfg(target_os = "windows")]
pub fn detect_physical_default_gateway() -> Option<PhysicalGateway> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};

    unsafe {
        let mut row: MIB_IPFORWARDROW = std::mem::zeroed();
        // Destination 1.1.1.1 in network byte order
        let dst: u32 = u32::from_ne_bytes([1, 1, 1, 1]);
        let ret = GetBestRoute(dst, 0, &mut row);
        if ret != 0 {
            return None;
        }
        let gw_bytes = row.dwForwardNextHop.to_ne_bytes();
        let gateway_ip = Ipv4Addr::from(gw_bytes);
        if gateway_ip.is_unspecified() {
            return None;
        }
        Some(PhysicalGateway {
            gateway_ip,
            interface_index: row.dwForwardIfIndex,
        })
    }
}

#[cfg(not(target_os = "windows"))]
pub fn detect_physical_default_gateway() -> Option<PhysicalGateway> {
    None
}

/// Configures IPv4 address (`/24` for full Windows `netsh` compatibility), MTU, optional DNS,
/// kernel bypass routes, and split-default routes (`0.0.0.0/1` + `128.0.0.0/1`) using the exact Wintun interface index.
#[allow(clippy::too_many_arguments)]
pub fn configure_windows_tun_routing(
    tun_if_index: Option<u32>,
    tun_if_alias: Option<&str>,
    physical_gw: Option<PhysicalGateway>,
    tun_ipv4: Ipv4Addr,
    dns_servers: &[Ipv4Addr],
    configure_dns: bool,
    mtu: u16,
    bypass_host_ips: &[Ipv4Addr],
    disallowed_cidrs: &[String],
    guard: &mut SystemNetGuard,
) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let gw = physical_gw.or_else(detect_physical_default_gateway);
        guard.physical_gw = gw.clone();
        guard.tun_if_index = tun_if_index;

        // 1. Add explicit host bypass routes for tunnel endpoint & bypassed domains via physical gateway
        if let Some(ref phys) = gw {
            let gw_str = phys.gateway_ip.to_string();
            let if_str = phys.interface_index.to_string();
            for ip in bypass_host_ips {
                let ip_s = ip.to_string();
                let _ = run_hidden_cmd("route", &["delete", &ip_s]);
                let _ = run_hidden_cmd(
                    "route",
                    &[
                        "add",
                        &ip_s,
                        "mask",
                        "255.255.255.255",
                        &gw_str,
                        "metric",
                        "1",
                        "if",
                        &if_str,
                    ],
                );
                guard.host_bypass_routes.insert(ip_s);
            }

            // 2. Add kernel-level bypass routes for DisallowedIPs CIDRs (skipping any supernet overlapping
            //    Wintun's own local IPv4 so transparent Split-Bypass / Exit-Chain NAT peer IPs stay on-link!)
            for cidr in disallowed_cidrs {
                let trimmed = cidr.trim();
                if let Ok(net) = trimmed.parse::<ipnet::Ipv4Net>() {
                    if net.contains(&tun_ipv4) {
                        continue;
                    }
                    let net_str = net.network().to_string();
                    let mask_str = net.netmask().to_string();
                    let _ = run_hidden_cmd("route", &["delete", &net_str, "mask", &mask_str]);
                    let _ = run_hidden_cmd(
                        "route",
                        &[
                            "add", &net_str, "mask", &mask_str, &gw_str, "metric", "2", "if",
                            &if_str,
                        ],
                    );
                    guard.cidr_bypass_routes.push((net_str, mask_str));
                } else if let Ok(single_ip) = trimmed.parse::<Ipv4Addr>() {
                    if single_ip == tun_ipv4 {
                        continue;
                    }
                    let ip_s = single_ip.to_string();
                    let _ = run_hidden_cmd(
                        "route",
                        &[
                            "add",
                            &ip_s,
                            "mask",
                            "255.255.255.255",
                            &gw_str,
                            "metric",
                            "2",
                            "if",
                            &if_str,
                        ],
                    );
                    guard.host_bypass_routes.insert(ip_s);
                }
            }
        }

        // Use the exact Windows interface alias for `netsh name=` commands (numeric index fails in `set address` on many Windows builds!),
        // and numeric interface index when available for `add route interface=`.
        let alias_name = tun_if_alias
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(ADAPTER_NAME)
            .to_string();
        let iface_ident = tun_if_index
            .map(|i| i.to_string())
            .unwrap_or_else(|| alias_name.clone());

        // Disable DAD on Wintun L3 adapter so static IPv4 becomes immediately Preferred/bindable (no WSAEADDRNOTAVAIL 10049 delay)
        let _ = run_hidden_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "interface",
                &format!("interface={alias_name}"),
                "dadtransmits=0",
                "routerdiscovery=disabled",
                "store=active",
            ],
        );

        // 3. Assign IPv4 address (/24 mask so netsh ALWAYS succeeds on Windows) and verify it becomes bindable
        let ip_arg = format!("address={tun_ipv4}");
        let _ = run_hidden_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "delete",
                "address",
                &format!("name={alias_name}"),
                &ip_arg,
                "store=active",
            ],
        );
        let set_addr_res = run_hidden_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "address",
                &format!("name={alias_name}"),
                "source=static",
                &ip_arg,
                "mask=255.255.255.0",
                "store=active",
            ],
        );
        if set_addr_res.is_err() {
            let _ = run_hidden_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "add",
                    "address",
                    &format!("name={alias_name}"),
                    &ip_arg,
                    "mask=255.255.255.0",
                    "store=active",
                ],
            );
            if iface_ident != alias_name {
                let _ = run_hidden_cmd(
                    "netsh",
                    &[
                        "interface",
                        "ipv4",
                        "set",
                        "address",
                        &format!("name={iface_ident}"),
                        "source=static",
                        &ip_arg,
                        "mask=255.255.255.0",
                        "store=active",
                    ],
                );
            }
        }

        // Fallback via PowerShell NetTCPIP if IPv4 is not yet bindable (e.g., localized netsh or stalled NDIS/DAD)
        let mut ip_ready = std::net::TcpListener::bind((tun_ipv4, 0)).is_ok();
        if !ip_ready {
            if let Some(idx) = tun_if_index {
                let ps_cmd = format!(
                    "Set-NetIPInterface -InterfaceIndex {idx} -AddressFamily IPv4 -Dhcp Disabled -DadTransmits 0 -ErrorAction SilentlyContinue; \
                     Remove-NetIPAddress -InterfaceIndex {idx} -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue; \
                     New-NetIPAddress -InterfaceIndex {idx} -IPAddress '{tun_ipv4}' -PrefixLength 24 -SkipAsSource $false -ErrorAction SilentlyContinue | Out-Null"
                );
                let _ = run_hidden_cmd(
                    "powershell",
                    &["-NoProfile", "-NonInteractive", "-Command", &ps_cmd],
                );
            }
            for _ in 0..20 {
                if std::net::TcpListener::bind((tun_ipv4, 0)).is_ok() {
                    ip_ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let _ = ip_ready;

        let tun_oct = tun_ipv4.octets();
        let tun_subnet = format!("{}.{}.{}.0/24", tun_oct[0], tun_oct[1], tun_oct[2]);
        let r_sub = run_hidden_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "add",
                "route",
                &tun_subnet,
                &format!("interface={iface_ident}"),
                "nexthop=0.0.0.0",
                "metric=1",
                "store=active",
            ],
        );
        if r_sub.is_err() && iface_ident != alias_name {
            let _ = run_hidden_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "add",
                    "route",
                    &tun_subnet,
                    &format!("interface={alias_name}"),
                    "nexthop=0.0.0.0",
                    "metric=1",
                    "store=active",
                ],
            );
        }

        let mtu_val = mtu.clamp(1200, 1500);
        let r_mtu = run_hidden_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "subinterface",
                &alias_name,
                &format!("mtu={mtu_val}"),
                "store=active",
            ],
        );
        if r_mtu.is_err() && iface_ident != alias_name {
            let _ = run_hidden_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "subinterface",
                    &iface_ident,
                    &format!("mtu={mtu_val}"),
                    "store=active",
                ],
            );
        }

        // 4. Configure DNS servers on Wintun adapter (skipped in AllowedOnly mode so non-selected apps keep native OS DNS untouched!)
        if configure_dns {
            if let Some(primary_dns) = dns_servers.first() {
                let _ = run_hidden_cmd(
                    "netsh",
                    &[
                        "interface",
                        "ipv4",
                        "set",
                        "dnsservers",
                        &format!("name={alias_name}"),
                        "source=static",
                        &format!("address={primary_dns}"),
                        "register=none",
                        "validate=no",
                    ],
                );
                for extra in dns_servers.iter().skip(1) {
                    let _ = run_hidden_cmd(
                        "netsh",
                        &[
                            "interface",
                            "ipv4",
                            "add",
                            "dnsservers",
                            &format!("name={alias_name}"),
                            &format!("address={extra}"),
                            "validate=no",
                        ],
                    );
                }
            }
        } else {
            // Clear any previously cached DNS servers on Wintun adapter so system DNS stays 100% untouched
            let _ = run_hidden_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "delete",
                    "dnsservers",
                    &format!("name={alias_name}"),
                    "all",
                ],
            );
        }

        // 5. Route IPv4 traffic via split-default 0.0.0.0/1 + 128.0.0.0/1 with explicit nexthop=0.0.0.0
        //    (Non-destructive: preserves original 0.0.0.0/0 gateway for instant clean teardown;
        //     in AllowedOnly mode, non-selected apps are transparently NAT-forwarded out the physical NIC!)
        let r1 = run_hidden_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "add",
                "route",
                "0.0.0.0/1",
                &format!("interface={iface_ident}"),
                "nexthop=0.0.0.0",
                "metric=5",
                "store=active",
            ],
        );
        let r2 = run_hidden_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "add",
                "route",
                "128.0.0.0/1",
                &format!("interface={iface_ident}"),
                "nexthop=0.0.0.0",
                "metric=5",
                "store=active",
            ],
        );

        // Fallback via `route add` if netsh reported an error (e.g. localized Windows builds)
        if (r1.is_err() || r2.is_err()) && tun_if_index.is_some() {
            let idx_s = tun_if_index.unwrap().to_string();
            let _ = run_hidden_cmd(
                "route",
                &[
                    "add", "0.0.0.0", "mask", "128.0.0.0", "0.0.0.0", "metric", "5", "if", &idx_s,
                ],
            );
            let _ = run_hidden_cmd(
                "route",
                &[
                    "add",
                    "128.0.0.0",
                    "mask",
                    "128.0.0.0",
                    "0.0.0.0",
                    "metric",
                    "5",
                    "if",
                    &idx_s,
                ],
            );
        }

        guard.tun_routes_added = true;
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (
            tun_if_index,
            tun_if_alias,
            physical_gw,
            tun_ipv4,
            dns_servers,
            configure_dns,
            mtu,
            bypass_host_ips,
            disallowed_cidrs,
            guard,
        );
    }

    Ok(())
}

pub fn remove_tun_default_routes(tun_if_index: Option<u32>) {
    #[cfg(target_os = "windows")]
    {
        let iface_ident = tun_if_index
            .map(|i| i.to_string())
            .unwrap_or_else(|| ADAPTER_NAME.to_string());
        let _ = run_hidden_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "delete",
                "route",
                "0.0.0.0/1",
                &format!("interface={iface_ident}"),
                "store=active",
            ],
        );
        let _ = run_hidden_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "delete",
                "route",
                "128.0.0.0/1",
                &format!("interface={iface_ident}"),
                "store=active",
            ],
        );
        let _ = run_hidden_cmd("route", &["delete", "0.0.0.0", "mask", "128.0.0.0"]);
        let _ = run_hidden_cmd("route", &["delete", "128.0.0.0", "mask", "128.0.0.0"]);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = tun_if_index;
    }
}

/// Applies BOTH Windows WinINet (`HKCU\...\Internet Settings`) and WinHTTP (`netsh winhttp`)
/// System Proxy pointing to our local Chained Exit Node proxy so browsers, Electron apps,
/// and Windows WinHTTP services genuinely exit through the selected Exit Node IP.
pub fn enable_windows_system_proxy(
    local_port: u16,
    disallowed_domains: &[String],
    guard: &mut SystemNetGuard,
) {
    #[cfg(target_os = "windows")]
    {
        let mut prev = read_current_windows_proxy();
        let reg_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let proxy_val = format!("127.0.0.1:{local_port}");
        let mut overrides = vec![
            "localhost".to_string(),
            "127.*".to_string(),
            "10.*".to_string(),
            "172.16.*".to_string(),
            "192.168.*".to_string(),
            "<local>".to_string(),
        ];
        for d in disallowed_domains {
            let clean = d.trim().trim_start_matches('.');
            if !clean.is_empty() {
                overrides.push(format!("*.{clean}"));
                overrides.push(clean.to_string());
            }
        }
        let override_str = overrides.join(";");

        let _ = run_hidden_cmd(
            "reg",
            &[
                "add",
                reg_key,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "1",
                "/f",
            ],
        );
        let _ = run_hidden_cmd(
            "reg",
            &[
                "add",
                reg_key,
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                &proxy_val,
                "/f",
            ],
        );
        let _ = run_hidden_cmd(
            "reg",
            &[
                "add",
                reg_key,
                "/v",
                "ProxyOverride",
                "/t",
                "REG_SZ",
                "/d",
                &override_str,
                "/f",
            ],
        );

        // Also configure WinHTTP system proxy (used by Windows services, PowerShell, curl/WinHTTP clients)
        let winhttp_proxy = format!("proxy-server={proxy_val}");
        let winhttp_bypass = format!("bypass-list={override_str}");
        if run_hidden_cmd(
            "netsh",
            &["winhttp", "set", "proxy", &winhttp_proxy, &winhttp_bypass],
        )
        .is_ok()
        {
            prev.winhttp_modified = true;
        }

        guard.saved_proxy = Some(prev);
        notify_wininet_proxy_changed();
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (local_port, disallowed_domains, guard);
    }
}

#[cfg(target_os = "windows")]
fn read_current_windows_proxy() -> SavedWindowsProxy {
    let reg_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let mut saved = SavedWindowsProxy::default();
    if let Ok(out) = run_hidden_cmd("reg", &["query", reg_key, "/v", "ProxyEnable"]) {
        if out.contains("0x1") {
            saved.had_proxy_enable = true;
            saved.prev_proxy_enable = 1;
        }
    }
    if let Ok(out) = run_hidden_cmd("reg", &["query", reg_key, "/v", "ProxyServer"]) {
        for line in out.lines() {
            if let Some(idx) = line.find("REG_SZ") {
                let val = line[idx + 6..].trim().to_string();
                if !val.is_empty() {
                    saved.prev_proxy_server = Some(val);
                }
            }
        }
    }
    if let Ok(out) = run_hidden_cmd("reg", &["query", reg_key, "/v", "ProxyOverride"]) {
        for line in out.lines() {
            if let Some(idx) = line.find("REG_SZ") {
                let val = line[idx + 6..].trim().to_string();
                if !val.is_empty() {
                    saved.prev_proxy_override = Some(val);
                }
            }
        }
    }
    saved
}

pub fn restore_windows_system_proxy(saved: &SavedWindowsProxy) {
    #[cfg(target_os = "windows")]
    {
        let reg_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let enable_val = if saved.had_proxy_enable && saved.prev_proxy_enable != 0 {
            "1"
        } else {
            "0"
        };
        let _ = run_hidden_cmd(
            "reg",
            &[
                "add",
                reg_key,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                enable_val,
                "/f",
            ],
        );
        if let Some(ref srv) = saved.prev_proxy_server {
            let _ = run_hidden_cmd(
                "reg",
                &[
                    "add",
                    reg_key,
                    "/v",
                    "ProxyServer",
                    "/t",
                    "REG_SZ",
                    "/d",
                    srv,
                    "/f",
                ],
            );
        }
        if let Some(ref ov) = saved.prev_proxy_override {
            let _ = run_hidden_cmd(
                "reg",
                &[
                    "add",
                    reg_key,
                    "/v",
                    "ProxyOverride",
                    "/t",
                    "REG_SZ",
                    "/d",
                    ov,
                    "/f",
                ],
            );
        }
        if saved.winhttp_modified {
            let _ = run_hidden_cmd("netsh", &["winhttp", "reset", "proxy"]);
        }
        notify_wininet_proxy_changed();
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = saved;
    }
}

#[cfg(target_os = "windows")]
fn notify_wininet_proxy_changed() {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

    type FnInternetSetOptionW =
        unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32;

    unsafe {
        let wide: Vec<u16> = "wininet.dll\0".encode_utf16().collect();
        let hmod = LoadLibraryW(wide.as_ptr());
        if hmod.is_null() {
            return;
        }
        if let Some(proc_ptr) = GetProcAddress(hmod, b"InternetSetOptionW\0".as_ptr()) {
            let func: FnInternetSetOptionW = std::mem::transmute(proc_ptr);
            let _ = func(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            let _ = func(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null_mut(),
                0,
            );
        }
        FreeLibrary(hmod);
    }
}

// ============================================================================
// Direct Official Wintun.dll FFI Wrapper (Windows Virtual TUN Network Adapter)
// ============================================================================

#[cfg(target_os = "windows")]
pub struct WintunSession {
    hmod: *mut std::ffi::c_void,
    adapter: *mut std::ffi::c_void,
    session: *mut std::ffi::c_void,
    read_event: *mut std::ffi::c_void,
    interface_index: Option<u32>,
    adapter_alias: String,
    fn_close_adapter: unsafe extern "system" fn(*mut std::ffi::c_void),
    fn_end_session: unsafe extern "system" fn(*mut std::ffi::c_void),
    fn_receive_packet: unsafe extern "system" fn(*mut std::ffi::c_void, *mut u32) -> *const u8,
    fn_release_receive_packet: unsafe extern "system" fn(*mut std::ffi::c_void, *const u8),
    fn_allocate_send_packet: unsafe extern "system" fn(*mut std::ffi::c_void, u32) -> *mut u8,
    fn_send_packet: unsafe extern "system" fn(*mut std::ffi::c_void, *const u8),
}

#[cfg(target_os = "windows")]
unsafe impl Send for WintunSession {}
#[cfg(target_os = "windows")]
unsafe impl Sync for WintunSession {}

#[cfg(target_os = "windows")]
fn describe_wintun_win32_error(code: u32) -> &'static str {
    match code {
        2 => "ERROR_FILE_NOT_FOUND (Windows Driver Store/SetupAPI could not register or locate Wintun driver — check Windows Defender/AV quarantine or copy official wintun.dll next to vortex-rs.exe)",
        5 => "ERROR_ACCESS_DENIED (Administrator privileges required or blocked by security software)",
        126 => "ERROR_MOD_NOT_FOUND (wintun.dll or one of its system dependencies is missing)",
        183 => "ERROR_ALREADY_EXISTS (a conflicting Wintun adapter name or GUID is locked by another VPN)",
        193 => "ERROR_BAD_EXE_FORMAT (wrong CPU architecture: 32-bit vs 64-bit wintun.dll mismatch)",
        577 => "ERROR_INVALID_IMAGE_HASH (Windows driver signature check rejected wintun.dll — use official signed wintun 0.14.1)",
        1060 => "ERROR_SERVICE_DOES_NOT_EXIST (Wintun kernel service failed to install in PnP store)",
        1168 => "ERROR_NOT_FOUND (stale Wintun PnP device node)",
        _ => "Windows PnP / Wintun driver error",
    }
}

#[cfg(target_os = "windows")]
impl WintunSession {
    /// Creates or reuses the `WireSock-RS` virtual network adapter via `wintun.dll`, with automatic
    /// `WintunDeleteDriver` + fresh-GUID recovery for Win32 Error 2 on fresh/secondary Windows PCs.
    pub fn open(dll_path: &std::path::Path) -> Result<Self> {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError};
        use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
        use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        if !is_running_as_admin() {
            return Err(anyhow!(
                "Administrator privileges are required once to create the Wintun virtual adapter — please launch Vortex-RS as Administrator"
            ));
        }

        let abs_dll_path = normalize_win_path(dll_path);
        let (_, arch_label, _) = expected_wintun_arch();
        if !abs_dll_path.is_file() {
            return Err(anyhow!(
                "wintun.dll ({arch_label}) does not exist at {}. Place official signed wintun.dll beside vortex-rs.exe or in C:\\Windows\\System32.",
                abs_dll_path.display()
            ));
        }
        if let Err(reason) = validate_wintun_pe_file(&abs_dll_path) {
            return Err(anyhow!(
                "Invalid wintun.dll at {} ({reason}). Replace it with the official signed {arch_label} wintun.dll (0.14.1).",
                abs_dll_path.display()
            ));
        }

        type FnCreateAdapter =
            unsafe extern "system" fn(*const u16, *const u16, *const u8) -> *mut c_void;
        type FnOpenAdapter = unsafe extern "system" fn(*const u16) -> *mut c_void;
        type FnCloseAdapter = unsafe extern "system" fn(*mut c_void);
        type FnDeleteDriver = unsafe extern "system" fn() -> i32;
        type FnGetAdapterLuid = unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH);
        type FnStartSession = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
        type FnEndSession = unsafe extern "system" fn(*mut c_void);
        type FnGetReadWaitEvent = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
        type FnReceivePacket = unsafe extern "system" fn(*mut c_void, *mut u32) -> *const u8;
        type FnReleaseReceivePacket = unsafe extern "system" fn(*mut c_void, *const u8);
        type FnAllocateSendPacket = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
        type FnSendPacket = unsafe extern "system" fn(*mut c_void, *const u8);

        let dll_wide: Vec<u16> = abs_dll_path
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let hmod = LoadLibraryW(dll_wide.as_ptr());
            if hmod.is_null() {
                let err_code = GetLastError();
                return Err(anyhow!(
                    "Failed to load wintun.dll from {} (Win32 error {err_code}: {})",
                    abs_dll_path.display(),
                    describe_wintun_win32_error(err_code)
                ));
            }

            macro_rules! load_sym {
                ($name:literal, $ty:ty) => {{
                    match GetProcAddress(hmod, concat!($name, "\0").as_ptr()) {
                        Some(p) => std::mem::transmute::<_, $ty>(p),
                        None => {
                            FreeLibrary(hmod);
                            return Err(anyhow!(
                                "Missing Wintun export '{}' in {} — ensure official wintun.dll 0.14.1 is used",
                                $name,
                                abs_dll_path.display()
                            ));
                        }
                    }
                }};
            }

            let fn_create_adapter = load_sym!("WintunCreateAdapter", FnCreateAdapter);
            let fn_open_adapter: Option<FnOpenAdapter> =
                GetProcAddress(hmod, b"WintunOpenAdapter\0".as_ptr())
                    .map(|p| std::mem::transmute::<_, FnOpenAdapter>(p));
            let fn_delete_driver: Option<FnDeleteDriver> =
                GetProcAddress(hmod, b"WintunDeleteDriver\0".as_ptr())
                    .map(|p| std::mem::transmute::<_, FnDeleteDriver>(p));
            let fn_close_adapter = load_sym!("WintunCloseAdapter", FnCloseAdapter);
            let fn_get_adapter_luid = load_sym!("WintunGetAdapterLUID", FnGetAdapterLuid);
            let fn_start_session = load_sym!("WintunStartSession", FnStartSession);
            let fn_end_session = load_sym!("WintunEndSession", FnEndSession);
            let fn_get_read_event = load_sym!("WintunGetReadWaitEvent", FnGetReadWaitEvent);
            let fn_receive_packet = load_sym!("WintunReceivePacket", FnReceivePacket);
            let fn_release_receive_packet =
                load_sym!("WintunReleaseReceivePacket", FnReleaseReceivePacket);
            let fn_allocate_send_packet =
                load_sym!("WintunAllocateSendPacket", FnAllocateSendPacket);
            let fn_send_packet = load_sym!("WintunSendPacket", FnSendPacket);

            let name_w: Vec<u16> = ADAPTER_NAME
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let alt_name_w: Vec<u16> = "Vortex-RS"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let type_w: Vec<u16> = "WireSock".encode_utf16().chain(std::iter::once(0)).collect();
            let alt_type_w: Vec<u16> = "Wintun".encode_utf16().chain(std::iter::once(0)).collect();

            // Deterministic GUID so Windows reuses the WireSock-RS NIC cleanly without spawning duplicate adapters
            let guid: [u8; 16] = [
                0x77, 0x53, 0x52, 0x53, 0x20, 0x26, 0x41, 0x44, 0x99, 0x10, 0x57, 0x69, 0x72, 0x65,
                0x53, 0x07,
            ];

            // Multi-stage resilient adapter acquisition:
            // Stage 0: Reuse existing WireSock-RS adapter or create with deterministic GUID
            // Stage 1: Purge stale/corrupt Wintun driver store state via WintunDeleteDriver + retry
            // Stage 2: Create with OS-assigned NULL GUID (bypasses broken GUID registry nodes on 2nd PCs)
            // Stage 3: Purge driver again + fallback to ("Vortex-RS", "Wintun", NULL)
            let mut adapter: *mut c_void = std::ptr::null_mut();
            let mut last_err: u32 = 0;
            let mut used_adapter_name = ADAPTER_NAME;

            for stage in 0..4 {
                match stage {
                    0 => {
                        used_adapter_name = ADAPTER_NAME;
                        if let Some(open_fn) = fn_open_adapter {
                            adapter = open_fn(name_w.as_ptr());
                        }
                        if adapter.is_null() {
                            adapter =
                                fn_create_adapter(name_w.as_ptr(), type_w.as_ptr(), guid.as_ptr());
                        }
                    }
                    1 => {
                        used_adapter_name = ADAPTER_NAME;
                        if let Some(del_fn) = fn_delete_driver {
                            let _ = del_fn();
                            std::thread::sleep(Duration::from_millis(750));
                        } else {
                            std::thread::sleep(Duration::from_millis(350));
                        }
                        adapter =
                            fn_create_adapter(name_w.as_ptr(), type_w.as_ptr(), guid.as_ptr());
                    }
                    2 => {
                        used_adapter_name = ADAPTER_NAME;
                        std::thread::sleep(Duration::from_millis(450));
                        adapter = fn_create_adapter(
                            name_w.as_ptr(),
                            type_w.as_ptr(),
                            std::ptr::null(),
                        );
                    }
                    _ => {
                        used_adapter_name = "Vortex-RS";
                        if let Some(del_fn) = fn_delete_driver {
                            let _ = del_fn();
                            std::thread::sleep(Duration::from_millis(850));
                        } else {
                            std::thread::sleep(Duration::from_millis(450));
                        }
                        adapter = fn_create_adapter(
                            alt_name_w.as_ptr(),
                            alt_type_w.as_ptr(),
                            std::ptr::null(),
                        );
                    }
                }

                if !adapter.is_null() {
                    break;
                }
                last_err = GetLastError();
            }

            if adapter.is_null() {
                FreeLibrary(hmod);
                return Err(anyhow!(
                    "WintunCreateAdapter failed (Win32 error {last_err}: {}) | DLL: {} ({arch_label})",
                    describe_wintun_win32_error(last_err),
                    abs_dll_path.display()
                ));
            }

            let mut luid: NET_LUID_LH = std::mem::zeroed();
            fn_get_adapter_luid(adapter, &mut luid);
            let mut if_idx: u32 = 0;
            for _ in 0..10 {
                if ConvertInterfaceLuidToIndex(&luid, &mut if_idx) == 0 && if_idx != 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
            let interface_index = if if_idx != 0 { Some(if_idx) } else { None };

            #[link(name = "iphlpapi")]
            extern "system" {
                fn ConvertInterfaceLuidToAlias(
                    interface_luid: *const NET_LUID_LH,
                    interface_alias: *mut u16,
                    length: usize,
                ) -> u32;
            }
            let mut alias_buf = [0u16; 257];
            let adapter_alias = if ConvertInterfaceLuidToAlias(
                &luid,
                alias_buf.as_mut_ptr(),
                alias_buf.len(),
            ) == 0
            {
                let nul_pos = alias_buf.iter().position(|&c| c == 0).unwrap_or(alias_buf.len());
                let decoded = String::from_utf16_lossy(&alias_buf[..nul_pos]).trim().to_string();
                if decoded.is_empty() {
                    used_adapter_name.to_string()
                } else {
                    decoded
                }
            } else {
                used_adapter_name.to_string()
            };

            // 8 MiB ring buffer capacity for high-throughput MASQUE & AmneziaWG downloads
            let mut session = fn_start_session(adapter, 0x80_0000);
            if session.is_null() {
                // Fallback to 4 MiB ring if low memory
                session = fn_start_session(adapter, 0x40_0000);
            }
            if session.is_null() {
                let err_code = GetLastError();
                fn_close_adapter(adapter);
                FreeLibrary(hmod);
                return Err(anyhow!(
                    "WintunStartSession failed (Win32 error {err_code}: {})",
                    describe_wintun_win32_error(err_code)
                ));
            }

            let read_event = fn_get_read_event(session);

            Ok(Self {
                hmod,
                adapter,
                session,
                read_event,
                interface_index,
                adapter_alias,
                fn_close_adapter,
                fn_end_session,
                fn_receive_packet,
                fn_release_receive_packet,
                fn_allocate_send_packet,
                fn_send_packet,
            })
        }
    }

    pub fn interface_index(&self) -> Option<u32> {
        self.interface_index
    }

    pub fn adapter_alias(&self) -> Option<&str> {
        Some(&self.adapter_alias)
    }

    /// Reads the next raw IPv4/IPv6 packet from the Windows Wintun ring buffer (with timeout in ms).
    pub fn receive_packet(&self, wait_ms: u32) -> Option<Vec<u8>> {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        unsafe {
            let mut size: u32 = 0;
            let ptr = (self.fn_receive_packet)(self.session, &mut size);
            if !ptr.is_null() {
                let slice = std::slice::from_raw_parts(ptr, size as usize);
                let out = slice.to_vec();
                (self.fn_release_receive_packet)(self.session, ptr);
                return Some(out);
            }
            if !self.read_event.is_null() {
                let wait_res = WaitForSingleObject(self.read_event, wait_ms);
                if wait_res == WAIT_OBJECT_0 {
                    let mut size2: u32 = 0;
                    let ptr2 = (self.fn_receive_packet)(self.session, &mut size2);
                    if !ptr2.is_null() {
                        let slice = std::slice::from_raw_parts(ptr2, size2 as usize);
                        let out = slice.to_vec();
                        (self.fn_release_receive_packet)(self.session, ptr2);
                        return Some(out);
                    }
                }
            }
            None
        }
    }

    /// Injects a decrypted raw IPv4/IPv6 packet back into the Windows TCP/IP stack via Wintun.
    pub fn send_packet(&self, packet: &[u8]) -> bool {
        if packet.is_empty() || packet.len() > 65535 {
            return false;
        }
        unsafe {
            let dst = (self.fn_allocate_send_packet)(self.session, packet.len() as u32);
            if dst.is_null() {
                return false;
            }
            std::ptr::copy_nonoverlapping(packet.as_ptr(), dst, packet.len());
            (self.fn_send_packet)(self.session, dst);
            true
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for WintunSession {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::FreeLibrary;
        unsafe {
            if !self.session.is_null() {
                (self.fn_end_session)(self.session);
            }
            if !self.adapter.is_null() {
                (self.fn_close_adapter)(self.adapter);
            }
            if !self.hmod.is_null() {
                FreeLibrary(self.hmod);
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub struct WintunSession;

#[cfg(not(target_os = "windows"))]
impl WintunSession {
    pub fn open(_dll_path: &std::path::Path) -> Result<Self> {
        Err(anyhow!("Wintun virtual adapter is only available on Windows"))
    }
    pub fn interface_index(&self) -> Option<u32> {
        None
    }
    pub fn adapter_alias(&self) -> Option<&str> {
        None
    }
    pub fn receive_packet(&self, _wait_ms: u32) -> Option<Vec<u8>> {
        None
    }
    pub fn send_packet(&self, _packet: &[u8]) -> bool {
        false
    }
}
