use crate::chaining::{ChainConfig, ExitNode};
use crate::scanner::{ScanMode, ScanResult, ScanTargetProtocol};
use anyhow::{anyhow, Result};
use base64::Engine;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

pub const WARP_DEFAULT_PEER_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrimaryProtocol {
    WireGuard,
    AmneziaWG,
    MasqueH2,
    MasqueH3,
}

impl Default for PrimaryProtocol {
    fn default() -> Self {
        Self::AmneziaWG
    }
}

impl PrimaryProtocol {
    pub fn label(&self) -> &'static str {
        match self {
            Self::WireGuard => "WireGuard",
            Self::AmneziaWG => "AmneziaWG",
            Self::MasqueH2 => "MASQUE H2",
            Self::MasqueH3 => "MASQUE H3",
        }
    }

    pub fn is_masque(&self) -> bool {
        matches!(self, Self::MasqueH2 | Self::MasqueH3)
    }
}

/// Top-level connection mode giving the user complete freedom to switch between:
/// - `FullTunnel`: System-wide Wintun NIC tunnel (routes all system traffic)
/// - `SplitTunnel`: Isolated WireSock-style Split Tunnel (NO global Wintun NIC in `ncpa.cpl`, zero OS disruption)
/// - `LocalProxyOnly`: Pure `127.0.0.1:10808` mixed SOCKS5 + HTTP CONNECT proxy (zero Wintun, zero Admin required)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionMode {
    FullTunnel,
    SplitTunnel,
    LocalProxyOnly,
}

impl Default for ConnectionMode {
    fn default() -> Self {
        Self::FullTunnel
    }
}

impl ConnectionMode {
    pub const ALL: [Self; 3] = [Self::FullTunnel, Self::SplitTunnel, Self::LocalProxyOnly];

    pub fn label(&self) -> &'static str {
        match self {
            Self::FullTunnel => "Full Tunnel (Wintun)",
            Self::SplitTunnel => "Split Tunnel (Selected Apps · WinDivert)",
            Self::LocalProxyOnly => "Local Proxy Only (No NIC)",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::FullTunnel => "Full Tunnel",
            Self::SplitTunnel => "Split Tunnel",
            Self::LocalProxyOnly => "Local Proxy",
        }
    }

    pub fn uses_wintun(&self) -> bool {
        matches!(self, Self::FullTunnel)
    }

    pub fn uses_windivert(&self) -> bool {
        matches!(self, Self::SplitTunnel)
    }
}

/// Supported AmneziaWG protocol versions (`1`, `1.5`, `2`, and `3.1`) integrated with the WireSock Core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AmneziaVersion {
    /// Amnezia 1 (`AWG 1.0`): Junk bursts (`Jc/Jmin/Jmax`) + `S1/S2` padding + `H1..H4` headers.
    Awg10,
    /// Amnezia 1.5 (`AWG 1.5`): Adds CPS signature init packets (`I1..I5` with `<b 0x..>`, `<r N>`, `<t>`, `<c>`).
    #[serde(alias = "WarpIranStealth")]
    Awg15,
    /// Amnezia 2 (`AWG 2.0`): Adds `S3/S4` cookie & transport padding + ranged `H1..H4` + multi-CPS (`I1..I3`).
    Awg20,
    /// Amnezia 3.1 (`AWG 3.1`): Adaptive 5-stage CPS (`I1..I5`: QUICv2/STUN/DTLS/DNS) + staggered anti-DPI jitter + WireSock decoy keepalive.
    Awg31,
}

impl Default for AmneziaVersion {
    fn default() -> Self {
        Self::Awg31
    }
}

impl AmneziaVersion {
    pub const ALL: [Self; 4] = [Self::Awg10, Self::Awg15, Self::Awg20, Self::Awg31];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Awg10 => "Amnezia 1 (AWG 1.0)",
            Self::Awg15 => "Amnezia 1.5 (CPS)",
            Self::Awg20 => "Amnezia 2 (Ranged H + S3/S4)",
            Self::Awg31 => "Amnezia 3.1 (Adaptive Stealth)",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Awg10 => "Amnezia 1",
            Self::Awg15 => "Amnezia 1.5",
            Self::Awg20 => "Amnezia 2",
            Self::Awg31 => "Amnezia 3.1",
        }
    }

    pub fn version_tag(&self) -> &'static str {
        match self {
            Self::Awg10 => "1",
            Self::Awg15 => "1.5",
            Self::Awg20 => "2",
            Self::Awg31 => "3.1",
        }
    }

    pub fn as_conf_value(&self) -> &'static str {
        match self {
            Self::Awg10 => "awg-1.0",
            Self::Awg15 => "awg-1.5",
            Self::Awg20 => "awg-2.0",
            Self::Awg31 => "awg-3.1",
        }
    }

    pub fn from_conf_value(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "awg-1.0" | "awg1" | "1" | "1.0" | "v1" | "warp-stealth-fast" => Self::Awg10,
            "awg-1.5" | "awg15" | "1.5" | "v1.5" | "cps" | "warp-stealth" | "warp-stealth-quic"
            | "warp-stealth-dns" => Self::Awg15,
            "awg-2.0" | "awg2" | "2" | "2.0" | "v2" | "warp-stealth-heavy" => Self::Awg20,
            "awg-3.1" | "awg31" | "awg3" | "3.1" | "3" | "v3.1" | "v3" => Self::Awg31,
            _ => Self::Awg31,
        }
    }

    pub fn supports_ranged_headers(&self) -> bool {
        matches!(self, Self::Awg20 | Self::Awg31)
    }
}

/// PattN-compatible connection opener methods for MASQUE H2 / H3 traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MasqueOpener {
    Auto,
    Stun,
    QuicV2,
    DnsPrime,
    TlsFragment,
    Off,
}

impl Default for MasqueOpener {
    fn default() -> Self {
        Self::Auto
    }
}

impl MasqueOpener {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Auto => "Auto (STUN + QUIC v2)",
            Self::Stun => "STUN Binding",
            Self::QuicV2 => "QUIC v2 Initial",
            Self::DnsPrime => "DNS Prime",
            Self::TlsFragment => "TLS Fragment (H2)",
            Self::Off => "Off",
        }
    }

    pub fn as_conf_value(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Stun => "stun",
            Self::QuicV2 => "quic-v2",
            Self::DnsPrime => "dns",
            Self::TlsFragment => "tls-fragment",
            Self::Off => "off",
        }
    }

    pub fn from_conf_value(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "stun" => Self::Stun,
            "quic-v2" | "quicv2" => Self::QuicV2,
            "dns" | "dns-prime" => Self::DnsPrime,
            "tls-fragment" | "fragment" => Self::TlsFragment,
            "off" | "none" => Self::Off,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MasquePattNConfig {
    pub sni: String,
    pub opener: MasqueOpener,
    pub stun_server: String,
    pub opener_packets: u8,
    pub alpn: String,
    pub tls_fragment_len: u16,
    pub tls_fragment_delay_ms: u16,
}

impl Default for MasquePattNConfig {
    fn default() -> Self {
        Self {
            sni: "consumer-masque.cloudflareclient.com".into(),
            opener: MasqueOpener::Auto,
            stun_server: "stun.cloudflare.com:3478".into(),
            opener_packets: 3,
            alpn: "h3,h2".into(),
            tls_fragment_len: 40,
            tls_fragment_delay_ms: 15,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitAppMode {
    AllApps,
    AllowedOnly,
    DisallowedBypass,
}

impl Default for SplitAppMode {
    fn default() -> Self {
        Self::DisallowedBypass
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AmneziaParams {
    pub version: AmneziaVersion,
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    /// Handshake Initiation prefix padding (AWG 1.0/1.5/2.0/3.1)
    pub s1: u16,
    /// Handshake Response prefix padding (AWG 1.0/1.5/2.0/3.1)
    pub s2: u16,
    /// Cookie Reply prefix padding (AWG 2.0/3.1)
    pub s3: u16,
    /// Transport Data prefix padding (AWG 2.0/3.1)
    pub s4: u16,
    /// Message type header IDs (min bound when AWG 2.0/3.1 ranged headers are used)
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
    /// Optional AWG 2.0 / 3.1 upper bounds for ranged headers (`hN..=hN_max`; 0 = exact `hN`)
    pub h1_max: u32,
    pub h2_max: u32,
    pub h3_max: u32,
    pub h4_max: u32,
    /// Amnezia 1.5 / 2 / 3.1 CPS signature packets (`I1`..`I5`)
    pub i1: String,
    pub i2: String,
    pub i3: String,
    pub i4: String,
    pub i5: String,
    /// Staggered inter-packet anti-DPI jitter in milliseconds (AWG 1.5/2/3.1)
    pub packet_jitter_ms: u16,
    /// Idle anti-DPI decoy/keepalive cadence in seconds (WireSock Core + AWG 2/3.1; 0 = off)
    pub decoy_keepalive_secs: u16,
}

impl Default for AmneziaParams {
    fn default() -> Self {
        Self::for_version(AmneziaVersion::Awg31, true)
    }
}

impl AmneziaParams {
    /// Builds the authentic preset for Amnezia `1`, `1.5`, `2`, or `3.1`.
    /// When `is_warp_peer` is true, keeps wire framing (`S1..S4=0, H1..H4=1..4`) 100% compatible
    /// with Cloudflare WARP while applying each version's exact Junk / CPS / Jitter / Decoy profile.
    pub fn for_version(ver: AmneziaVersion, is_warp_peer: bool) -> Self {
        let mut p = match ver {
            AmneziaVersion::Awg10 => Self::preset_awg_1_0(),
            AmneziaVersion::Awg15 => Self::preset_awg_1_5_quic(),
            AmneziaVersion::Awg20 => Self::preset_awg_2_0(),
            AmneziaVersion::Awg31 => Self::preset_awg_3_1(),
        };
        if is_warp_peer {
            p = p.warp_compatible_copy();
        }
        p
    }

    /// Amnezia 1 (`AWG 1.0`): Classic junk burst (`Jc/Jmin/Jmax`) + `S1/S2` + `H1..H4`.
    pub fn preset_awg_1_0() -> Self {
        Self {
            version: AmneziaVersion::Awg10,
            jc: 4,
            jmin: 40,
            jmax: 72,
            s1: 24,
            s2: 36,
            s3: 0,
            s4: 0,
            h1: 1029384756,
            h2: 1129384757,
            h3: 1229384758,
            h4: 1329384759,
            h1_max: 0,
            h2_max: 0,
            h3_max: 0,
            h4_max: 0,
            i1: String::new(),
            i2: String::new(),
            i3: String::new(),
            i4: String::new(),
            i5: String::new(),
            packet_jitter_ms: 0,
            decoy_keepalive_secs: 0,
        }
    }

    /// Amnezia 1.5 (`AWG 1.5` CPS-QUIC): Disguises initial UDP packets as QUIC v1 Initial + junk burst.
    pub fn preset_awg_1_5_quic() -> Self {
        Self {
            version: AmneziaVersion::Awg15,
            jc: 5,
            jmin: 48,
            jmax: 112,
            s1: 28,
            s2: 44,
            s3: 0,
            s4: 0,
            h1: 1442190101,
            h2: 1542190102,
            h3: 1642190103,
            h4: 1742190104,
            h1_max: 0,
            h2_max: 0,
            h3_max: 0,
            h4_max: 0,
            i1: "<b 0xc70000000108><r 16><t><r 64>".into(),
            i2: String::new(),
            i3: String::new(),
            i4: String::new(),
            i5: String::new(),
            packet_jitter_ms: 2,
            decoy_keepalive_secs: 0,
        }
    }

    /// Amnezia 1.5 (`AWG 1.5` CPS-DNS/DTLS): Mimics DNS query + DTLS ClientHello before handshake.
    pub fn preset_awg_1_5_dns() -> Self {
        Self {
            version: AmneziaVersion::Awg15,
            jc: 5,
            jmin: 42,
            jmax: 96,
            s1: 18,
            s2: 32,
            s3: 0,
            s4: 0,
            h1: 1811223344,
            h2: 1911223345,
            h3: 2011223346,
            h4: 2111223347,
            h1_max: 0,
            h2_max: 0,
            h3_max: 0,
            h4_max: 0,
            i1: "<r 2><b 0x010000010000000000000a636c6f7564666c61726503636f6d0000010001>".into(),
            i2: "<b 0x16fefd0000000000000000><r 32>".into(),
            i3: String::new(),
            i4: String::new(),
            i5: String::new(),
            packet_jitter_ms: 2,
            decoy_keepalive_secs: 0,
        }
    }

    /// Amnezia 2 (`AWG 2.0`): Adds `S3/S4`, ranged `H1..H4`, multi-CPS (`I1..I3`), and anti-DPI decoy keepalive.
    pub fn preset_awg_2_0() -> Self {
        Self {
            version: AmneziaVersion::Awg20,
            jc: 6,
            jmin: 56,
            jmax: 168,
            s1: 32,
            s2: 48,
            s3: 16,
            s4: 12,
            h1: 1000001000,
            h2: 1200001000,
            h3: 1400001000,
            h4: 1600001000,
            h1_max: 1099999999,
            h2_max: 1299999999,
            h3_max: 1499999999,
            h4_max: 1699999999,
            i1: "<b 0xc00000000108><r 24><t><r 48>".into(),
            i2: "<b 0xd06b3343cf08><r 32><c>".into(),
            i3: "<r 2><b 0x01000001000000000000><r 18>".into(),
            i4: String::new(),
            i5: String::new(),
            packet_jitter_ms: 4,
            decoy_keepalive_secs: 18,
        }
    }

    /// Amnezia 3.1 (`AWG 3.1`): Full 5-stage adaptive CPS (QUIC v2 + STUN + DTLS + DNS + entropy burst),
    /// staggered inter-packet jitter, wider junk entropy, and WireSock Core decoy keepalive.
    pub fn preset_awg_3_1() -> Self {
        Self {
            version: AmneziaVersion::Awg31,
            jc: 8,
            jmin: 64,
            jmax: 280,
            s1: 36,
            s2: 52,
            s3: 20,
            s4: 16,
            h1: 1100001000,
            h2: 1300001000,
            h3: 1500001000,
            h4: 1700001000,
            h1_max: 1199999999,
            h2_max: 1399999999,
            h3_max: 1599999999,
            h4_max: 1799999999,
            i1: "<b 0xd06b3343cf08><r 24><t><r 56>".into(),
            i2: "<b 0x000100002112a442><r 12>".into(),
            i3: "<b 0x16fefd0000000000000000><r 36>".into(),
            i4: "<r 2><b 0x010000010000000000000a636c6f7564666c61726503636f6d0000010001>".into(),
            i5: "<r 32><t><c>".into(),
            packet_jitter_ms: 8,
            decoy_keepalive_secs: 12,
        }
    }

    /// Returns a Cloudflare WARP-compatible copy preserving the Amnezia version (`1`, `1.5`, `2`, `3.1`),
    /// `Jc/Jmin/Jmax`, `I1..I5` CPS, jitter, and WireSock decoy keepalive while resetting wire framing
    /// (`S1..S4=0, H1..H4=1..4`) so Cloudflare WARP servers never reject the handshake.
    pub fn warp_compatible_copy(&self) -> Self {
        let mut copy = self.clone();
        copy.s1 = 0;
        copy.s2 = 0;
        copy.s3 = 0;
        copy.s4 = 0;
        copy.h1 = 1;
        copy.h2 = 2;
        copy.h3 = 3;
        copy.h4 = 4;
        copy.h1_max = 0;
        copy.h2_max = 0;
        copy.h3_max = 0;
        copy.h4_max = 0;
        if copy.jc == 0 {
            copy.jc = 4;
            copy.jmin = 40;
            copy.jmax = 100;
        }
        copy
    }

    /// Applies an optimal Amnezia version/profile discovered by the built-in VorteX / AmneziaWG Scanner.
    pub fn apply_scan_profile(&mut self, profile: &str, is_warp_peer: bool) {
        self.apply_scan_profile_with_sni(profile, is_warp_peer, None);
    }

    /// Applies a scanned Amnezia version/profile along with VorteX-style TLS/QUIC/DNS CPS decoys
    /// (`Jc=8, Jmin=70, Jmax=180` + authentic TLS ClientHello `I1` / QUIC `I2` / DNS `I3`).
    pub fn apply_scan_profile_with_sni(
        &mut self,
        profile: &str,
        is_warp_peer: bool,
        sni: Option<&str>,
    ) {
        let ver = AmneziaVersion::from_conf_value(profile);
        let lower = profile.trim().to_ascii_lowercase();
        if lower == "awg-1.5-dns" || lower == "warp-stealth-dns" {
            let mut p = Self::preset_awg_1_5_dns();
            if is_warp_peer {
                p = p.warp_compatible_copy();
            }
            *self = p;
            return;
        }
        let prev_custom_framing = !is_warp_peer && self.has_custom_framing();
        let prev_s = (self.s1, self.s2, self.s3, self.s4);
        let prev_h = (self.h1, self.h2, self.h3, self.h4);
        let prev_h_max = (self.h1_max, self.h2_max, self.h3_max, self.h4_max);

        let mut p = Self::for_version(ver, is_warp_peer);
        if prev_custom_framing {
            p.s1 = prev_s.0;
            p.s2 = prev_s.1;
            p.s3 = prev_s.2;
            p.s4 = prev_s.3;
            p.h1 = prev_h.0;
            p.h2 = prev_h.1;
            p.h3 = prev_h.2;
            p.h4 = prev_h.3;
            p.h1_max = prev_h_max.0;
            p.h2_max = prev_h_max.1;
            p.h3_max = prev_h_max.2;
            p.h4_max = prev_h_max.3;
        }
        let decoy_sni = sni
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::scanner::DEFAULT_MASQUE_SNI);
        match ver {
            AmneziaVersion::Awg10 => {
                p.i1.clear();
                p.i2.clear();
                p.i3.clear();
                p.i4.clear();
                p.i5.clear();
            }
            AmneziaVersion::Awg15 => {
                p.i1 = crate::scanner::build_tls_sni_cps_i1(decoy_sni);
                p.i2.clear();
                p.i3.clear();
                p.i4.clear();
                p.i5.clear();
            }
            AmneziaVersion::Awg20 => {
                p.i1 = crate::scanner::build_tls_sni_cps_i1(decoy_sni);
                p.i2 = crate::scanner::build_quic_cps_i2(decoy_sni);
                p.i3 = crate::scanner::build_dns_cps_i3(decoy_sni);
                p.i4.clear();
                p.i5.clear();
            }
            AmneziaVersion::Awg31 => {
                p.jc = crate::scanner::VORTEX_AWG_JC;
                p.jmin = crate::scanner::VORTEX_AWG_JMIN;
                p.jmax = crate::scanner::VORTEX_AWG_JMAX;
                p.i1 = crate::scanner::build_tls_sni_cps_i1(decoy_sni);
                p.i2 = crate::scanner::build_quic_cps_i2(decoy_sni);
                p.i3 = crate::scanner::build_dns_cps_i3(decoy_sni);
                p.i4 = "<b 0x16fefd0000000000000000><r 36>".into();
                p.i5 = "<r 32><t><c>".into();
            }
        }
        *self = p;
    }

    pub fn apply_version_preset(&mut self, ver: AmneziaVersion, is_warp_peer: bool) {
        *self = Self::for_version(ver, is_warp_peer);
    }

    /// Returns true if wire-level padding (`S1..S4`) or custom/ranged header rewriting (`H1..H4`) is active.
    pub fn has_custom_framing(&self) -> bool {
        self.s1 > 0
            || self.s2 > 0
            || self.s3 > 0
            || self.s4 > 0
            || self.h1 != 1
            || self.h2 != 2
            || self.h3 != 3
            || self.h4 != 4
            || self.h1_max > self.h1
            || self.h2_max > self.h2
            || self.h3_max > self.h3
            || self.h4_max > self.h4
    }

    pub fn cps_specs(&self) -> [&str; 5] {
        [
            self.i1.as_str(),
            self.i2.as_str(),
            self.i3.as_str(),
            self.i4.as_str(),
            self.i5.as_str(),
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SplitTunnelRules {
    pub app_mode: SplitAppMode,
    pub allowed_apps: Vec<String>,
    pub disallowed_apps: Vec<String>,
    pub allowed_folders: Vec<String>,
    pub disallowed_folders: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub disallowed_ips: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub disallowed_domains: Vec<String>,
}

impl Default for SplitTunnelRules {
    fn default() -> Self {
        Self {
            app_mode: SplitAppMode::DisallowedBypass,
            allowed_apps: vec!["chrome".into(), "firefox".into(), "Telegram".into()],
            disallowed_apps: vec!["steam".into(), "IDMan".into()],
            allowed_folders: vec![],
            disallowed_folders: vec![],
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            disallowed_ips: vec![
                "10.0.0.0/8".into(),
                "172.16.0.0/12".into(),
                "192.168.0.0/16".into(),
            ],
            allowed_domains: vec![],
            disallowed_domains: vec!["ir".into(), "local".into()],
        }
    }
}

impl SplitTunnelRules {
    pub fn parsed_allowed_nets(&self) -> Vec<IpNet> {
        self.allowed_ips
            .iter()
            .filter_map(|s| parse_ip_or_cidr(s))
            .collect()
    }

    /// Returns only explicit non-wildcard allowed IPs/CIDRs (prefix > 0, excluding `0.0.0.0/0` and `::/0`).
    pub fn explicit_allowed_nets(&self) -> Vec<IpNet> {
        self.parsed_allowed_nets()
            .into_iter()
            .filter(|net| net.prefix_len() > 0)
            .collect()
    }

    pub fn parsed_disallowed_nets(&self) -> Vec<IpNet> {
        self.disallowed_ips
            .iter()
            .filter_map(|s| parse_ip_or_cidr(s))
            .collect()
    }

    pub fn add_unique(list: &mut Vec<String>, item: String) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !list.iter().any(|x| x.trim().to_ascii_lowercase() == lower) {
            list.push(trimmed.to_string());
        }
    }

    /// Returns `true` when per-process / per-folder Split Tunneling rules must be evaluated on Wintun packets.
    /// In `AllowedOnly` mode this is ALWAYS `true` so unselected apps never leak into the tunnel even when lists are empty.
    pub fn needs_process_lookup(&self) -> bool {
        match self.app_mode {
            SplitAppMode::AllApps => false,
            SplitAppMode::AllowedOnly => true,
            SplitAppMode::DisallowedBypass => {
                !self.disallowed_apps.is_empty() || !self.disallowed_folders.is_empty()
            }
        }
    }

    /// Evaluates whether an explicit request to our local SOCKS5/HTTP proxy (`127.0.0.1:10808`)
    /// should be tunneled when Windows System Proxy is NOT globally forcing other apps through it.
    /// Still respects local/loopback, `disallowed_domains`, and `disallowed_ips`.
    pub fn should_tunnel_local_proxy(
        &self,
        dst_ip: Option<IpAddr>,
        dst_domain: Option<&str>,
    ) -> bool {
        if let Some(ip) = dst_ip {
            if is_local_or_special_ip(ip) {
                return false;
            }
            for net in self.parsed_disallowed_nets() {
                if net.contains(&ip) {
                    return false;
                }
            }
        }
        if let Some(domain) = dst_domain {
            let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty() || lower == "localhost" || lower.ends_with(".localhost") {
                return false;
            }
            if self.disallowed_domains.iter().any(|d| {
                let rule = d.trim().trim_start_matches('.').to_ascii_lowercase();
                !rule.is_empty() && (lower == rule || lower.ends_with(&format!(".{rule}")))
            }) {
                return false;
            }
        }
        true
    }

    /// Evaluates domain-based proxy requests against the full process ancestry chain `[self, parent, ...]`.
    pub fn should_tunnel_domain_chain(&self, proc_chain: &[String], domain: &str) -> bool {
        let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() || lower == "localhost" || lower.ends_with(".localhost") {
            return false;
        }

        if self.disallowed_domains.iter().any(|d| {
            let rule = d.trim().trim_start_matches('.').to_ascii_lowercase();
            !rule.is_empty() && (lower == rule || lower.ends_with(&format!(".{rule}")))
        }) {
            return false;
        }

        if self.app_mode != SplitAppMode::AllowedOnly && !self.allowed_domains.is_empty() {
            let matched = self.allowed_domains.iter().any(|d| {
                let rule = d.trim().trim_start_matches('.').to_ascii_lowercase();
                !rule.is_empty() && (lower == rule || lower.ends_with(&format!(".{rule}")))
            });
            if matched {
                return true;
            }
        }

        self.should_tunnel_app_chain(proc_chain)
    }

    /// Evaluates WireSock split-tunneling policy for an outbound IP flow against a process ancestry chain
    /// `[self_exe, parent_exe, grandparent_exe, ...]`, matching apps, child/helper processes, and folders.
    pub fn should_tunnel_chain(
        &self,
        proc_chain: &[String],
        dst_ip: IpAddr,
        dst_domain: Option<&str>,
    ) -> bool {
        if is_local_or_special_ip(dst_ip) {
            return false;
        }

        if let Some(domain) = dst_domain {
            let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if self.disallowed_domains.iter().any(|d| {
                let rule = d.trim().trim_start_matches('.').to_ascii_lowercase();
                !rule.is_empty() && (lower == rule || lower.ends_with(&format!(".{rule}")))
            }) {
                return false;
            }
            if self.app_mode != SplitAppMode::AllowedOnly && !self.allowed_domains.is_empty() {
                let matched = self.allowed_domains.iter().any(|d| {
                    let rule = d.trim().trim_start_matches('.').to_ascii_lowercase();
                    !rule.is_empty() && (lower == rule || lower.ends_with(&format!(".{rule}")))
                });
                if matched {
                    return true;
                }
            }
        }

        for net in self.parsed_disallowed_nets() {
            if net.contains(&dst_ip) {
                return false;
            }
        }

        if self.app_mode == SplitAppMode::AllowedOnly {
            let explicit_nets = self.explicit_allowed_nets();
            if !explicit_nets.is_empty() && explicit_nets.iter().any(|net| net.contains(&dst_ip)) {
                return true;
            }
            return self.should_tunnel_app_chain(proc_chain);
        }

        let allowed_nets = self.parsed_allowed_nets();
        if !allowed_nets.is_empty() && !allowed_nets.iter().any(|net| net.contains(&dst_ip)) {
            return false;
        }

        self.should_tunnel_app_chain(proc_chain)
    }

    /// Fast PID-cached Split Tunnel evaluation for WinDivert packets using a pre-evaluated `is_allowed_app`.
    pub fn should_tunnel_ip_or_app(&self, is_allowed_app: bool, dst_ip: IpAddr) -> bool {
        if is_local_or_special_ip(dst_ip) {
            return false;
        }
        for net in self.parsed_disallowed_nets() {
            if net.contains(&dst_ip) {
                return false;
            }
        }
        if self.app_mode == SplitAppMode::AllowedOnly {
            let explicit_nets = self.explicit_allowed_nets();
            if !explicit_nets.is_empty() && explicit_nets.iter().any(|net| net.contains(&dst_ip)) {
                return true;
            }
            return is_allowed_app;
        }
        let allowed_nets = self.parsed_allowed_nets();
        if !allowed_nets.is_empty() && !allowed_nets.iter().any(|net| net.contains(&dst_ip)) {
            return false;
        }
        is_allowed_app
    }

    /// Evaluates per-app & folder rules across an entire process ancestry chain `[self, parent, ...]`.
    /// Child/helper/background processes spawned by an allowed app or folder inherit its tunnel rule!
    pub fn should_tunnel_app_chain(&self, proc_chain: &[String]) -> bool {
        match self.app_mode {
            SplitAppMode::AllApps => true,
            SplitAppMode::AllowedOnly => {
                if self.allowed_apps.is_empty() && self.allowed_folders.is_empty() {
                    return false;
                }
                if proc_chain.is_empty() {
                    return false;
                }
                proc_chain.iter().any(|p| {
                    Self::matches_app_or_folder(p, &self.allowed_apps, &self.allowed_folders)
                })
            }
            SplitAppMode::DisallowedBypass => {
                if self.disallowed_apps.is_empty() && self.disallowed_folders.is_empty() {
                    return true;
                }
                if proc_chain.is_empty() {
                    return true;
                }
                !proc_chain.iter().any(|p| {
                    Self::matches_app_or_folder(p, &self.disallowed_apps, &self.disallowed_folders)
                })
            }
        }
    }

    #[allow(dead_code)]
    pub fn should_tunnel_app(&self, process_path: Option<&str>) -> bool {
        match process_path {
            Some(p) => self.should_tunnel_app_chain(&[p.to_string()]),
            None => self.should_tunnel_app_chain(&[]),
        }
    }

    fn normalize_win_match_path(raw: &str) -> String {
        let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
        let stripped = trimmed
            .strip_prefix(r"\\?\UNC\")
            .or_else(|| trimmed.strip_prefix(r"\\?\"))
            .or_else(|| trimmed.strip_prefix(r"\??\"))
            .unwrap_or(trimmed);
        let mut norm = stripped.replace('/', "\\").to_ascii_lowercase();
        while norm.contains("\\\\") {
            norm = norm.replace("\\\\", "\\");
        }
        norm
    }

    pub fn matches_app_or_folder(proc_path: &str, apps: &[String], folders: &[String]) -> bool {
        let norm_proc = Self::normalize_win_match_path(proc_path);
        if norm_proc.is_empty() {
            return false;
        }
        let norm_no_exe = norm_proc.strip_suffix(".exe").unwrap_or(&norm_proc);
        let proc_base_with_ext = norm_proc.rsplit('\\').next().unwrap_or(&norm_proc);
        let proc_base = norm_no_exe.rsplit('\\').next().unwrap_or(norm_no_exe);

        // 1. Check folder prefixes (Folder Tunneling: matches every .exe inside the folder & all subfolders,
        //    plus gracefully handles an exact .exe path pasted into the folder list)
        let in_folder = folders.iter().any(|folder| {
            let norm_folder_raw = Self::normalize_win_match_path(folder);
            let norm_folder_trim = norm_folder_raw.trim_end_matches('\\');
            if norm_folder_trim.is_empty() {
                return false;
            }
            if norm_proc == norm_folder_trim || norm_no_exe == norm_folder_trim {
                return true;
            }
            let prefix = format!("{norm_folder_trim}\\");
            norm_proc.starts_with(&prefix)
        });
        if in_folder {
            return true;
        }

        // 2. Check individual app executable names (case-insensitive, with or without .exe),
        //    explicit full paths, or folder paths entered in the app list
        apps.iter().any(|entry| {
            let norm_rule_raw = Self::normalize_win_match_path(entry);
            let norm_rule_trim = norm_rule_raw.trim_end_matches('\\');
            let norm_rule = norm_rule_trim
                .strip_suffix(".exe")
                .unwrap_or(norm_rule_trim);
            if norm_rule.is_empty() {
                return false;
            }
            if norm_rule.contains('\\') {
                norm_no_exe == norm_rule
                    || norm_proc == norm_rule_trim
                    || norm_proc.starts_with(&format!("{norm_rule_trim}\\"))
            } else {
                proc_base == norm_rule || proc_base_with_ext == norm_rule_trim
            }
        })
    }
}

fn parse_ip_or_cidr(s: &str) -> Option<IpNet> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(net) = IpNet::from_str(trimmed) {
        return Some(net);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(IpNet::from(ip));
    }
    None
}

fn is_local_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_multicast() || v6.is_unspecified(),
    }
}

fn parse_h_value_or_range(val: &str) -> Option<(u32, u32)> {
    let t = val.trim();
    if let Some((a, b)) = t.split_once('-') {
        let min_v = a.trim().parse::<u32>().ok()?;
        let max_v = b.trim().parse::<u32>().ok()?;
        if max_v >= min_v {
            return Some((min_v, max_v));
        }
    }
    let single = t.parse::<u32>().ok()?;
    Some((single, 0))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WireSockConfig {
    pub profile_name: String,
    pub connection_mode: ConnectionMode,
    pub protocol: PrimaryProtocol,
    pub private_key: String,
    pub address: String,
    pub dns: String,
    pub mtu: u16,
    pub public_key: String,
    pub preshared_key: String,
    pub endpoint: String,
    pub persistent_keepalive: u16,
    pub warp_license: String,
    pub warp_client_id: String,
    /// Built-in mixed SOCKS5 + HTTP/HTTPS CONNECT local proxy (`127.0.0.1:10808`), enabled by default.
    pub local_proxy_enabled: bool,
    pub local_proxy_port: u16,
    /// Independent On/Off switch for Split Tunneling rules.
    pub split_enabled: bool,
    /// If Wintun adapter fails on a secondary PC (missing privileges, Defender block, driver error),
    /// automatically fall back to pure-Rust No-Wintun Local Proxy (`127.0.0.1:10808`) instead of failing.
    pub auto_fallback_local_proxy: bool,
    /// UI theme preference (Dark mode matches AI Studio preview by default; switchable anytime).
    pub dark_mode: bool,
    pub masque: MasquePattNConfig,
    pub amnezia: AmneziaParams,
    pub split: SplitTunnelRules,
}

impl Default for WireSockConfig {
    fn default() -> Self {
        Self {
            profile_name: "Vortex-RS".into(),
            connection_mode: ConnectionMode::FullTunnel,
            protocol: PrimaryProtocol::AmneziaWG,
            private_key: String::new(),
            address: "172.16.0.2/32, 2606:4700:110:8a36:df92:102a:9602:fa18/128".into(),
            dns: "1.1.1.1, 8.8.8.8".into(),
            mtu: 1280,
            public_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".into(),
            preshared_key: String::new(),
            endpoint: "162.159.192.1:2408".into(),
            persistent_keepalive: 15,
            warp_license: String::new(),
            warp_client_id: String::new(),
            local_proxy_enabled: true,
            local_proxy_port: 10808,
            split_enabled: false,
            auto_fallback_local_proxy: true,
            dark_mode: true,
            masque: MasquePattNConfig::default(),
            amnezia: AmneziaParams::default(),
            split: SplitTunnelRules::default(),
        }
    }
}

impl WireSockConfig {
    /// Returns true when the configured peer is Cloudflare WARP (or unset, defaulting to WARP).
    pub fn is_cloudflare_warp_peer(&self) -> bool {
        let pk = self.public_key.trim();
        pk.is_empty() || pk == WARP_DEFAULT_PEER_PUBKEY
    }

    /// Decodes Cloudflare WARP's 3-byte `client_id` reserved header (e.g. Base64 `"ABC="` -> `[r0, r1, r2]`).
    /// Returns `None` for standard non-WARP WireGuard servers.
    pub fn warp_reserved_bytes(&self) -> Option<[u8; 3]> {
        let raw = self.warp_client_id.trim();
        if raw.is_empty() {
            return None;
        }
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(raw) {
            if bytes.len() >= 3 {
                return Some([bytes[0], bytes[1], bytes[2]]);
            }
        }
        let nums: Vec<u8> = raw
            .split(',')
            .filter_map(|s| s.trim().parse::<u8>().ok())
            .collect();
        if nums.len() == 3 {
            return Some([nums[0], nums[1], nums[2]]);
        }
        None
    }

    /// Parses a WireGuard / AmneziaWG (1.0/1.5/2.0/3.1) / MASQUE / WireSock `.conf` file including `#@ws:` directives.
    pub fn parse_conf(input: &str) -> Result<Self> {
        let mut cfg = Self::default();
        cfg.amnezia = AmneziaParams {
            version: AmneziaVersion::Awg10,
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
            h1_max: 0,
            h2_max: 0,
            h3_max: 0,
            h4_max: 0,
            i1: String::new(),
            i2: String::new(),
            i3: String::new(),
            i4: String::new(),
            i5: String::new(),
            packet_jitter_ms: 0,
            decoy_keepalive_secs: 0,
        };
        cfg.split.allowed_apps.clear();
        cfg.split.disallowed_apps.clear();
        cfg.split.allowed_folders.clear();
        cfg.split.disallowed_folders.clear();
        cfg.split.allowed_ips.clear();
        cfg.split.disallowed_ips.clear();
        cfg.split.allowed_domains.clear();
        cfg.split.disallowed_domains.clear();

        let mut section = String::new();
        let mut saw_amnezia = false;
        let mut explicit_awg_ver = false;
        let mut saw_cps = false;
        let mut saw_awg2 = false;

        for raw_line in input.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let effective = if let Some(rest) = trimmed.strip_prefix("#@ws:") {
                rest.trim()
            } else if trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            } else {
                trimmed
            };

            if effective.starts_with('[') && effective.ends_with(']') {
                section = effective[1..effective.len() - 1].trim().to_ascii_lowercase();
                continue;
            }

            let Some((k, v)) = effective.split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();

            match section.as_str() {
                "interface" => match key.as_str() {
                    "privatekey" => cfg.private_key = val.to_string(),
                    "address" => cfg.address = val.to_string(),
                    "dns" => cfg.dns = val.to_string(),
                    "reserved" | "clientid" => cfg.warp_client_id = val.to_string(),
                    "mtu" => {
                        if let Ok(m) = val.parse::<u16>() {
                            cfg.mtu = m;
                        }
                    }
                    "mode" => match val.to_ascii_lowercase().as_str() {
                        "masque-h2" | "h2" => cfg.protocol = PrimaryProtocol::MasqueH2,
                        "masque" | "masque-h3" | "h3" => cfg.protocol = PrimaryProtocol::MasqueH3,
                        "wireguard" | "wg" => cfg.protocol = PrimaryProtocol::WireGuard,
                        "amneziawg" | "awg" => cfg.protocol = PrimaryProtocol::AmneziaWG,
                        _ => {}
                    },
                    "amneziaversion" | "awgversion" => {
                        cfg.amnezia.version = AmneziaVersion::from_conf_value(val);
                        explicit_awg_ver = true;
                        saw_amnezia = true;
                    }
                    "sni" => cfg.masque.sni = val.to_string(),
                    "opener" => cfg.masque.opener = MasqueOpener::from_conf_value(val),
                    "stunserver" => cfg.masque.stun_server = val.to_string(),
                    "jc" => {
                        if let Ok(n) = val.parse() {
                            cfg.amnezia.jc = n;
                            saw_amnezia = true;
                        }
                    }
                    "jmin" => {
                        if let Ok(n) = val.parse() {
                            cfg.amnezia.jmin = n;
                            saw_amnezia = true;
                        }
                    }
                    "jmax" => {
                        if let Ok(n) = val.parse() {
                            cfg.amnezia.jmax = n;
                            saw_amnezia = true;
                        }
                    }
                    "s1" => {
                        if let Ok(n) = val.parse() {
                            cfg.amnezia.s1 = n;
                            saw_amnezia = true;
                        }
                    }
                    "s2" => {
                        if let Ok(n) = val.parse() {
                            cfg.amnezia.s2 = n;
                            saw_amnezia = true;
                        }
                    }
                    "s3" => {
                        if let Ok(n) = val.parse() {
                            cfg.amnezia.s3 = n;
                            saw_amnezia = true;
                            if n > 0 {
                                saw_awg2 = true;
                            }
                        }
                    }
                    "s4" => {
                        if let Ok(n) = val.parse() {
                            cfg.amnezia.s4 = n;
                            saw_amnezia = true;
                            if n > 0 {
                                saw_awg2 = true;
                            }
                        }
                    }
                    "h1" => {
                        if let Some((min_v, max_v)) = parse_h_value_or_range(val) {
                            cfg.amnezia.h1 = min_v;
                            cfg.amnezia.h1_max = max_v;
                            saw_amnezia = true;
                            if max_v > min_v {
                                saw_awg2 = true;
                            }
                        }
                    }
                    "h2" => {
                        if let Some((min_v, max_v)) = parse_h_value_or_range(val) {
                            cfg.amnezia.h2 = min_v;
                            cfg.amnezia.h2_max = max_v;
                            saw_amnezia = true;
                            if max_v > min_v {
                                saw_awg2 = true;
                            }
                        }
                    }
                    "h3" => {
                        if let Some((min_v, max_v)) = parse_h_value_or_range(val) {
                            cfg.amnezia.h3 = min_v;
                            cfg.amnezia.h3_max = max_v;
                            saw_amnezia = true;
                            if max_v > min_v {
                                saw_awg2 = true;
                            }
                        }
                    }
                    "h4" => {
                        if let Some((min_v, max_v)) = parse_h_value_or_range(val) {
                            cfg.amnezia.h4 = min_v;
                            cfg.amnezia.h4_max = max_v;
                            saw_amnezia = true;
                            if max_v > min_v {
                                saw_awg2 = true;
                            }
                        }
                    }
                    "i1" => {
                        cfg.amnezia.i1 = val.to_string();
                        saw_amnezia = true;
                        saw_cps = true;
                    }
                    "i2" => {
                        cfg.amnezia.i2 = val.to_string();
                        saw_amnezia = true;
                        saw_cps = true;
                    }
                    "i3" => {
                        cfg.amnezia.i3 = val.to_string();
                        saw_amnezia = true;
                        saw_cps = true;
                    }
                    "i4" => {
                        cfg.amnezia.i4 = val.to_string();
                        saw_amnezia = true;
                        saw_cps = true;
                    }
                    "i5" => {
                        cfg.amnezia.i5 = val.to_string();
                        saw_amnezia = true;
                        saw_cps = true;
                    }
                    "packetjitterms" | "jitterms" => {
                        if let Ok(n) = val.parse() {
                            cfg.amnezia.packet_jitter_ms = n;
                            saw_amnezia = true;
                        }
                    }
                    "decoykeepalive" | "decoykeepalivesecs" => {
                        if let Ok(n) = val.parse() {
                            cfg.amnezia.decoy_keepalive_secs = n;
                            saw_amnezia = true;
                        }
                    }
                    _ => {}
                },
                "peer" => match key.as_str() {
                    "publickey" => cfg.public_key = val.to_string(),
                    "presharedkey" => cfg.preshared_key = val.to_string(),
                    "endpoint" => cfg.endpoint = val.to_string(),
                    "persistentkeepalive" => {
                        if let Ok(n) = val.parse::<u16>() {
                            cfg.persistent_keepalive = n;
                        }
                    }
                    "allowedips" => cfg.split.allowed_ips = split_csv(val),
                    "disallowedips" => cfg.split.disallowed_ips = split_csv(val),
                    "allowedapps" => {
                        for item in split_csv(val) {
                            if looks_like_folder(&item) {
                                SplitTunnelRules::add_unique(&mut cfg.split.allowed_folders, item);
                            } else {
                                SplitTunnelRules::add_unique(&mut cfg.split.allowed_apps, item);
                            }
                        }
                        cfg.split.app_mode = SplitAppMode::AllowedOnly;
                    }
                    "disallowedapps" => {
                        for item in split_csv(val) {
                            if looks_like_folder(&item) {
                                SplitTunnelRules::add_unique(
                                    &mut cfg.split.disallowed_folders,
                                    item,
                                );
                            } else {
                                SplitTunnelRules::add_unique(&mut cfg.split.disallowed_apps, item);
                            }
                        }
                        cfg.split.app_mode = SplitAppMode::DisallowedBypass;
                    }
                    "alloweddomains" => cfg.split.allowed_domains = split_csv(val),
                    "disalloweddomains" => cfg.split.disallowed_domains = split_csv(val),
                    _ => {}
                },
                _ => {}
            }
        }

        if saw_amnezia {
            if cfg.protocol == PrimaryProtocol::WireGuard {
                cfg.protocol = PrimaryProtocol::AmneziaWG;
            }
            if !explicit_awg_ver {
                cfg.amnezia.version = if !cfg.amnezia.i4.is_empty()
                    || !cfg.amnezia.i5.is_empty()
                    || cfg.amnezia.packet_jitter_ms >= 6
                {
                    AmneziaVersion::Awg31
                } else if saw_awg2 {
                    AmneziaVersion::Awg20
                } else if saw_cps {
                    AmneziaVersion::Awg15
                } else {
                    AmneziaVersion::Awg10
                };
            }
        } else {
            cfg.amnezia = AmneziaParams::default();
        }
        if cfg.split.allowed_ips.is_empty() {
            cfg.split.allowed_ips = vec!["0.0.0.0/0".into(), "::/0".into()];
        }
        if cfg.endpoint.is_empty() {
            return Err(anyhow!("Config is missing Peer Endpoint"));
        }
        Ok(cfg)
    }

    /// Exports a WireSock-compatible `.conf` file using `#@ws:` backward-compatible extensions,
    /// including full AmneziaWG 1.0 / 1.5 / 2.0 parameters and Split Tunneling entries.
    pub fn to_wiresock_conf(&self) -> String {
        let mut out = String::new();
        out.push_str("[Interface]\n");
        if !self.private_key.is_empty() {
            out.push_str(&format!("PrivateKey = {}\n", self.private_key.trim()));
        }
        if !self.address.is_empty() {
            out.push_str(&format!("Address = {}\n", self.address.trim()));
        }
        if !self.dns.is_empty() {
            out.push_str(&format!("DNS = {}\n", self.dns.trim()));
        }
        if !self.warp_client_id.is_empty() {
            out.push_str(&format!("#@ws:ClientId = {}\n", self.warp_client_id.trim()));
        }
        out.push_str(&format!("MTU = {}\n", self.mtu));

        match self.protocol {
            PrimaryProtocol::AmneziaWG => {
                out.push_str(&format!(
                    "#@ws:AmneziaVersion = {}\n",
                    self.amnezia.version.as_conf_value()
                ));
                out.push_str(&format!("Jc = {}\n", self.amnezia.jc));
                out.push_str(&format!("Jmin = {}\n", self.amnezia.jmin));
                out.push_str(&format!("Jmax = {}\n", self.amnezia.jmax));
                out.push_str(&format!("S1 = {}\n", self.amnezia.s1));
                out.push_str(&format!("S2 = {}\n", self.amnezia.s2));
                if self.amnezia.version.supports_ranged_headers()
                    || self.amnezia.s3 > 0
                    || self.amnezia.s4 > 0
                {
                    out.push_str(&format!("S3 = {}\n", self.amnezia.s3));
                    out.push_str(&format!("S4 = {}\n", self.amnezia.s4));
                }
                let fmt_h = |min_v: u32, max_v: u32| -> String {
                    if max_v > min_v {
                        format!("{min_v}-{max_v}")
                    } else {
                        min_v.to_string()
                    }
                };
                out.push_str(&format!(
                    "H1 = {}\n",
                    fmt_h(self.amnezia.h1, self.amnezia.h1_max)
                ));
                out.push_str(&format!(
                    "H2 = {}\n",
                    fmt_h(self.amnezia.h2, self.amnezia.h2_max)
                ));
                out.push_str(&format!(
                    "H3 = {}\n",
                    fmt_h(self.amnezia.h3, self.amnezia.h3_max)
                ));
                out.push_str(&format!(
                    "H4 = {}\n",
                    fmt_h(self.amnezia.h4, self.amnezia.h4_max)
                ));
                for (idx, spec) in self.amnezia.cps_specs().iter().enumerate() {
                    if !spec.trim().is_empty() {
                        out.push_str(&format!("I{} = {}\n", idx + 1, spec.trim()));
                    }
                }
                if self.amnezia.packet_jitter_ms > 0 {
                    out.push_str(&format!(
                        "#@ws:PacketJitterMs = {}\n",
                        self.amnezia.packet_jitter_ms
                    ));
                }
                if self.amnezia.decoy_keepalive_secs > 0 {
                    out.push_str(&format!(
                        "#@ws:DecoyKeepalive = {}\n",
                        self.amnezia.decoy_keepalive_secs
                    ));
                }
            }
            PrimaryProtocol::MasqueH2 | PrimaryProtocol::MasqueH3 => {
                let mode_str = if self.protocol == PrimaryProtocol::MasqueH2 {
                    "masque-h2"
                } else {
                    "masque-h3"
                };
                out.push_str(&format!("#@ws:Mode = {mode_str}\n"));
                if !self.masque.sni.is_empty() {
                    out.push_str(&format!("#@ws:SNI = {}\n", self.masque.sni.trim()));
                }
                out.push_str(&format!(
                    "#@ws:Opener = {}\n",
                    self.masque.opener.as_conf_value()
                ));
                if !self.masque.stun_server.is_empty() {
                    out.push_str(&format!(
                        "#@ws:StunServer = {}\n",
                        self.masque.stun_server.trim()
                    ));
                }
            }
            PrimaryProtocol::WireGuard => {}
        }

        out.push_str("\n[Peer]\n");
        if !self.public_key.is_empty() {
            out.push_str(&format!("PublicKey = {}\n", self.public_key.trim()));
        }
        if !self.preshared_key.is_empty() {
            out.push_str(&format!("PresharedKey = {}\n", self.preshared_key.trim()));
        }
        out.push_str(&format!("Endpoint = {}\n", self.endpoint.trim()));
        out.push_str(&format!(
            "AllowedIPs = {}\n",
            if self.split.allowed_ips.is_empty() {
                "0.0.0.0/0, ::/0".to_string()
            } else {
                self.split.allowed_ips.join(", ")
            }
        ));
        if self.persistent_keepalive > 0 {
            out.push_str(&format!(
                "PersistentKeepalive = {}\n",
                self.persistent_keepalive
            ));
        }

        match self.split.app_mode {
            SplitAppMode::AllowedOnly => {
                let mut combined = self.split.allowed_apps.clone();
                combined.extend(self.split.allowed_folders.clone());
                if !combined.is_empty() {
                    out.push_str(&format!("#@ws:AllowedApps = {}\n", combined.join(", ")));
                }
            }
            SplitAppMode::DisallowedBypass => {
                let mut combined = self.split.disallowed_apps.clone();
                combined.extend(self.split.disallowed_folders.clone());
                if !combined.is_empty() {
                    out.push_str(&format!("#@ws:DisallowedApps = {}\n", combined.join(", ")));
                }
            }
            SplitAppMode::AllApps => {}
        }

        if !self.split.disallowed_ips.is_empty() {
            out.push_str(&format!(
                "#@ws:DisallowedIPs = {}\n",
                self.split.disallowed_ips.join(", ")
            ));
        }
        if !self.split.allowed_domains.is_empty() {
            out.push_str(&format!(
                "#@ws:AllowedDomains = {}\n",
                self.split.allowed_domains.join(", ")
            ));
        }
        if !self.split.disallowed_domains.is_empty() {
            out.push_str(&format!(
                "#@ws:DisallowedDomains = {}\n",
                self.split.disallowed_domains.join(", ")
            ));
        }

        out
    }

    pub fn config_path() -> PathBuf {
        if let Some(proj) = directories::ProjectDirs::from("io", "wiresock-rs", "WireSockRS") {
            let dir = proj.config_dir().to_path_buf();
            if std::fs::create_dir_all(&dir).is_ok() {
                return dir.join("state.json");
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                return parent.join("wiresock-rs-state.json");
            }
        }
        PathBuf::from("wiresock-rs-state.json")
    }
}

/// Complete persistent application state stored on disk so keys, configs, subscriptions,
/// pinged Exit Nodes, scan results, and Split Tunneling rules NEVER reset across restarts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedAppState {
    pub config: WireSockConfig,
    pub chain: ChainConfig,
    pub public_nodes: Vec<ExitNode>,
    pub private_nodes: Vec<ExitNode>,
    pub scan_results: Vec<ScanResult>,
    pub scan_target_proto: ScanTargetProtocol,
    pub scan_mode: ScanMode,
    pub scan_amnezia_version: Option<AmneziaVersion>,
    pub scan_stun_opener: String,
    pub cidr_input: String,
    pub port_input: String,
    pub sni_input: String,
    pub sni_fixed_ip_input: String,
    pub max_samples: usize,
    pub concurrency: usize,
}

impl Default for PersistedAppState {
    fn default() -> Self {
        Self {
            config: WireSockConfig::default(),
            chain: ChainConfig::default(),
            public_nodes: Vec::new(),
            private_nodes: Vec::new(),
            scan_results: Vec::new(),
            scan_target_proto: ScanTargetProtocol::AmneziaWG,
            scan_mode: ScanMode::AmneziaEndpointScan,
            scan_amnezia_version: None,
            scan_stun_opener: crate::scanner::DEFAULT_STUN_SERVER.to_string(),
            cidr_input: crate::scanner::DEFAULT_WARP_CIDRS.join("\n"),
            port_input: crate::scanner::CANONICAL_WG_WARP_PORTS
                .iter()
                .take(24)
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            sni_input: crate::scanner::DEFAULT_SNI_LIST.join(", "),
            sni_fixed_ip_input: String::new(),
            max_samples: 80,
            concurrency: 25,
        }
    }
}

impl PersistedAppState {
    pub fn load_from_disk() -> Self {
        let path = WireSockConfig::config_path();
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(state) = serde_json::from_str::<Self>(&raw) {
                return state;
            }
        }
        Self::default()
    }

    pub fn save_to_disk(&self) -> Result<()> {
        let path = WireSockConfig::config_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp_path = path.with_extension("json.tmp");
        std::fs::write(&tmp_path, &json)?;
        if std::fs::rename(&tmp_path, &path).is_err() {
            std::fs::write(&path, &json)?;
            let _ = std::fs::remove_file(&tmp_path);
        }
        Ok(())
    }
}

fn looks_like_folder(entry: &str) -> bool {
    let lower = entry.trim().to_ascii_lowercase();
    (lower.contains('\\') || lower.contains('/')) && !lower.ends_with(".exe")
}

fn split_csv(val: &str) -> Vec<String> {
    val.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
