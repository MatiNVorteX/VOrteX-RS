use crate::config::{AmneziaParams, AmneziaVersion, WARP_DEFAULT_PEER_PUBKEY};
use base64::Engine;
use boringtun::noise::TunnResult;
use ipnet::Ipv4Net;
use parking_lot::Mutex;
use rand::seq::SliceRandom;
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ProtocolVersion, RootCertStore};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

/// Default VorteX RFC 5389 STUN Opener server for port-reuse NAT/DPI hole-punching.
pub const DEFAULT_STUN_SERVER: &str = "162.159.192.1:3478";
/// Default MASQUE / Amnezia CPS SNI hostname.
pub const DEFAULT_MASQUE_SNI: &str = "consumer-masque.cloudflareclient.com";
/// Default VorteX AmneziaWG junk burst parameters (`Jc=8`, `70..=180` bytes).
pub const VORTEX_AWG_JC: u16 = 8;
pub const VORTEX_AWG_JMIN: u16 = 70;
pub const VORTEX_AWG_JMAX: u16 = 180;

/// Built-in VorteX STUN Opener servers (port-reuse NAT hole-punching, expanded from wg.dokoondata.cv).
pub const STUN_OPENER_SERVERS: &[&str] = &[
    "162.159.192.1:3478",
    "stun.cloudflare.com:3478",
    "188.114.96.1:3478",
    "162.159.193.1:3478",
    "188.114.97.1:3478",
    "stun.l.google.com:19302",
    "stun1.l.google.com:19302",
    "stun2.l.google.com:19302",
    "stun.nextcloud.com:443",
    "stun.sipgate.net:3478",
    "stun.voip.blackberry.com:3478",
    "stun.ekiga.net:3478",
];

/// Known poisoned DNS sinkhole IPs returned by censored ISPs.
pub const POISONED_IPS: &[&str] = &[
    "10.10.34.34",
    "10.10.34.35",
    "10.10.34.36",
    "0.0.0.0",
    "127.0.0.1",
    "::1",
];

/// Ports dedicated to MASQUE TLS / HTTP2 / QUIC H3 (mapped to 2408 for WARP WireGuard/AmneziaWG probes).
pub const MASQUE_TLS_PORTS: &[u16] = &[443, 8443, 2053, 2083, 2087, 2096];

/// Expanded 40 VorteX Cloudflare WARP / AmneziaWG IPv4 CIDR blocks (`WARP_CIDR_POOLS` + extended Anycast ranges).
pub const DEFAULT_WARP_CIDRS: &[&str] = &[
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.194.0/24",
    "162.159.195.0/24",
    "162.159.196.0/24",
    "162.159.197.0/24",
    "162.159.198.0/24",
    "162.159.199.0/24",
    "162.159.200.0/24",
    "162.159.201.0/24",
    "162.159.202.0/24",
    "162.159.203.0/24",
    "162.159.204.0/24",
    "162.159.205.0/24",
    "162.159.206.0/24",
    "162.159.207.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
    "188.114.100.0/24",
    "188.114.101.0/24",
    "188.114.102.0/24",
    "188.114.103.0/24",
    "188.114.104.0/24",
    "188.114.105.0/24",
    "188.114.106.0/24",
    "188.114.107.0/24",
    "188.114.108.0/24",
    "188.114.109.0/24",
    "188.114.110.0/24",
    "188.114.111.0/24",
    "162.159.36.0/24",
    "162.159.46.0/24",
    "162.159.128.0/24",
    "162.159.135.0/24",
    "162.159.136.0/24",
    "162.159.137.0/24",
    "162.159.138.0/24",
    "162.159.139.0/24",
];

/// Cloudflare WARP / MASQUE IPv6 CIDR prefixes from `wg.dokoondata.cv`.
#[allow(dead_code)]
pub const DEFAULT_WARP_CIDRS_V6: &[&str] = &[
    "2606:4700:d0::/48",
    "2606:4700:d1::/48",
    "2606:4700:100::/48",
    "2606:4700:110::/48",
    "2606:4700:4700::/48",
];

/// Complete 54 canonical Cloudflare WARP WireGuard / AmneziaWG UDP ports (`CANONICAL_WG_WARP_PORTS`).
pub const CANONICAL_WG_WARP_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942,
    943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371,
    2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
];

/// Expanded 36 VorteX MASQUE H3/H2 IPv4 CIDRs (`MASQUE_CIDR_POOLS` + Cloudflare Edge Anycast ranges).
pub const CLOUDFLARE_EDGE_CIDRS: &[&str] = &[
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.194.0/24",
    "162.159.195.0/24",
    "162.159.196.0/24",
    "162.159.197.0/24",
    "162.159.198.0/24",
    "162.159.199.0/24",
    "162.159.204.0/24",
    "162.159.205.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
    "188.114.100.0/24",
    "188.114.101.0/24",
    "188.114.102.0/24",
    "188.114.103.0/24",
    "188.114.104.0/24",
    "188.114.105.0/24",
    "188.114.106.0/24",
    "188.114.107.0/24",
    "162.159.135.0/24",
    "162.159.136.0/24",
    "162.159.137.0/24",
    "162.159.138.0/24",
    "104.16.0.0/24",
    "104.16.132.0/24",
    "104.18.2.0/24",
    "104.21.0.0/24",
    "172.64.0.0/24",
    "172.67.0.0/24",
    "104.17.0.0/20",
    "104.19.0.0/20",
    "104.20.0.0/20",
    "172.65.0.0/20",
    "172.66.0.0/20",
    "198.41.192.0/24",
];

/// Expanded 166 curated VorteX seed endpoints:
/// - First 26 `VERIFIED_IRAN_ENDPOINTS` from `wg.dokoondata.cv` (MCI / Irancell / Rightel / Shatel verified)
/// - Followed by all 140 curated VorteX seed endpoints (80 `warp` + 60 `masque`).
pub const VORTEX_SEED_ENDPOINTS: &[(&str, u16, &str)] = &[
    // --- VERIFIED_IRAN_ENDPOINTS (wg.dokoondata.cv) ---
    ("162.159.192.1", 2408, "warp"),
    ("162.159.192.1", 500, "warp"),
    ("162.159.192.1", 4500, "warp"),
    ("162.159.192.1", 443, "masque"),
    ("162.159.193.1", 2408, "warp"),
    ("162.159.193.10", 854, "warp"),
    ("162.159.195.1", 443, "masque"),
    ("162.159.195.15", 1701, "warp"),
    ("162.159.196.1", 2408, "warp"),
    ("162.159.197.1", 8443, "masque"),
    ("188.114.96.1", 2408, "warp"),
    ("188.114.96.2", 443, "masque"),
    ("188.114.96.3", 878, "warp"),
    ("188.114.96.7", 939, "warp"),
    ("188.114.97.1", 2408, "warp"),
    ("188.114.97.2", 2083, "masque"),
    ("188.114.97.7", 1074, "warp"),
    ("188.114.98.1", 4500, "warp"),
    ("188.114.98.2", 2053, "masque"),
    ("188.114.99.1", 500, "warp"),
    ("188.114.99.2", 8886, "warp"),
    ("188.114.100.1", 4198, "warp"),
    ("162.159.135.42", 443, "masque"),
    ("162.159.136.42", 8443, "masque"),
    ("104.16.132.229", 443, "masque"),
    ("104.18.2.161", 2087, "masque"),
    // --- Curated VorteX Probe WARP & MASQUE Seeds ---
    ("162.159.192.10", 2083, "warp"),
    ("188.114.96.39", 908, "warp"),
    ("162.159.196.121", 8443, "warp"),
    ("188.114.97.241", 2408, "warp"),
    ("188.114.99.78", 864, "warp"),
    ("162.159.196.193", 859, "warp"),
    ("162.159.196.48", 8886, "warp"),
    ("188.114.98.83", 859, "warp"),
    ("188.114.96.19", 880, "warp"),
    ("188.114.99.114", 1074, "warp"),
    ("162.159.196.116", 8886, "warp"),
    ("188.114.96.103", 4198, "warp"),
    ("188.114.97.117", 443, "warp"),
    ("188.114.96.49", 939, "warp"),
    ("188.114.98.154", 859, "warp"),
    ("162.159.192.220", 1074, "warp"),
    ("188.114.97.130", 859, "warp"),
    ("188.114.97.223", 7156, "warp"),
    ("188.114.99.13", 1074, "warp"),
    ("188.114.96.82", 859, "warp"),
    ("162.159.196.211", 2408, "warp"),
    ("162.159.193.86", 8443, "warp"),
    ("188.114.98.62", 878, "warp"),
    ("188.114.99.48", 8886, "warp"),
    ("162.159.195.97", 8443, "warp"),
    ("188.114.98.30", 2371, "warp"),
    ("162.159.196.182", 878, "warp"),
    ("188.114.98.152", 2371, "warp"),
    ("188.114.99.54", 500, "warp"),
    ("188.114.97.147", 7156, "warp"),
    ("188.114.96.156", 2408, "warp"),
    ("162.159.195.3", 878, "warp"),
    ("188.114.98.199", 2371, "warp"),
    ("162.159.196.5", 2408, "warp"),
    ("188.114.97.177", 4198, "warp"),
    ("162.159.193.78", 4198, "warp"),
    ("162.159.196.42", 1074, "warp"),
    ("162.159.196.6", 4500, "warp"),
    ("188.114.99.114", 939, "warp"),
    ("162.159.196.73", 8443, "warp"),
    ("162.159.192.33", 500, "warp"),
    ("188.114.98.103", 8443, "warp"),
    ("162.159.192.94", 878, "warp"),
    ("188.114.96.28", 908, "warp"),
    ("162.159.192.56", 7156, "warp"),
    ("188.114.98.129", 500, "warp"),
    ("188.114.99.183", 864, "warp"),
    ("162.159.196.93", 500, "warp"),
    ("188.114.98.41", 939, "warp"),
    ("162.159.193.25", 4500, "warp"),
    ("188.114.96.63", 908, "warp"),
    ("162.159.193.11", 500, "warp"),
    ("162.159.193.145", 7156, "warp"),
    ("188.114.99.210", 443, "warp"),
    ("162.159.196.133", 8443, "warp"),
    ("188.114.97.113", 4500, "warp"),
    ("188.114.98.60", 8443, "warp"),
    ("162.159.195.196", 443, "warp"),
    ("162.159.192.248", 859, "warp"),
    ("188.114.99.136", 443, "warp"),
    ("162.159.196.22", 2408, "warp"),
    ("188.114.98.90", 2371, "warp"),
    ("162.159.193.169", 1074, "warp"),
    ("162.159.192.194", 2408, "warp"),
    ("162.159.196.89", 939, "warp"),
    ("188.114.97.148", 2083, "warp"),
    ("188.114.97.93", 4500, "warp"),
    ("162.159.195.153", 8886, "warp"),
    ("188.114.97.145", 939, "warp"),
    ("162.159.192.205", 854, "warp"),
    ("188.114.97.206", 443, "warp"),
    ("162.159.195.44", 4198, "warp"),
    ("188.114.97.103", 864, "warp"),
    ("188.114.99.71", 1074, "warp"),
    ("188.114.97.144", 2408, "warp"),
    ("162.159.193.31", 8443, "warp"),
    ("188.114.97.246", 4198, "warp"),
    ("162.159.195.120", 1701, "warp"),
    ("188.114.99.38", 8886, "warp"),
    ("188.114.97.23", 880, "warp"),
    ("188.114.98.243", 500, "masque"),
    ("188.114.97.84", 1701, "masque"),
    ("162.159.192.211", 8443, "masque"),
    ("162.159.195.10", 2053, "masque"),
    ("188.114.97.237", 2083, "masque"),
    ("188.114.97.210", 443, "masque"),
    ("162.159.197.174", 500, "masque"),
    ("188.114.96.210", 2408, "masque"),
    ("162.159.192.33", 2408, "masque"),
    ("188.114.97.2", 2408, "masque"),
    ("188.114.96.217", 4500, "masque"),
    ("162.159.193.233", 8443, "masque"),
    ("188.114.99.131", 1701, "masque"),
    ("188.114.99.252", 2096, "masque"),
    ("162.159.193.145", 2087, "masque"),
    ("188.114.99.174", 1701, "masque"),
    ("162.159.193.156", 500, "masque"),
    ("188.114.97.89", 9443, "masque"),
    ("188.114.98.128", 2087, "masque"),
    ("162.159.195.13", 1701, "masque"),
    ("188.114.99.248", 2083, "masque"),
    ("188.114.99.134", 2053, "masque"),
    ("162.159.195.135", 2087, "masque"),
    ("188.114.96.129", 9443, "masque"),
    ("162.159.192.78", 2053, "masque"),
    ("188.114.99.244", 2083, "masque"),
    ("188.114.97.219", 443, "masque"),
    ("188.114.99.250", 500, "masque"),
    ("162.159.192.147", 443, "masque"),
    ("162.159.197.28", 2408, "masque"),
    ("162.159.195.84", 443, "masque"),
    ("188.114.99.159", 9443, "masque"),
    ("188.114.96.80", 2408, "masque"),
    ("188.114.99.234", 2083, "masque"),
    ("188.114.99.220", 1701, "masque"),
    ("188.114.98.166", 9443, "masque"),
    ("162.159.197.216", 443, "masque"),
    ("188.114.98.230", 2083, "masque"),
    ("188.114.98.17", 8443, "masque"),
    ("162.159.193.239", 443, "masque"),
    ("162.159.197.165", 500, "masque"),
    ("162.159.192.31", 8443, "masque"),
    ("188.114.96.104", 500, "masque"),
    ("188.114.97.93", 1701, "masque"),
    ("162.159.195.81", 2408, "masque"),
    ("162.159.197.238", 1701, "masque"),
    ("162.159.192.155", 8443, "masque"),
    ("188.114.99.168", 2083, "masque"),
    ("188.114.96.229", 2083, "masque"),
    ("162.159.197.190", 2408, "masque"),
    ("188.114.96.15", 8443, "masque"),
    ("162.159.195.92", 2053, "masque"),
    ("188.114.99.221", 8443, "masque"),
    ("188.114.99.195", 2408, "masque"),
    ("162.159.192.135", 1701, "masque"),
    ("188.114.99.136", 8443, "masque"),
    ("188.114.96.240", 2087, "masque"),
    ("162.159.195.223", 2408, "masque"),
    ("188.114.96.24", 443, "masque"),
    ("162.159.192.24", 2053, "masque"),
];

/// Expanded 68 curated ready-to-probe high-success MASQUE & WARP Endpoint repository (incorporating `wg.dokoondata.cv`).
pub const CURATED_MASQUE_ENDPOINTS: &[&str] = &[
    "162.159.192.1:443",
    "162.159.192.1:2408",
    "162.159.192.2:443",
    "162.159.192.5:8443",
    "162.159.192.7:2053",
    "162.159.192.10:2083",
    "162.159.192.12:2408",
    "162.159.192.24:2053",
    "162.159.192.31:8443",
    "162.159.192.78:2053",
    "162.159.192.147:443",
    "162.159.192.211:8443",
    "162.159.193.1:443",
    "162.159.193.3:8443",
    "162.159.193.5:2087",
    "162.159.193.10:2408",
    "162.159.193.145:2087",
    "162.159.193.233:8443",
    "162.159.193.239:443",
    "162.159.195.1:443",
    "162.159.195.2:2096",
    "162.159.195.4:8443",
    "162.159.195.8:500",
    "162.159.195.10:2053",
    "162.159.195.84:443",
    "162.159.195.135:2087",
    "162.159.197.1:8443",
    "162.159.197.28:2408",
    "162.159.197.216:443",
    "162.159.198.1:443",
    "162.159.198.2:8443",
    "162.159.199.1:443",
    "162.159.204.1:443",
    "162.159.204.2:2408",
    "162.159.135.42:443",
    "162.159.136.42:8443",
    "162.159.137.42:443",
    "162.159.138.42:443",
    "188.114.96.1:443",
    "188.114.96.2:443",
    "188.114.96.3:2053",
    "188.114.96.7:2408",
    "188.114.96.15:8443",
    "188.114.96.24:443",
    "188.114.96.129:9443",
    "188.114.96.229:2083",
    "188.114.96.240:2087",
    "188.114.97.1:443",
    "188.114.97.2:2083",
    "188.114.97.3:2083",
    "188.114.97.6:4500",
    "188.114.97.89:9443",
    "188.114.97.210:443",
    "188.114.97.237:2083",
    "188.114.98.1:443",
    "188.114.98.2:2053",
    "188.114.98.3:8443",
    "188.114.98.8:1701",
    "188.114.98.17:8443",
    "188.114.98.128:2087",
    "188.114.98.166:9443",
    "188.114.99.1:443",
    "188.114.99.3:2096",
    "188.114.99.9:890",
    "188.114.99.134:2053",
    "188.114.99.159:9443",
    "188.114.99.221:8443",
    "188.114.99.248:2083",
    "188.114.99.252:2096",
    "104.16.132.229:443",
    "104.16.133.229:443",
    "104.18.2.161:443",
    "104.18.2.161:2087",
    "104.18.3.161:8443",
    "104.19.192.29:443",
    "104.21.16.1:443",
    "172.64.155.209:443",
    "172.67.70.1:443",
];

/// Expanded 96 VorteX WARP / WireGuard / AmneziaWG port repository (`WARP_PORTS` + additional UDP bypass ports).
pub const DEFAULT_WG_PORTS: &[u16] = &[
    53, 80, 123, 161, 389, 443, 500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934,
    939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1194,
    1195, 1387, 1701, 1843, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 2371, 2408, 2506, 3138,
    3476, 3478, 3479, 3581, 3854, 4177, 4198, 4233, 4443, 4500, 5060, 5279, 5349, 5956, 6443, 7103,
    7152, 7156, 7281, 7443, 7559, 8080, 8319, 8443, 8444, 8742, 8854, 8880, 8886, 9000, 9443,
    10000, 10808, 12345, 51820, 51821, 51822, 51823, 51824, 51825, 51826, 51827, 51828, 51829,
];

/// Expanded Cloudflare HTTPS / MASQUE H2 TCP TLS port repository (`MASQUE_H2_PORTS` + alt TLS ports, 16 ports).
pub const DEFAULT_TLS_PORTS: &[u16] = &[
    443, 8443, 2053, 2083, 2087, 2096, 2052, 2082, 2086, 2095, 8080, 8880, 4443, 6443, 7443, 9443,
];

/// Expanded VorteX MASQUE H3 / QUIC UDP port repository (`MASQUE_H3_PORTS` + top canonical UDP bypass ports, 28 ports).
pub const DEFAULT_MASQUE_UDP_PORTS: &[u16] = &[
    443, 8443, 2053, 2083, 2087, 2096, 500, 1701, 4500, 2408, 9443, 854, 859, 864, 878, 880, 890,
    908, 939, 1074, 2371, 3138, 3478, 4198, 7156, 8854, 8886, 51820,
];

/// Dedicated Cloudflare MASQUE / PattN SNI repository (18 hostnames from `wg.dokoondata.cv` `masque-pattn`).
pub const CLOUDFLARE_MASQUE_SNIS: &[&str] = &[
    "consumer-masque.cloudflareclient.com",
    "engage.cloudflareclient.com",
    "api.cloudflareclient.com",
    "zero-trust-client.cloudflareclient.com",
    "cloudflare-gateway.com",
    "masque.cloudflare.com",
    "connectivity.cloudflareclient.com",
    "cp.cloudflare.com",
    "speed.cloudflare.com",
    "one.one.one.one",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.cloudflare.com",
    "cdn.cloudflare.net",
    "time.cloudflare.com",
    "workers.dev",
    "pages.dev",
    "icook.hk",
];

/// Iran Curated Cloudflare & Verified Academic/Tech SNIs (58 domains from `wg.dokoondata.cv` `iran-cf-tested`).
pub const IRAN_CF_TESTED_SNIS: &[&str] = &[
    "chatgpt.com",
    "www.chatgpt.com",
    "chat.openai.com",
    "ws.chatgpt.com",
    "android.chat.openai.com",
    "tcr9i.chat.openai.com",
    "cdn.oaistatic.com",
    "auth.openai.com",
    "grok.com",
    "chess.com",
    "cloudflareinsights.com",
    "hcaptcha.com",
    "js.hcaptcha.com",
    "newassets.hcaptcha.com",
    "elsevier.com",
    "sciencedirect.com",
    "researchgate.net",
    "scopus.com",
    "tandfonline.com",
    "springer.com",
    "link.springer.com",
    "onlinelibrary.wiley.com",
    "nature.com",
    "mdpi.com",
    "dl.acm.org",
    "sagepub.com",
    "jstor.org",
    "orcid.org",
    "semanticscholar.org",
    "qaraati.ir",
    "iranva.ir",
    "masterwow.ir",
    "tgju.org",
    "soft98.ir",
    "zoomit.ir",
    "time.ir",
    "shecan.ir",
    "403.online",
    "app.hubspot.com",
    "ilovepdf.com",
    "github.com",
    "hyundai.com",
    "verizon.com",
    "sourceforge.net",
    "speedtest.net",
    "speedtest.org",
    "npmjs.com",
    "yahoo.com",
    "www.cloudflare.net",
    "cfl.re",
    "workers.cloudflare.com",
    "www.icook.tw",
    "www.shopify.com",
    "www.zscaler.com",
    "www.f5.com",
    "www.grammarly.com",
    "www.tradingview.com",
    "www.investing.com",
];

/// Iran Domestic & Whitelisted CDN SNIs (24 domains from `wg.dokoondata.cv` `iran-whitelist`).
pub const IRAN_WHITELIST_SNIS: &[&str] = &[
    "arvancloud.ir",
    "www.arvancloud.ir",
    "napi.arvancloud.ir",
    "www.digikala.com",
    "www.aparat.com",
    "www.divar.ir",
    "snapp.ir",
    "app.snapp.ir",
    "zibal.ir",
    "derak.cloud",
    "shaparak.ir",
    "www.filimo.com",
    "www.namava.ir",
    "cafebazaar.ir",
    "myket.ir",
    "torob.com",
    "www.parspack.com",
    "irancell.ir",
    "mci.ir",
    "shatel.ir",
    "www.varzesh3.com",
    "www.telewebion.com",
    "sotoon.ir",
    "abrak.ir",
];

/// High-Trust Anti-DPI / Reality SNIs (30 domains from `wg.dokoondata.cv` `china-russia-reality`).
pub const REALITY_HIGH_TRUST_SNIS: &[&str] = &[
    "www.jetbrains.com",
    "www.stripe.com",
    "www.datadoghq.com",
    "www.sentry.io",
    "www.postman.com",
    "www.elastic.co",
    "www.grafana.com",
    "www.hashicorp.com",
    "www.mongodb.com",
    "redis.io",
    "www.autodesk.com",
    "www.mathworks.com",
    "www.wolframalpha.com",
    "www.cambridge.org",
    "www.frontiersin.org",
    "www.plos.org",
    "www.siemens.com",
    "www.bosch.com",
    "www.philips.com",
    "www.toyota.com",
    "www.bmw.com",
    "www.lg.com",
    "www.supabase.com",
    "linear.app",
    "miro.com",
    "www.deepl.com",
    "www.behance.net",
    "dribbble.com",
    "www.docker.com",
    "www.taylorfrancis.com",
];

/// Complete 357-domain curated SNI repository imported from all 17 categories of `https://wg.dokoondata.cv/`
/// (`masque-pattn`, `iran-cf-tested`, `cloudflare`, `iran-whitelist`, `microsoft`, `cdn`, `apple`, `google`,
/// `aws`, `dev`, `gaming`, `enterprise`, `eu-cloud`, `oss`, `saas`, `academic`, `china-russia-reality`).
pub const DEFAULT_SNI_LIST: &[&str] = &[
    // 1. MASQUE H3/H2 & PattN Gateways (18)
    "consumer-masque.cloudflareclient.com",
    "engage.cloudflareclient.com",
    "api.cloudflareclient.com",
    "zero-trust-client.cloudflareclient.com",
    "cloudflare-gateway.com",
    "masque.cloudflare.com",
    "connectivity.cloudflareclient.com",
    "cp.cloudflare.com",
    "speed.cloudflare.com",
    "one.one.one.one",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.cloudflare.com",
    "cdn.cloudflare.net",
    "time.cloudflare.com",
    "workers.dev",
    "pages.dev",
    "icook.hk",
    // 2. Iran Curated Cloudflare & Verified SNIs (58)
    "chatgpt.com",
    "www.chatgpt.com",
    "chat.openai.com",
    "ws.chatgpt.com",
    "android.chat.openai.com",
    "tcr9i.chat.openai.com",
    "cdn.oaistatic.com",
    "auth.openai.com",
    "grok.com",
    "chess.com",
    "cloudflareinsights.com",
    "hcaptcha.com",
    "js.hcaptcha.com",
    "newassets.hcaptcha.com",
    "elsevier.com",
    "sciencedirect.com",
    "researchgate.net",
    "scopus.com",
    "tandfonline.com",
    "springer.com",
    "link.springer.com",
    "onlinelibrary.wiley.com",
    "nature.com",
    "mdpi.com",
    "dl.acm.org",
    "sagepub.com",
    "jstor.org",
    "orcid.org",
    "semanticscholar.org",
    "qaraati.ir",
    "iranva.ir",
    "masterwow.ir",
    "tgju.org",
    "soft98.ir",
    "zoomit.ir",
    "time.ir",
    "shecan.ir",
    "403.online",
    "app.hubspot.com",
    "ilovepdf.com",
    "github.com",
    "hyundai.com",
    "verizon.com",
    "sourceforge.net",
    "speedtest.net",
    "speedtest.org",
    "npmjs.com",
    "yahoo.com",
    "www.cloudflare.net",
    "cfl.re",
    "workers.cloudflare.com",
    "www.icook.tw",
    "www.shopify.com",
    "www.zscaler.com",
    "www.f5.com",
    "www.grammarly.com",
    "www.tradingview.com",
    "www.investing.com",
    // 3. Cloudflare & Edge Network (16)
    "www.cloudflare.com",
    "cdnjs.cloudflare.com",
    "dash.cloudflare.com",
    "blog.cloudflare.com",
    "developers.cloudflare.com",
    "radar.cloudflare.com",
    "community.cloudflare.com",
    "support.cloudflare.com",
    "challenges.cloudflare.com",
    "api.cloudflare.com",
    "www.cloudflarestatus.com",
    "r2.cloudflarestorage.com",
    "trycloudflare.com",
    "www.cfdata.org",
    "www.cf-ipfs.com",
    "cloudflare-ech.com",
    // 4. Iran Domestic & Whitelisted CDNs (24)
    "arvancloud.ir",
    "www.arvancloud.ir",
    "napi.arvancloud.ir",
    "www.digikala.com",
    "www.aparat.com",
    "www.divar.ir",
    "snapp.ir",
    "app.snapp.ir",
    "zibal.ir",
    "derak.cloud",
    "shaparak.ir",
    "www.filimo.com",
    "www.namava.ir",
    "cafebazaar.ir",
    "myket.ir",
    "torob.com",
    "www.parspack.com",
    "irancell.ir",
    "mci.ir",
    "shatel.ir",
    "www.varzesh3.com",
    "www.telewebion.com",
    "sotoon.ir",
    "abrak.ir",
    // 5. Microsoft, Azure & Office 365 (20)
    "www.microsoft.com",
    "login.microsoftonline.com",
    "azure.microsoft.com",
    "portal.azure.com",
    "download.visualstudio.microsoft.com",
    "update.microsoft.com",
    "download.microsoft.com",
    "teams.microsoft.com",
    "www.office.com",
    "outlook.office365.com",
    "www.bing.com",
    "www.xbox.com",
    "www.msn.com",
    "www.linkedin.com",
    "learn.microsoft.com",
    "code.visualstudio.com",
    "storeedgefd.dsx.mp.microsoft.com",
    "assets.msn.com",
    "graph.microsoft.com",
    "www.skype.com",
    // 6. Fastly, Akamai & Global CDNs (22)
    "cdn.jsdelivr.net",
    "www.fastly.com",
    "www.akamai.com",
    "unpkg.com",
    "fonts.googleapis.com",
    "ajax.googleapis.com",
    "esm.sh",
    "static.cloudflareinsights.com",
    "cdn.statically.io",
    "code.jquery.com",
    "maxcdn.bootstrapcdn.com",
    "cdn.tailwindcss.com",
    "cdn.shopify.com",
    "global.ssl.fastly.net",
    "a248.e.akamai.net",
    "d1.awsstatic.com",
    "www.bunny.net",
    "www.keycdn.com",
    "www.gcore.com",
    "www.stackpath.com",
    "cdn.ampproject.org",
    "cdnjs.com",
    // 7. Apple & iCloud (16)
    "www.apple.com",
    "www.icloud.com",
    "swcdn.apple.com",
    "support.apple.com",
    "developer.apple.com",
    "itunes.apple.com",
    "apps.apple.com",
    "music.apple.com",
    "updates.cdn-apple.com",
    "is1-ssl.mzstatic.com",
    "gsp-ssl.ls.apple.com",
    "configuration.apple.com",
    "time.apple.com",
    "captive.apple.com",
    "www.cdn-apple.com",
    "metrics.icloud.com",
    // 8. Google & GStatic (18)
    "dl.google.com",
    "www.gstatic.com",
    "cloud.google.com",
    "fonts.gstatic.com",
    "www.googleapis.com",
    "accounts.google.com",
    "www.google.com",
    "maps.googleapis.com",
    "storage.googleapis.com",
    "clients3.google.com",
    "connectivitycheck.gstatic.com",
    "android.clients.google.com",
    "firebase.google.com",
    "developers.google.com",
    "translate.googleapis.com",
    "safebrowsing.googleapis.com",
    "update.googleapis.com",
    "www.googletagmanager.com",
    // 9. Amazon & AWS (14)
    "s3.amazonaws.com",
    "aws.amazon.com",
    "www.amazon.com",
    "d2.awsstatic.com",
    "console.aws.amazon.com",
    "docs.aws.amazon.com",
    "images-na.ssl-images-amazon.com",
    "m.media-amazon.com",
    "status.aws.amazon.com",
    "checkip.amazonaws.com",
    "www.primevideo.com",
    "www.audible.com",
    "www.twitch.tv",
    "www.imdb.com",
    // 10. Developer & Package Registries (21)
    "raw.githubusercontent.com",
    "api.github.com",
    "gist.github.com",
    "objects.githubusercontent.com",
    "registry.npmjs.org",
    "www.npmjs.com",
    "pypi.org",
    "files.pythonhosted.org",
    "hub.docker.com",
    "registry-1.docker.io",
    "gitlab.com",
    "bitbucket.org",
    "pkg.go.dev",
    "proxy.golang.org",
    "crates.io",
    "rubygems.org",
    "packagist.org",
    "repo.maven.apache.org",
    "www.python.org",
    "nodejs.org",
    "stackoverflow.com",
    // 11. Gaming & GPU CDNs (18)
    "store.steampowered.com",
    "steamcommunity.com",
    "cdn.cloudflare.steamstatic.com",
    "steamcdn-a.akamaihd.net",
    "www.epicgames.com",
    "www.riotgames.com",
    "www.ea.com",
    "www.ubisoft.com",
    "www.nvidia.com",
    "download.nvidia.com",
    "www.amd.com",
    "www.intel.com",
    "www.playstation.com",
    "www.nintendo.com",
    "www.blizzard.com",
    "www.roblox.com",
    "www.minecraft.net",
    "www.faceit.com",
    // 12. Enterprise & Hardware Vendors (20)
    "www.yahoo.com",
    "mail.yahoo.com",
    "www.adobe.com",
    "www.samsung.com",
    "www.mi.com",
    "www.cisco.com",
    "www.oracle.com",
    "www.ibm.com",
    "www.sap.com",
    "www.dell.com",
    "www.hp.com",
    "www.lenovo.com",
    "www.asus.com",
    "www.sony.com",
    "www.huawei.com",
    "www.qualcomm.com",
    "www.vmware.com",
    "www.salesforce.com",
    "www.atlassian.com",
    "www.zoom.us",
    // 13. European & Global Cloud Providers (16)
    "www.hetzner.com",
    "console.hetzner.cloud",
    "www.ovhcloud.com",
    "www.digitalocean.com",
    "www.vultr.com",
    "www.linode.com",
    "www.scaleway.com",
    "www.contabo.com",
    "www.ionos.com",
    "www.upcloud.com",
    "www.netlify.com",
    "vercel.com",
    "render.com",
    "fly.io",
    "www.heroku.com",
    "www.rackspace.com",
    // 14. Open Source, Linux & Standards (16)
    "www.debian.org",
    "deb.debian.org",
    "ubuntu.com",
    "archive.ubuntu.com",
    "archlinux.org",
    "fedoraproject.org",
    "www.kernel.org",
    "www.gnu.org",
    "www.mozilla.org",
    "addons.mozilla.org",
    "www.wikipedia.org",
    "upload.wikimedia.org",
    "letsencrypt.org",
    "www.openssl.org",
    "www.wireguard.com",
    "www.freebsd.org",
    // 15. Global SaaS & Productivity (16)
    "www.spotify.com",
    "www.netflix.com",
    "www.dropbox.com",
    "www.notion.so",
    "www.figma.com",
    "www.canva.com",
    "slack.com",
    "www.trello.com",
    "www.coursera.org",
    "www.udemy.com",
    "www.khanacademy.org",
    "www.duolingo.com",
    "www.booking.com",
    "www.airbnb.com",
    "www.ebay.com",
    "www.paypal.com",
    // 16. Academic, Speedtest & Mirrors (14)
    "www.speedtest.net",
    "fast.com",
    "www.ookla.com",
    "mirror.yandex.ru",
    "mirrors.aliyun.com",
    "mirrors.tuna.tsinghua.edu.cn",
    "www.mit.edu",
    "www.stanford.edu",
    "www.harvard.edu",
    "www.ox.ac.uk",
    "www.cam.ac.uk",
    "www.ieee.org",
    "arxiv.org",
    "www.w3.org",
    // 17. High-Trust Reality / Anti-DPI SNIs (30)
    "www.jetbrains.com",
    "www.stripe.com",
    "www.datadoghq.com",
    "www.sentry.io",
    "www.postman.com",
    "www.elastic.co",
    "www.grafana.com",
    "www.hashicorp.com",
    "www.mongodb.com",
    "redis.io",
    "www.autodesk.com",
    "www.mathworks.com",
    "www.wolframalpha.com",
    "www.cambridge.org",
    "www.frontiersin.org",
    "www.plos.org",
    "www.siemens.com",
    "www.bosch.com",
    "www.philips.com",
    "www.toyota.com",
    "www.bmw.com",
    "www.lg.com",
    "www.supabase.com",
    "linear.app",
    "miro.com",
    "www.deepl.com",
    "www.behance.net",
    "dribbble.com",
    "www.docker.com",
    "www.taylorfrancis.com",
];

// ============================================================================
// VorteX CPS Decoy Packet Builders (Exact Port of VorteX_AWG_Probe.py v4.0.0)
// ============================================================================

/// Builds an authentic TLS 1.3 ClientHello CPS `I1` tag containing a real SNI extension,
/// `supported_versions` (TLS 1.3/1.2), and ALPN (`h2`, `http/1.1`).
pub fn build_tls_sni_cps_i1(sni: &str) -> String {
    let trimmed = sni.trim();
    let host = if trimmed.is_empty() {
        "speed.cloudflare.com".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    };
    let host_bytes: Vec<u8> = host.bytes().filter(|b| b.is_ascii()).collect();
    let hl = host_bytes.len();
    let host_hex = bytes_to_hex(&host_bytes);
    let sni_ext = format!("0000{:04x}{:04x}00{:04x}{host_hex}", hl + 5, hl + 3, hl);
    let exts = format!(
        "{sni_ext}002b000504030403030010000e000c02683208687474702f312e31"
    );
    let ext_len = exts.len() / 2;
    let body_len = 2 + 32 + 1 + 8 + 2 + 2 + ext_len;
    let rec_len = 4 + body_len;
    let prefix = format!("160301{rec_len:04x}01{body_len:06x}0303");
    let suffix = format!("0000061301130213030100{ext_len:04x}{exts}");
    format!("<b 0x{prefix}><r 32><b 0x{suffix}>")
}

/// Builds a QUIC Initial CPS `I2` tag carrying the SNI hostname + timestamp `<t>`.
pub fn build_quic_cps_i2(sni: &str) -> String {
    let trimmed = sni.trim();
    let host = if trimmed.is_empty() {
        "speed.cloudflare.com".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    };
    let host_bytes: Vec<u8> = host.bytes().filter(|b| b.is_ascii()).collect();
    let host_hex = bytes_to_hex(&host_bytes);
    format!(
        "<b 0xc30000000108><r 8><b 0x08><r 8><b 0x004050060040><t><b 0x0000{:04x}{host_hex}><r 24>",
        host_bytes.len()
    )
}

/// Builds a real DNS A-record query CPS `I3` tag for `sni`.
pub fn build_dns_cps_i3(sni: &str) -> String {
    let trimmed = sni.trim();
    let host = if trimmed.is_empty() {
        "cloudflare.com".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    };
    let mut qname = String::new();
    for label in host.split('.').filter(|p| !p.is_empty()) {
        let bytes: Vec<u8> = label.bytes().filter(|b| b.is_ascii()).take(63).collect();
        if !bytes.is_empty() {
            qname.push_str(&format!("{:02x}{}", bytes.len(), bytes_to_hex(&bytes)));
        }
    }
    qname.push_str("00");
    format!("<r 2><b 0x01000001000000000000{qname}00010001>")
}

/// Compiles a CPS tag (`<b 0x...>`, `<r N>`, `<c>`, `<t>`) into raw UDP bytes (max 1200B).
pub fn compile_vortex_cps_tag(tag: &str) -> Vec<u8> {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(256);
    let mut rest = trimmed;
    while let Some(open) = rest.find('<') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('>') else {
            break;
        };
        let token = after_open[..close].trim();
        rest = &after_open[close + 1..];
        if token.is_empty() {
            continue;
        }
        let kind = token.as_bytes()[0].to_ascii_lowercase() as char;
        let arg = token[1..].trim();
        match kind {
            'b' => {
                let raw_hex = arg
                    .strip_prefix("0x")
                    .or_else(|| arg.strip_prefix("0X"))
                    .unwrap_or(arg);
                let mut cleaned: String = raw_hex
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .collect();
                if cleaned.len() % 2 == 1 {
                    cleaned.insert(0, '0');
                }
                for pair in cleaned.as_bytes().chunks(2) {
                    if let Ok(s) = std::str::from_utf8(pair) {
                        if let Ok(byte) = u8::from_str_radix(s, 16) {
                            out.push(byte);
                        }
                    }
                }
            }
            'r' => {
                let n = arg.parse::<usize>().unwrap_or(16).clamp(1, 1024);
                out.extend_from_slice(&random_bytes(n));
            }
            'c' => {
                let val = random_u32().max(1);
                out.extend_from_slice(&val.to_be_bytes());
            }
            't' => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            _ => {}
        }
        if out.len() >= 1200 {
            out.truncate(1200);
            break;
        }
    }
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

fn random_u32() -> u32 {
    rand::thread_rng().next_u32()
}

fn random_range_usize(min_v: usize, max_v: usize) -> usize {
    let lo = min_v.min(max_v);
    let hi = min_v.max(max_v);
    if lo == hi {
        return lo;
    }
    lo + (rand::thread_rng().next_u32() as usize % (hi - lo + 1))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanTargetProtocol {
    WireGuard,
    Masque,
    AmneziaWG,
}

impl Default for ScanTargetProtocol {
    fn default() -> Self {
        Self::AmneziaWG
    }
}

impl ScanTargetProtocol {
    #[allow(dead_code)]
    pub fn label(&self) -> &'static str {
        match self {
            Self::WireGuard => "WireGuard",
            Self::Masque => "MASQUE (H2/H3)",
            Self::AmneziaWG => "AmneziaWG",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanMode {
    /// VorteX v4.0.0 Full Matrix: tests WG + Amnezia 1/1.5/2/3.1 + MASQUE H3 + MASQUE H2 per endpoint with STUN Opener
    VortexFullMatrix,
    /// Dedicated VorteX AmneziaWG multi-version scanner: tests Amnezia 1 / 1.5 / 2 / 3.1 concurrently with STUN Opener + CPS decoys
    AmneziaEndpointScan,
    /// Dedicated deep SNI scanner: tests every candidate SNI for DNS poisoning, TLS 1.3, ALPN h2, QUIC, and RTT
    SniDeepScan,
    /// WARP / WireGuard real cryptographic UDP endpoint scanner (with STUN Opener)
    WireGuardEndpoint,
    /// Clean IP + SNI matrix scanner
    TlsSniCleanIp,
    /// Multi-port TCP/TLS/UDP sweep on target IP
    PortSweep,
    /// MASQUE H2: Full TLS 1.3 + ALPN `h2` verification
    MasqueH2Connect,
    /// MASQUE H3: Real GREASE QUIC Version-Negotiation 1200B UDP probe + STUN Opener
    MasqueH3Quic,
    /// MASQUE PattN Opener benchmark: compares STUN, QUIC-v2, DNS-Prime, and TLS-Fragment openers
    MasqueOpenerProbe,
    /// MASQUE Curated Endpoint Matrix: sweeps the built-in curated endpoints x top MASQUE SNIs
    MasqueEndpointMatrix,
}

impl Default for ScanMode {
    fn default() -> Self {
        Self::AmneziaEndpointScan
    }
}

impl ScanMode {
    pub fn is_masque_mode(&self) -> bool {
        matches!(
            self,
            Self::SniDeepScan
                | Self::TlsSniCleanIp
                | Self::MasqueH2Connect
                | Self::MasqueH3Quic
                | Self::MasqueOpenerProbe
                | Self::MasqueEndpointMatrix
        )
    }
}

/// Optional WireGuard / AmneziaWG cryptographic credentials passed to the scanner so it can
/// execute genuine Noise_IKpsk2 handshakes with exact `sender_idx` verification.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WgProbeCredentials {
    pub private_key: String,
    pub public_key: String,
    pub preshared_key: String,
    pub reserved: Option<[u8; 3]>,
    pub is_warp_peer: bool,
    pub custom_amnezia: Option<AmneziaParams>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanRequest {
    pub target_protocol: ScanTargetProtocol,
    pub mode: ScanMode,
    pub cidrs: Vec<String>,
    pub ports: Vec<u16>,
    pub sni_hosts: Vec<String>,
    /// Optional fixed target IP for SNI Deep Scan (if empty, resolves each SNI's own edge IP)
    pub sni_target_ip: Option<String>,
    pub max_samples: usize,
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub probes_per_target: u8,
    pub wg_probe: Option<WgProbeCredentials>,
    /// Optional Amnezia version filter (`None` = test ALL 4 versions `1`, `1.5`, `2`, `3.1`)
    pub amnezia_version_filter: Option<AmneziaVersion>,
    /// RFC 5389 STUN Opener server (`host:port`, default `162.159.192.1:3478`, or `"off"` to disable)
    pub stun_opener: String,
    /// SNI domain used for MASQUE H2 & VorteX AmneziaWG 1.5/2.0/3.1 CPS decoys
    pub vortex_sni: String,
}

impl Default for ScanRequest {
    fn default() -> Self {
        Self {
            target_protocol: ScanTargetProtocol::AmneziaWG,
            mode: ScanMode::AmneziaEndpointScan,
            cidrs: DEFAULT_WARP_CIDRS.iter().map(|s| s.to_string()).collect(),
            ports: CANONICAL_WG_WARP_PORTS.iter().copied().take(24).collect(),
            sni_hosts: DEFAULT_SNI_LIST.iter().map(|s| s.to_string()).collect(),
            sni_target_ip: None,
            max_samples: 80,
            concurrency: 25,
            timeout_ms: 2200,
            probes_per_target: 2,
            wg_probe: None,
            amnezia_version_filter: None,
            stun_opener: DEFAULT_STUN_SERVER.to_string(),
            vortex_sni: DEFAULT_MASQUE_SNI.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanResult {
    pub ip: String,
    pub port: u16,
    pub sni: Option<String>,
    pub avg_latency_ms: u64,
    pub tcp_latency_ms: Option<u64>,
    pub jitter_ms: u64,
    pub loss_percent: u8,
    pub tls_verified: bool,
    pub tls_version: Option<String>,
    pub alpn: Option<String>,
    pub health_score: u8,
    pub endpoint: String,
    pub protocol_tag: String,
    /// Optional recommended PattN MASQUE opener discovered during `MasqueOpenerProbe`
    pub recommended_opener: Option<String>,
    /// Winning protocol/Amnezia version discovered on this endpoint (e.g. `"awg-2.0"`, `"awg-1.5"`, `"awg-3.1"`, `"wg-standard"`, `"masque-h3"`, `"masque-h2"`)
    pub recommended_amnezia_profile: Option<String>,
    /// All versions (`"1"`, `"1.5"`, `"2"`, `"3.1"`, `"WG"`, `"H3"`, `"H2"`) that verified cleanly on this endpoint
    pub working_amnezia_versions: Vec<String>,
    /// True if cryptographic WireGuard/AmneziaWG Type-2/3 or verified MASQUE H3/H2 handshake succeeded
    pub handshake_verified: bool,
    /// True if raw UDP response arrived from this endpoint
    pub udp_open: bool,
    /// True if RFC 5389 STUN Opener hole-punching was active during this probe
    pub stun_opener_used: bool,
    /// Compact VorteX per-version RTT breakdown (e.g. `1:88ms | 1.5:85ms | 2:92ms | 3.1:90ms`)
    pub version_summary: String,
}

impl Default for ScanResult {
    fn default() -> Self {
        Self {
            ip: String::new(),
            port: 443,
            sni: None,
            avg_latency_ms: 0,
            tcp_latency_ms: None,
            jitter_ms: 0,
            loss_percent: 0,
            tls_verified: false,
            tls_version: None,
            alpn: None,
            health_score: 0,
            endpoint: String::new(),
            protocol_tag: String::new(),
            recommended_opener: None,
            recommended_amnezia_profile: None,
            working_amnezia_versions: Vec::new(),
            handshake_verified: false,
            udp_open: false,
            stun_opener_used: false,
            version_summary: String::new(),
        }
    }
}

pub struct ScannerProgress {
    pub completed: AtomicUsize,
    pub total: AtomicUsize,
    pub cancelled: AtomicBool,
    pub cancel_notify: Notify,
    pub status_hint: Mutex<String>,
    pub auto_warp_account: Mutex<Option<crate::warp::WarpAccount>>,
    pub live_results: Mutex<Vec<ScanResult>>,
    pub warp_context: Mutex<Option<crate::warp::WarpRegisterContext>>,
}

impl Default for ScannerProgress {
    fn default() -> Self {
        Self {
            completed: AtomicUsize::new(0),
            total: AtomicUsize::new(0),
            cancelled: AtomicBool::new(false),
            cancel_notify: Notify::new(),
            status_hint: Mutex::new(String::new()),
            auto_warp_account: Mutex::new(None),
            live_results: Mutex::new(Vec::new()),
            warp_context: Mutex::new(None),
        }
    }
}

impl ScannerProgress {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.cancel_notify.notify_waiters();
    }

    pub fn push_live_result(&self, item: ScanResult) {
        let mut guard = self.live_results.lock();
        guard.push(item);
        sort_results(&mut guard);
    }
}

#[derive(Clone)]
struct VortexDecoys {
    i1: Vec<u8>,
    i2: Vec<u8>,
    i3: Vec<u8>,
    i4: Vec<u8>,
    i5: Vec<u8>,
}

impl VortexDecoys {
    fn for_sni(sni: &str) -> Self {
        let host = if sni.trim().is_empty() {
            DEFAULT_MASQUE_SNI
        } else {
            sni.trim()
        };
        Self {
            i1: compile_vortex_cps_tag(&build_tls_sni_cps_i1(host)),
            i2: compile_vortex_cps_tag(&build_quic_cps_i2(host)),
            i3: compile_vortex_cps_tag(&build_dns_cps_i3(host)),
            i4: compile_vortex_cps_tag("<b 0x16fefd0000000000000000><r 36>"),
            i5: compile_vortex_cps_tag("<r 32><t><c>"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VortexProto {
    WgStandard,
    Awg10,
    Awg15,
    Awg20,
    Awg31,
    MasqueH3,
    MasqueH2,
}

impl VortexProto {
    fn id(&self) -> &'static str {
        match self {
            Self::WgStandard => "wg-standard",
            Self::Awg10 => "awg-1.0",
            Self::Awg15 => "awg-1.5",
            Self::Awg20 => "awg-2.0",
            Self::Awg31 => "awg-3.1",
            Self::MasqueH3 => "masque-h3",
            Self::MasqueH2 => "masque-h2",
        }
    }

    fn short_tag(&self) -> &'static str {
        match self {
            Self::WgStandard => "WG",
            Self::Awg10 => "1",
            Self::Awg15 => "1.5",
            Self::Awg20 => "2",
            Self::Awg31 => "3.1",
            Self::MasqueH3 => "H3",
            Self::MasqueH2 => "H2",
        }
    }

    fn display_proto(&self) -> &'static str {
        match self {
            Self::WgStandard => "WG",
            Self::Awg10 => "AWG 1",
            Self::Awg15 => "AWG 1.5",
            Self::Awg20 => "AWG 2",
            Self::Awg31 => "AWG 3.1",
            Self::MasqueH3 => "MASQUE H3",
            Self::MasqueH2 => "MASQUE H2",
        }
    }

    fn is_wg_family(&self) -> bool {
        matches!(
            self,
            Self::WgStandard | Self::Awg10 | Self::Awg15 | Self::Awg20 | Self::Awg31
        )
    }

    fn stealth_rank(&self) -> u8 {
        match self {
            Self::Awg31 => 5,
            Self::Awg20 => 4,
            Self::Awg15 => 3,
            Self::Awg10 => 2,
            Self::WgStandard => 1,
            Self::MasqueH3 => 3,
            Self::MasqueH2 => 2,
        }
    }

    fn from_amnezia_version(ver: AmneziaVersion) -> Self {
        match ver {
            AmneziaVersion::Awg10 => Self::Awg10,
            AmneziaVersion::Awg15 => Self::Awg15,
            AmneziaVersion::Awg20 => Self::Awg20,
            AmneziaVersion::Awg31 => Self::Awg31,
        }
    }
}

#[derive(Debug, Clone)]
struct VersionProbeOutcome {
    proto: VortexProto,
    ok: bool,
    handshake_verified: bool,
    udp_open: bool,
    avg_latency_ms: Option<u64>,
    loss_percent: u8,
    alpn: Option<String>,
    tls_version: Option<String>,
    effective_port: u16,
}

#[derive(Debug, Clone)]
struct EndpointTarget {
    ip: String,
    port: u16,
    source: &'static str,
}

/// Returns top 10 fastest & highest-quality results ranked using VorteX priority.
pub fn top_10_results(results: &[ScanResult]) -> Vec<ScanResult> {
    let mut ranked = results.to_vec();
    sort_results(&mut ranked);
    ranked.truncate(10);
    ranked
}

async fn collect_join_set(
    mut join_set: JoinSet<Option<ScanResult>>,
    progress: &ScannerProgress,
) -> Vec<ScanResult> {
    let mut results = Vec::new();
    loop {
        if progress.cancelled.load(Ordering::Relaxed) {
            join_set.abort_all();
            break;
        }
        tokio::select! {
            _ = progress.cancel_notify.notified() => {
                join_set.abort_all();
                break;
            }
            next = join_set.join_next() => {
                match next {
                    Some(Ok(Some(item))) => {
                        progress.push_live_result(item.clone());
                        results.push(item);
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        }
    }
    sort_results(&mut results);
    results
}

/// Executes a high-speed native Rust scan powered by the VorteX v4.0.0 engine:
/// - RFC 5389 STUN Opener (port-reuse NAT/DPI hole-punching on the same UDP socket)
/// - Per-version AmneziaWG obfuscation (`AWG 1 / 1.5 / 2 / 3.1`) synced with `AmneziaParams`
/// - Authentic TLS 1.3 ClientHello `I1`, QUIC `I2`, and DNS `I3` CPS decoys + Junk bursts
/// - Real BoringTun Noise_IKpsk2 handshakes with exact `sender_idx` verification (Type-2 & Type-3)
/// - GREASE QUIC Version-Negotiation (`0xC0 0x0a0a0a0a`) for MASQUE H3 & TLS 1.3 ALPN `h2` for MASQUE H2
/// - Exact VorteX scoring & ranking (`handshake_verified` > `udp_open` > `tcp-only`, lowest loss, lowest RTT)
pub async fn run_scan(req: ScanRequest, progress: Arc<ScannerProgress>) -> Vec<ScanResult> {
    progress.completed.store(0, Ordering::SeqCst);
    progress.total.store(0, Ordering::SeqCst);
    progress.cancelled.store(false, Ordering::SeqCst);
    progress.live_results.lock().clear();
    {
        *progress.status_hint.lock() = String::new();
    }

    let timeout_ms = req.timeout_ms.clamp(600, 5000);
    let concurrency = req.concurrency.clamp(4, 60);
    let rounds = req.probes_per_target.clamp(1, 3);
    let warp_ctx_opt = progress.warp_context.lock().take();
    let masque_sni = if req.vortex_sni.trim().is_empty() {
        req.sni_hosts
            .first()
            .cloned()
            .unwrap_or_else(|| DEFAULT_MASQUE_SNI.to_string())
    } else {
        req.vortex_sni.trim().to_string()
    };

    // Detect physical NIC index so UDP probes bypass Wintun if already connected
    let phys_if: Option<u32> =
        crate::wintun_drv::detect_physical_default_gateway().map(|g| g.interface_index);

    // Resolve STUN Opener server once per scan (port-reuse NAT hole punch, identical to VorteX_AWG_Probe.py)
    let stun_addr = resolve_stun_opener(&req.stun_opener).await;
    if progress.cancelled.load(Ordering::Relaxed) {
        *progress.status_hint.lock() = "Scan stopped".into();
        return Vec::new();
    }

    // Mode 1: Dedicated SNI Deep Scanner (VorteX DNS poisoning + TLS 1.3 + ALPN h2 + GREASE QUIC)
    if req.mode == ScanMode::SniDeepScan {
        let snis: Vec<String> = if req.sni_hosts.is_empty() {
            DEFAULT_SNI_LIST.iter().map(|s| s.to_string()).collect()
        } else {
            req.sni_hosts.clone()
        };
        let port = req.ports.first().copied().unwrap_or(443);
        let fixed_ip = req
            .sni_target_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);

        progress.total.store(snis.len(), Ordering::SeqCst);
        {
            *progress.status_hint.lock() = format!(
                "VorteX SNI Scan: testing {} domains (DNS poison + TLS 1.3 + ALPN h2 + QUIC)...",
                snis.len()
            );
        }

        let sem = Arc::new(Semaphore::new(concurrency));
        let tls_connector = Arc::new(build_tls_connector());
        let mut join_set = JoinSet::new();

        for sni in snis {
            let sem_c = sem.clone();
            let prog_c = progress.clone();
            let conn_c = tls_connector.clone();
            let fixed_c = fixed_ip.clone();
            join_set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.ok()?;
                if prog_c.cancelled.load(Ordering::Relaxed) {
                    return None;
                }
                let res = tokio::time::timeout(
                    Duration::from_millis(timeout_ms * 3 + 2200),
                    probe_sni_vortex(
                        &sni,
                        port,
                        fixed_c.as_deref(),
                        timeout_ms,
                        conn_c,
                        stun_addr,
                        phys_if,
                    ),
                )
                .await
                .ok()
                .flatten();
                prog_c.completed.fetch_add(1, Ordering::SeqCst);
                res
            });
        }

        let results = collect_join_set(join_set, &progress).await;
        {
            *progress.status_hint.lock() = if progress.cancelled.load(Ordering::Relaxed) {
                format!("Stopped · {} clean SNIs verified", results.len())
            } else {
                format!("Done · {} clean SNIs verified", results.len())
            };
        }
        return results;
    }

    // Mode 2: PattN MASQUE Opener Benchmark (STUN vs QUIC v2 vs DNS Prime vs TLS Fragment)
    if req.mode == ScanMode::MasqueOpenerProbe {
        let mut base_targets = Vec::new();
        if let Some(fixed) = req
            .sni_target_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            base_targets.push((fixed.to_string(), req.ports.first().copied().unwrap_or(443)));
        } else {
            for ep in CURATED_MASQUE_ENDPOINTS.iter().take(12) {
                if let Some((ip, p)) = parse_ip_port(ep) {
                    base_targets.push((ip, p));
                }
            }
        }
        let openers = ["stun", "quic-v2", "dns", "tls-fragment"];
        let jobs_total = base_targets.len() * openers.len();
        progress.total.store(jobs_total, Ordering::SeqCst);
        {
            *progress.status_hint.lock() =
                format!("Benchmarking {} PattN MASQUE opener routes...", jobs_total);
        }

        let sem = Arc::new(Semaphore::new(concurrency));
        let tls_connector = Arc::new(build_tls_connector());
        let mut join_set = JoinSet::new();

        for (ip, port) in base_targets {
            for opener in openers {
                let sem_c = sem.clone();
                let prog_c = progress.clone();
                let conn_c = tls_connector.clone();
                let ip_c = ip.clone();
                let sni_c = masque_sni.clone();
                join_set.spawn(async move {
                    let _permit = sem_c.acquire_owned().await.ok()?;
                    if prog_c.cancelled.load(Ordering::Relaxed) {
                        return None;
                    }
                    let res = tokio::time::timeout(
                        Duration::from_millis(timeout_ms * rounds as u64 + 1800),
                        probe_masque_opener_variant(
                            &ip_c,
                            port,
                            &sni_c,
                            opener,
                            rounds,
                            timeout_ms,
                            conn_c,
                            stun_addr,
                            phys_if,
                        ),
                    )
                    .await
                    .ok()
                    .flatten();
                    prog_c.completed.fetch_add(1, Ordering::SeqCst);
                    res
                });
            }
        }

        let results = collect_join_set(join_set, &progress).await;
        {
            *progress.status_hint.lock() = if progress.cancelled.load(Ordering::Relaxed) {
                format!("Stopped · {} working opener routes", results.len())
            } else {
                format!("Done · {} working opener routes", results.len())
            };
        }
        return results;
    }

    // Mode 3: Curated MASQUE Endpoint Matrix (68 curated endpoints x top MASQUE SNIs)
    if req.mode == ScanMode::MasqueEndpointMatrix {
        let matrix_snis: Vec<String> = if req.sni_hosts.is_empty() {
            CLOUDFLARE_MASQUE_SNIS
                .iter()
                .take(4)
                .map(|s| s.to_string())
                .collect()
        } else {
            req.sni_hosts.iter().take(4).cloned().collect()
        };
        let mut jobs: Vec<(String, u16, String)> = Vec::new();
        for ep in CURATED_MASQUE_ENDPOINTS
            .iter()
            .take(req.max_samples.clamp(16, CURATED_MASQUE_ENDPOINTS.len()))
        {
            if let Some((ip, p)) = parse_ip_port(ep) {
                let sni = matrix_snis[jobs.len() % matrix_snis.len()].clone();
                jobs.push((ip, p, sni));
            }
        }
        progress.total.store(jobs.len(), Ordering::SeqCst);
        {
            *progress.status_hint.lock() = format!(
                "VorteX MASQUE Matrix: probing {} curated endpoints (H3 QUIC + H2 TLS)...",
                jobs.len()
            );
        }

        let sem = Arc::new(Semaphore::new(concurrency));
        let tls_connector = Arc::new(build_tls_connector());
        let decoys = Arc::new(VortexDecoys::for_sni(&masque_sni));
        let mut join_set = JoinSet::new();

        for (ip, port, sni) in jobs {
            let sem_c = sem.clone();
            let prog_c = progress.clone();
            let conn_c = tls_connector.clone();
            let decoys_c = decoys.clone();
            join_set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.ok()?;
                if prog_c.cancelled.load(Ordering::Relaxed) {
                    return None;
                }
                let target = EndpointTarget {
                    ip,
                    port,
                    source: "masque",
                };
                let res = tokio::time::timeout(
                    Duration::from_millis(timeout_ms * 4 + 2000),
                    probe_vortex_endpoint(
                        &target,
                        None,
                        &decoys_c,
                        &[VortexProto::MasqueH3, VortexProto::MasqueH2],
                        rounds,
                        timeout_ms,
                        stun_addr,
                        &sni,
                        conn_c,
                        phys_if,
                        &prog_c.cancelled,
                    ),
                )
                .await
                .ok()
                .flatten();
                prog_c.completed.fetch_add(1, Ordering::SeqCst);
                res
            });
        }

        let results = collect_join_set(join_set, &progress).await;
        {
            *progress.status_hint.lock() = if progress.cancelled.load(Ordering::Relaxed) {
                format!("Stopped · {} verified MASQUE endpoints", results.len())
            } else {
                format!("Done · {} verified MASQUE endpoints", results.len())
            };
        }
        return results;
    }

    // Modes 4+: Core VorteX Endpoint Scanning Engine
    // (VortexFullMatrix | AmneziaEndpointScan | WireGuardEndpoint | MasqueH3Quic | MasqueH2Connect | TlsSniCleanIp | PortSweep)
    let needs_wg_key = matches!(
        req.mode,
        ScanMode::VortexFullMatrix
            | ScanMode::AmneziaEndpointScan
            | ScanMode::WireGuardEndpoint
            | ScanMode::PortSweep
    ) && req.target_protocol != ScanTargetProtocol::Masque;

    let mut effective_wg_probe = req.wg_probe.clone();
    if needs_wg_key {
        let missing_key = effective_wg_probe
            .as_ref()
            .map(|c| c.private_key.trim().is_empty())
            .unwrap_or(true);
        if missing_key {
            {
                *progress.status_hint.lock() =
                    "Registering WARP keypair (API / dokoondata fallback) for real AWG/WG handshakes...".into();
            }
            let reg_ctx = warp_ctx_opt.unwrap_or_default();
            let reg_res = tokio::select! {
                _ = progress.cancel_notify.notified() => None,
                r = tokio::time::timeout(
                    Duration::from_millis(14_000),
                    crate::warp::register_warp_account_smart(reg_ctx),
                ) => r.ok().and_then(|res| res.ok()),
            };
            if progress.cancelled.load(Ordering::Relaxed) {
                *progress.status_hint.lock() = "Scan stopped".into();
                return Vec::new();
            }
            if let Some(acct) = reg_res {
                let reserved = base64::engine::general_purpose::STANDARD
                    .decode(acct.client_id.trim())
                    .ok()
                    .and_then(|b| {
                        if b.len() >= 3 {
                            Some([b[0], b[1], b[2]])
                        } else {
                            None
                        }
                    });
                let mut creds = effective_wg_probe.unwrap_or_default();
                creds.private_key = acct.private_key.clone();
                if creds.public_key.trim().is_empty() {
                    creds.public_key = if acct.peer_public_key.trim().is_empty() {
                        WARP_DEFAULT_PEER_PUBKEY.to_string()
                    } else {
                        acct.peer_public_key.clone()
                    };
                }
                creds.reserved = reserved;
                creds.is_warp_peer = creds.public_key.trim() == WARP_DEFAULT_PEER_PUBKEY;
                effective_wg_probe = Some(creds);
                {
                    *progress.auto_warp_account.lock() = Some(acct);
                }
            }
        }
    }

    // Build exact protocol matrix to test per endpoint (mirroring VorteX_AWG_Probe.py)
    let versions: Vec<VortexProto> = match req.mode {
        ScanMode::VortexFullMatrix => vec![
            VortexProto::WgStandard,
            VortexProto::Awg10,
            VortexProto::Awg15,
            VortexProto::Awg20,
            VortexProto::Awg31,
            VortexProto::MasqueH3,
            VortexProto::MasqueH2,
        ],
        ScanMode::AmneziaEndpointScan => match req.amnezia_version_filter {
            Some(ver) => vec![VortexProto::from_amnezia_version(ver)],
            None => vec![
                VortexProto::Awg10,
                VortexProto::Awg15,
                VortexProto::Awg20,
                VortexProto::Awg31,
            ],
        },
        ScanMode::WireGuardEndpoint => vec![VortexProto::WgStandard],
        ScanMode::MasqueH3Quic => vec![VortexProto::MasqueH3],
        ScanMode::MasqueH2Connect | ScanMode::TlsSniCleanIp => vec![VortexProto::MasqueH2],
        ScanMode::PortSweep => match req.target_protocol {
            ScanTargetProtocol::Masque => vec![VortexProto::MasqueH3, VortexProto::MasqueH2],
            ScanTargetProtocol::WireGuard => vec![VortexProto::WgStandard],
            ScanTargetProtocol::AmneziaWG => {
                vec![VortexProto::Awg15, VortexProto::Awg20, VortexProto::Awg31]
            }
        },
        _ => vec![VortexProto::Awg15, VortexProto::Awg20, VortexProto::Awg31],
    };

    // Build endpoint targets using VorteX's curated seeds + dynamic CIDR/port sampling
    let targets = build_vortex_endpoint_targets(&req);
    progress.total.store(targets.len(), Ordering::SeqCst);

    let stun_desc = if stun_addr.is_some() {
        format!("STUN {}", req.stun_opener.trim())
    } else {
        "STUN OFF".to_string()
    };
    let proto_desc: Vec<&str> = versions.iter().map(|v| v.short_tag()).collect();
    let has_wg_creds = effective_wg_probe
        .as_ref()
        .map(|c| !c.private_key.trim().is_empty())
        .unwrap_or(false);
    {
        *progress.status_hint.lock() = format!(
            "VorteX Engine: {} endpoints x [{}] · {}{}",
            targets.len(),
            proto_desc.join("/"),
            stun_desc,
            if needs_wg_key && !has_wg_creds {
                " (No WARP key — QUIC/TCP fallback)"
            } else {
                ""
            }
        );
    }

    let sem = Arc::new(Semaphore::new(concurrency));
    let tls_connector = Arc::new(build_tls_connector());
    let decoys = Arc::new(VortexDecoys::for_sni(&masque_sni));
    let wg_creds_arc = Arc::new(effective_wg_probe);
    let versions_arc = Arc::new(versions);
    let mut join_set = JoinSet::new();

    let sni_pool: Vec<String> = if req.mode == ScanMode::TlsSniCleanIp && !req.sni_hosts.is_empty()
    {
        req.sni_hosts.clone()
    } else {
        vec![masque_sni.clone()]
    };

    let per_target_budget_ms =
        (timeout_ms * (versions_arc.len().max(1) as u64) * (rounds.max(1) as u64) + 2500)
            .min(18_000);

    for (idx, target) in targets.into_iter().enumerate() {
        let sem_c = sem.clone();
        let prog_c = progress.clone();
        let conn_c = tls_connector.clone();
        let decoys_c = decoys.clone();
        let wg_c = wg_creds_arc.clone();
        let vers_c = versions_arc.clone();
        let target_sni = sni_pool[idx % sni_pool.len()].clone();

        join_set.spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok()?;
            if prog_c.cancelled.load(Ordering::Relaxed) {
                return None;
            }
            let res = tokio::time::timeout(
                Duration::from_millis(per_target_budget_ms),
                probe_vortex_endpoint(
                    &target,
                    wg_c.as_ref().as_ref(),
                    &decoys_c,
                    &vers_c,
                    rounds,
                    timeout_ms,
                    stun_addr,
                    &target_sni,
                    conn_c,
                    phys_if,
                    &prog_c.cancelled,
                ),
            )
            .await
            .ok()
            .flatten();
            prog_c.completed.fetch_add(1, Ordering::SeqCst);
            res
        });
    }

    let results = collect_join_set(join_set, &progress).await;

    let verified_cnt = results.iter().filter(|r| r.handshake_verified).count();
    let udp_cnt = results.iter().filter(|r| r.udp_open).count();
    let was_cancelled = progress.cancelled.load(Ordering::Relaxed);
    {
        *progress.status_hint.lock() = if was_cancelled {
            format!(
                "Stopped · Verified: {verified_cnt} · UDP Open: {udp_cnt} · Saved: {}",
                results.len()
            )
        } else if results.is_empty() {
            "No endpoints responded — check WARP Key or try another STUN Opener".into()
        } else {
            format!(
                "Verified: {verified_cnt} · UDP Open: {udp_cnt} · Total: {} ({stun_desc})",
                results.len()
            )
        };
    }

    results
}

/// Builds the VorteX target list: blends curated `VORTEX_SEED_ENDPOINTS` first (respecting WARP vs MASQUE mode)
/// and fills the remainder up to `max_samples` with dynamically sampled `(IP, Port)` pairs from the user's CIDRs & ports.
fn build_vortex_endpoint_targets(req: &ScanRequest) -> Vec<EndpointTarget> {
    let target_count = req.max_samples.clamp(8, 512);
    let masque_mode = matches!(
        req.mode,
        ScanMode::MasqueH2Connect | ScanMode::MasqueH3Quic | ScanMode::TlsSniCleanIp
    );
    let full_matrix = req.mode == ScanMode::VortexFullMatrix;

    let mut seen: HashSet<String> = HashSet::new();
    let mut targets: Vec<EndpointTarget> = Vec::with_capacity(target_count);

    // Determine if user explicitly entered a custom non-default single IP / CIDR (e.g. personal AWG server)
    let user_has_custom_non_cf = req.cidrs.iter().any(|c| {
        let t = c.trim();
        !t.is_empty()
            && !t.starts_with("162.159.")
            && !t.starts_with("188.114.")
            && !t.starts_with("104.")
            && !t.starts_with("172.6")
            && !t.starts_with("198.41.")
    });

    // 1. Always preserve explicit user IP:Port entries first
    for line in &req.cidrs {
        if let Some((ip, port)) = parse_ip_port(line) {
            let key = format!("{ip}:{port}");
            if seen.insert(key) {
                targets.push(EndpointTarget {
                    ip,
                    port,
                    source: if masque_mode { "masque" } else { "warp" },
                });
            }
        }
    }

    // 2. Blend curated VorteX seed endpoints (just like generate_dynamic_endpoints in VorteX_AWG_Probe.py!)
    if !user_has_custom_non_cf && req.mode != ScanMode::PortSweep {
        let mut seeds: Vec<(&str, u16, &str)> = VORTEX_SEED_ENDPOINTS
            .iter()
            .copied()
            .filter(|(_, _, src)| {
                if full_matrix {
                    true
                } else if masque_mode {
                    *src == "masque"
                } else {
                    *src == "warp"
                }
            })
            .collect();
        // Shuffle seeds lightly while keeping a mix of proven IPs from every range
        {
            let mut rng = rand::thread_rng();
            seeds.shuffle(&mut rng);
        }
        // Keep ~65% of target_count from curated VorteX seeds, leaving ~35% for fresh dynamic CIDR sampling
        let seed_cap = ((target_count * 65) / 100).max(16).min(target_count);
        for (ip, port, src) in seeds {
            if targets.len() >= seed_cap {
                break;
            }
            // For pure WG/AWG scans, remap MASQUE TLS seed ports (443/8443/2083) to canonical WARP UDP port 2408
            // so the displayed endpoint & connected port immediately match a real WG UDP port!
            let eff_port = if !full_matrix && !masque_mode && MASQUE_TLS_PORTS.contains(&port) {
                2408
            } else {
                port
            };
            let key = format!("{ip}:{eff_port}");
            if seen.insert(key) {
                targets.push(EndpointTarget {
                    ip: ip.to_string(),
                    port: eff_port,
                    source: if src == "masque" { "masque" } else { "warp" },
                });
            }
        }
    }

    // 3. Dynamically fill remaining slots from user's CIDRs & ports (identical to VorteX_AWG_Probe.py)
    let cidr_pool: Vec<String> = if req.cidrs.is_empty() {
        if masque_mode {
            CLOUDFLARE_EDGE_CIDRS.iter().map(|s| s.to_string()).collect()
        } else {
            DEFAULT_WARP_CIDRS.iter().map(|s| s.to_string()).collect()
        }
    } else {
        req.cidrs.clone()
    };
    let port_pool: Vec<u16> = if req.ports.is_empty() {
        if masque_mode {
            DEFAULT_MASQUE_UDP_PORTS.iter().copied().take(11).collect()
        } else {
            CANONICAL_WG_WARP_PORTS.to_vec()
        }
    } else {
        req.ports.clone()
    };

    if req.mode == ScanMode::PortSweep {
        let base_ips = expand_cidrs(&cidr_pool, 6);
        for ip in base_ips {
            for &port in &port_pool {
                if targets.len() >= target_count {
                    break;
                }
                let key = format!("{ip}:{port}");
                if seen.insert(key) {
                    targets.push(EndpointTarget {
                        ip: ip.clone(),
                        port,
                        source: if masque_mode { "masque" } else { "warp" },
                    });
                }
            }
        }
        return targets;
    }

    // Collect valid IPv4 nets / standalone IPs
    let mut nets: Vec<Ipv4Net> = Vec::new();
    let mut single_ips: Vec<String> = Vec::new();
    for raw in &cidr_pool {
        let trimmed = raw.trim();
        if trimmed.is_empty() || parse_ip_port(trimmed).is_some() {
            continue;
        }
        if let Ok(net) = Ipv4Net::from_str(trimmed) {
            nets.push(net);
        } else if let Ok(ip) = Ipv4Addr::from_str(trimmed) {
            single_ips.push(ip.to_string());
        }
    }

    // First include explicit single IPs across ports
    for ip in &single_ips {
        for &port in &port_pool {
            if targets.len() >= target_count {
                break;
            }
            let key = format!("{ip}:{port}");
            if seen.insert(key) {
                targets.push(EndpointTarget {
                    ip: ip.clone(),
                    port,
                    source: if masque_mode { "masque" } else { "warp" },
                });
            }
        }
    }

    let max_attempts = (target_count * 12).max(400);
    let mut attempts = 0;
    while targets.len() < target_count && attempts < max_attempts && !nets.is_empty() {
        attempts += 1;
        let net = nets[random_range_usize(0, nets.len() - 1)];
        let port = port_pool[random_range_usize(0, port_pool.len() - 1)];
        let ip = sample_random_ipv4_from_net(net).to_string();
        let key = format!("{ip}:{port}");
        if seen.insert(key) {
            targets.push(EndpointTarget {
                ip,
                port,
                source: if masque_mode { "masque" } else { "warp" },
            });
        }
    }

    targets
}

fn sample_random_ipv4_from_net(net: Ipv4Net) -> Ipv4Addr {
    let prefix = net.prefix_len();
    if prefix >= 32 {
        return net.addr();
    }
    let host_bits = 32 - prefix;
    let max_hosts: u32 = if host_bits >= 20 {
        1 << 20
    } else {
        (1u32 << host_bits).saturating_sub(2).max(1)
    };
    let offset = 1 + (random_u32() % max_hosts);
    let base = u32::from(net.network());
    Ipv4Addr::from(base.wrapping_add(offset))
}

// ============================================================================
// RFC 5389 STUN Opener (Port-Reuse NAT / DPI Hole Punching — VorteX Engine)
// ============================================================================

fn ip_addr_eq(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    match (a.ip(), b.ip()) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x == y,
        (IpAddr::V6(x), IpAddr::V6(y)) => x == y,
        (IpAddr::V4(x), IpAddr::V6(y)) => y.to_ipv4_mapped() == Some(x),
        (IpAddr::V6(x), IpAddr::V4(y)) => x.to_ipv4_mapped() == Some(y),
    }
}

fn is_transient_udp_recv_err(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    )
}

fn is_fatal_udp_send_err(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AddrNotAvailable
    ) || matches!(
        e.raw_os_error(),
        Some(10051 | 10065 | 10049 | 10013 | 101 | 113 | 99 | 13)
    )
}

fn random_u32_range(min_v: u32, max_v: u32) -> u32 {
    let lo = min_v.min(max_v);
    let hi = min_v.max(max_v);
    if lo == hi {
        return lo;
    }
    let span = (hi - lo).saturating_add(1);
    lo.wrapping_add(random_u32() % span.max(1))
}

async fn resolve_stun_opener(server_str: &str) -> Option<SocketAddr> {
    let raw = server_str.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if matches!(lower.as_str(), "off" | "none" | "false" | "0") {
        return None;
    }
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Some(addr);
    }
    let with_port = if raw.contains(':') {
        raw.to_string()
    } else {
        format!("{raw}:3478")
    };
    if let Ok(Ok(mut iter)) =
        tokio::time::timeout(Duration::from_millis(1200), tokio::net::lookup_host(&with_port)).await
    {
        if let Some(found) = iter.find(|a| a.is_ipv4()).or_else(|| iter.next()) {
            return Some(found);
        }
    }
    // Fallback to direct IPv4 STUN server if DNS is blocked or returns empty
    "162.159.192.1:3478".parse().ok()
}

fn is_stun_packet(data: &[u8]) -> bool {
    data.len() >= 20 && data[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

/// Sends a 20-byte RFC 5389 STUN Binding Request on the SAME unconnected ephemeral UDP socket
/// and drains the STUN Binding Response (`65ms` max) so it never pollutes WireGuard/QUIC replies.
async fn send_stun_opener_on_socket(
    sock: &UdpSocket,
    target: SocketAddr,
    stun_addr: Option<SocketAddr>,
) -> bool {
    let Some(stun) = stun_addr else {
        return true;
    };
    if target.is_ipv6() != stun.is_ipv6() {
        return true;
    }
    let mut stun_pkt = Vec::with_capacity(20);
    // Binding Request (0x0001), Message Length (0x0000), Magic Cookie (0x2112A442)
    stun_pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]);
    stun_pkt.extend_from_slice(&random_bytes(12));
    match sock.send_to(&stun_pkt, stun).await {
        Ok(_) => {
            let mut drain_buf = [0u8; 512];
            let _ =
                tokio::time::timeout(Duration::from_millis(65), sock.recv_from(&mut drain_buf))
                    .await;
            true
        }
        Err(e) if is_fatal_udp_send_err(&e) => false,
        Err(_) => true,
    }
}

fn build_probe_amnezia_params(
    proto: VortexProto,
    creds: &WgProbeCredentials,
    masque_sni: &str,
) -> AmneziaParams {
    let ver = match proto {
        VortexProto::Awg10 => AmneziaVersion::Awg10,
        VortexProto::Awg15 => AmneziaVersion::Awg15,
        VortexProto::Awg20 => AmneziaVersion::Awg20,
        VortexProto::Awg31 => AmneziaVersion::Awg31,
        _ => AmneziaVersion::Awg20,
    };
    let mut params = creds.custom_amnezia.clone().unwrap_or_default();
    params.apply_scan_profile_with_sni(ver.as_conf_value(), creds.is_warp_peer, Some(masque_sni));
    if creds.is_warp_peer {
        params = params.warp_compatible_copy();
    }
    params
}

// ============================================================================
// Core VorteX Per-Endpoint Multi-Protocol Probe Engine
// ============================================================================

#[allow(clippy::too_many_arguments)]
async fn probe_vortex_endpoint(
    target: &EndpointTarget,
    creds: Option<&WgProbeCredentials>,
    decoys: &VortexDecoys,
    versions: &[VortexProto],
    rounds: u8,
    timeout_ms: u64,
    stun_addr: Option<SocketAddr>,
    masque_sni: &str,
    tls_connector: Arc<TlsConnector>,
    phys_if: Option<u32>,
    cancelled: &AtomicBool,
) -> Option<ScanResult> {
    if cancelled.load(Ordering::Relaxed) {
        return None;
    }

    let resolved_ip: IpAddr = match target.ip.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => {
            let lookup = tokio::time::timeout(
                Duration::from_millis(timeout_ms.min(1200)),
                tokio::net::lookup_host((target.ip.as_str(), target.port)),
            )
            .await
            .ok()?
            .ok()?;
            lookup.into_iter().next()?.ip()
        }
    };

    let has_wg_key = creds
        .map(|c| !c.private_key.trim().is_empty())
        .unwrap_or(false);

    let mut outcomes: Vec<VersionProbeOutcome> = Vec::with_capacity(versions.len());
    let mut all_rtts: Vec<u64> = Vec::new();
    let mut any_udp_open = false;
    let mut quic_fallback_tested = false;

    for (idx, &proto) in versions.iter().enumerate() {
        if cancelled.load(Ordering::Relaxed) {
            break;
        }
        if idx > 0 {
            // Exact VorteX 25ms inter-protocol pacing so ISP NAT doesn't drop sequential probes
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let mut v_rtts: Vec<u64> = Vec::new();
        let mut v_hs = false;
        let mut v_udp = false;
        let mut v_alpn: Option<String> = None;
        let mut v_tls_ver: Option<String> = None;
        let mut eff_port = target.port;

        match proto {
            VortexProto::MasqueH3 => {
                let h3_ports: Vec<u16> = if MASQUE_TLS_PORTS.contains(&target.port) {
                    vec![target.port]
                } else {
                    vec![443, target.port]
                };
                for r in 0..rounds {
                    if cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    let mut hit = false;
                    for &hp in &h3_ports {
                        let addr = SocketAddr::new(resolved_ip, hp);
                        if let Some(rtt) =
                            vortex_udp_quic_round(addr, timeout_ms.min(1300), stun_addr, phys_if)
                                .await
                        {
                            v_hs = true;
                            v_udp = true;
                            any_udp_open = true;
                            eff_port = hp;
                            v_alpn = Some("h3".into());
                            v_tls_ver = Some("QUIC".into());
                            v_rtts.push(rtt);
                            all_rtts.push(rtt);
                            hit = true;
                            break;
                        }
                    }
                    if r == 0 && !hit {
                        break;
                    }
                }
            }
            VortexProto::MasqueH2 => {
                let h2_port = if MASQUE_TLS_PORTS.contains(&target.port) {
                    target.port
                } else {
                    443
                };
                eff_port = h2_port;
                let addr = SocketAddr::new(resolved_ip, h2_port);
                for r in 0..rounds {
                    if cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some((is_h2, tls_v, alpn, rtt)) = vortex_masque_h2_round(
                        addr,
                        masque_sni,
                        timeout_ms.min(1600),
                        tls_connector.clone(),
                    )
                    .await
                    {
                        if is_h2 {
                            v_hs = true;
                        }
                        v_tls_ver = tls_v;
                        v_alpn = alpn;
                        v_rtts.push(rtt);
                        all_rtts.push(rtt);
                    } else if r == 0 && v_rtts.is_empty() {
                        break;
                    }
                }
            }
            wg_proto => {
                // Smart WARP/MASQUE port mapping (exact port of VorteX_AWG_Probe.py line 552)
                let wg_port = if (target.source == "warp" || target.source == "masque")
                    && MASQUE_TLS_PORTS.contains(&target.port)
                {
                    2408
                } else {
                    target.port
                };
                eff_port = wg_port;
                let addr = SocketAddr::new(resolved_ip, wg_port);

                if has_wg_key {
                    let c = creds.unwrap();
                    let probe_amnezia = if wg_proto == VortexProto::WgStandard {
                        None
                    } else {
                        Some(build_probe_amnezia_params(wg_proto, c, masque_sni))
                    };
                    for r in 0..rounds {
                        if cancelled.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Some(rtt) = vortex_wg_handshake_round(
                            addr,
                            c,
                            wg_proto,
                            decoys,
                            probe_amnezia.as_ref(),
                            timeout_ms,
                            stun_addr,
                            phys_if,
                        )
                        .await
                        {
                            v_hs = true;
                            v_udp = true;
                            any_udp_open = true;
                            v_alpn = Some(if wg_proto == VortexProto::WgStandard {
                                "wg".into()
                            } else {
                                "awg".into()
                            });
                            v_tls_ver = Some("Noise_IK".into());
                            v_rtts.push(rtt);
                            all_rtts.push(rtt);
                        } else if r == 0 && !v_hs {
                            break;
                        }
                    }
                } else if !quic_fallback_tested {
                    // Offline/unregistered fallback: run QUIC-443 once per endpoint instead of falsely repeating per AWG version
                    quic_fallback_tested = true;
                    let quic_addr = SocketAddr::new(resolved_ip, 443);
                    if let Some(rtt) =
                        vortex_udp_quic_round(quic_addr, timeout_ms.min(1200), stun_addr, phys_if)
                            .await
                    {
                        v_udp = true;
                        any_udp_open = true;
                        v_alpn = Some("quic".into());
                        v_tls_ver = Some("QUIC-443".into());
                        v_rtts.push(rtt);
                        all_rtts.push(rtt);
                    }
                } else {
                    continue;
                }
            }
        }

        let v_ok_cnt = v_rtts.len();
        let v_avg = if v_ok_cnt > 0 {
            Some((v_rtts.iter().sum::<u64>() / v_ok_cnt as u64).max(1))
        } else {
            None
        };
        let v_loss = (((rounds as usize).saturating_sub(v_ok_cnt.min(rounds as usize)) * 100)
            / (rounds as usize).max(1)) as u8;

        outcomes.push(VersionProbeOutcome {
            proto,
            ok: v_ok_cnt > 0,
            handshake_verified: v_hs,
            udp_open: v_udp,
            avg_latency_ms: v_avg,
            loss_percent: v_loss,
            alpn: v_alpn,
            tls_version: v_tls_ver,
            effective_port: eff_port,
        });
    }

    if cancelled.load(Ordering::Relaxed) && outcomes.iter().all(|o| !o.ok) {
        return None;
    }

    // Measure TCP:443 latency if H2 didn't already capture it (matches VorteX_AWG_Probe.py)
    let tcp_latency_ms = if let Some(h2_hit) = outcomes
        .iter()
        .find(|o| o.proto == VortexProto::MasqueH2 && o.ok && o.avg_latency_ms.is_some())
    {
        h2_hit.avg_latency_ms
    } else if outcomes.iter().any(|o| o.ok) {
        None
    } else {
        vortex_tcp_round(SocketAddr::new(resolved_ip, 443), timeout_ms.min(1100)).await
    };

    // Build compact per-version RTT breakdown string (e.g. "1:89ms | 1.5:85ms | 2:92ms | 3.1:90ms")
    let version_summary = if !has_wg_key && outcomes.iter().any(|o| o.ok && o.proto.is_wg_family())
    {
        outcomes
            .iter()
            .find(|o| o.ok)
            .and_then(|o| o.avg_latency_ms)
            .map(|ms| format!("QUIC-443:{}ms", ms))
            .unwrap_or_default()
    } else {
        outcomes
            .iter()
            .map(|o| match o.avg_latency_ms {
                Some(ms) if o.ok => format!("{}:{}ms", o.proto.short_tag(), ms),
                _ => format!("{}:X", o.proto.short_tag()),
            })
            .collect::<Vec<_>>()
            .join(" | ")
    };

    let working_amnezia_versions: Vec<String> = if !has_wg_key {
        outcomes
            .iter()
            .filter(|o| o.ok && !o.proto.is_wg_family())
            .map(|o| o.proto.short_tag().to_string())
            .collect()
    } else {
        outcomes
            .iter()
            .filter(|o| o.ok)
            .map(|o| o.proto.short_tag().to_string())
            .collect()
    };

    // Pick best passing protocol using exact VorteX ranking:
    // (0 if handshake_verified else 1, loss_percent, avg_latency_ms) with stealth tie-breaker within 15ms
    let mut passing: Vec<&VersionProbeOutcome> = outcomes
        .iter()
        .filter(|o| o.ok && o.avg_latency_ms.is_some())
        .collect();

    if passing.is_empty() {
        // Only surface tcp-only fallback if user had no WARP key & no UDP worked at all
        if !has_wg_key && tcp_latency_ms.is_some() {
            let tcp_ms = tcp_latency_ms.unwrap();
            let health = compute_vortex_health_score(false, false, 0, tcp_ms, 0);
            return Some(ScanResult {
                ip: target.ip.clone(),
                port: target.port,
                sni: Some(masque_sni.to_string()),
                avg_latency_ms: tcp_ms,
                tcp_latency_ms: Some(tcp_ms),
                jitter_ms: 0,
                loss_percent: 0,
                tls_verified: false,
                tls_version: Some("TCP-443".into()),
                alpn: None,
                health_score: health,
                endpoint: format!("{}:{}", target.ip, target.port),
                protocol_tag: "TCP-Only (Get WARP Key)".into(),
                recommended_opener: None,
                recommended_amnezia_profile: None,
                working_amnezia_versions: Vec::new(),
                handshake_verified: false,
                udp_open: false,
                stun_opener_used: stun_addr.is_some(),
                version_summary,
            });
        }
        return None;
    }

    passing.sort_by(|a, b| {
        let a_hs = if a.handshake_verified { 0u8 } else { 1u8 };
        let b_hs = if b.handshake_verified { 0u8 } else { 1u8 };
        let a_ms = a.avg_latency_ms.unwrap_or(99_999);
        let b_ms = b.avg_latency_ms.unwrap_or(99_999);
        a_hs.cmp(&b_hs)
            .then_with(|| a.loss_percent.cmp(&b.loss_percent))
            .then_with(|| {
                if a_ms.abs_diff(b_ms) <= 15 && a.proto.is_wg_family() && b.proto.is_wg_family() {
                    b.proto.stealth_rank().cmp(&a.proto.stealth_rank())
                } else {
                    a_ms.cmp(&b_ms)
                }
            })
    });

    let best = passing[0];
    let avg_ms = best.avg_latency_ms.unwrap_or(1);
    let jitter_ms = compute_jitter(&all_rtts);
    let health = compute_vortex_health_score(
        best.handshake_verified,
        any_udp_open || best.udp_open,
        best.loss_percent,
        avg_ms,
        jitter_ms,
    );

    let out_port = best.effective_port;
    let endpoint_str = if resolved_ip.is_ipv6() {
        format!("[{}]:{}", target.ip, out_port)
    } else {
        format!("{}:{}", target.ip, out_port)
    };

    let proto_tag = if !best.handshake_verified && best.proto.is_wg_family() {
        "UDP/QUIC Probe (Need WARP Key)".to_string()
    } else if working_amnezia_versions.len() > 1 {
        format!(
            "{} ({})",
            best.proto.display_proto(),
            working_amnezia_versions.join("/")
        )
    } else {
        best.proto.display_proto().to_string()
    };

    let recommended_profile = if !best.handshake_verified && best.proto.is_wg_family() {
        None
    } else {
        Some(best.proto.id().to_string())
    };

    Some(ScanResult {
        ip: target.ip.clone(),
        port: out_port,
        sni: Some(masque_sni.to_string()),
        avg_latency_ms: avg_ms,
        tcp_latency_ms,
        jitter_ms,
        loss_percent: best.loss_percent,
        tls_verified: best.handshake_verified,
        tls_version: best.tls_version.clone(),
        alpn: best.alpn.clone(),
        health_score: health,
        endpoint: endpoint_str,
        protocol_tag: proto_tag,
        recommended_opener: if stun_addr.is_some() {
            Some("stun".into())
        } else {
            None
        },
        recommended_amnezia_profile: recommended_profile,
        working_amnezia_versions,
        handshake_verified: best.handshake_verified,
        udp_open: any_udp_open || best.udp_open,
        stun_opener_used: stun_addr.is_some(),
        version_summary,
    })
}

/// Exact Rust port of VorteX `wg_handshake_round`:
/// 1. Unconnected physical UDP socket (`IP_UNICAST_IF` + `SIO_UDP_CONNRESET = FALSE` on Windows)
/// 2. Optional RFC 5389 STUN Opener hole-punch on the SAME socket + 65ms response drain
/// 3. Per-version AmneziaWG CPS decoys (`I1..I5`) + `Jc`/`Jmin`/`Jmax`/jitter synced with `AmneziaParams`
/// 4. Genuine BoringTun WireGuard Noise_IKpsk2 Handshake Initiation (`S1` + `H1`..`H1_max` or reserved)
/// 5. Strict loop verification of Type-2 Handshake Response (`len >= s2 + 92`, `h2..=h2_max`, `r_recv == sender_idx`)
///    or Type-3 Cookie Reply (`len >= s3 + 64`, `h3..=h3_max`, `r_recv == sender_idx`), skipping stray packets & transient errors.
#[allow(clippy::too_many_arguments)]
async fn vortex_wg_handshake_round(
    target: SocketAddr,
    creds: &WgProbeCredentials,
    proto: VortexProto,
    decoys: &VortexDecoys,
    probe_amnezia: Option<&AmneziaParams>,
    timeout_ms: u64,
    stun_addr: Option<SocketAddr>,
    phys_if: Option<u32>,
) -> Option<u64> {
    let mut tunn = crate::tunnel::build_boringtun_raw(
        &creds.private_key,
        &creds.public_key,
        &creds.preshared_key,
        15,
    )
    .ok()?;

    let sock = match crate::tunnel::bind_physical_udp(target.is_ipv6(), phys_if) {
        Ok(s) => s,
        Err(_) => {
            let bind_str = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            UdpSocket::bind(bind_str).await.ok()?
        }
    };

    // 1. Send RFC 5389 STUN Opener on SAME ephemeral UDP socket + drain reply
    if !send_stun_opener_on_socket(&sock, target, stun_addr).await {
        return None;
    }

    // 2. Send version-specific CPS decoys + Junk bursts aligned with AmneziaParams
    match proto {
        VortexProto::WgStandard => {}
        VortexProto::Awg10 | VortexProto::Awg15 | VortexProto::Awg20 | VortexProto::Awg31 => {
            if let Some(ap) = probe_amnezia {
                let jitter_step = ap.packet_jitter_ms.min(8) as u64;
                let cps_tags = [&ap.i1, &ap.i2, &ap.i3, &ap.i4, &ap.i5];
                for (i, tag) in cps_tags.iter().enumerate() {
                    let pkt = if !tag.trim().is_empty() {
                        compile_vortex_cps_tag(tag)
                    } else if proto == VortexProto::Awg15 && i == 0 {
                        decoys.i1.clone()
                    } else {
                        Vec::new()
                    };
                    if !pkt.is_empty() {
                        if let Err(e) = sock.send_to(&pkt, target).await {
                            if is_fatal_udp_send_err(&e) {
                                return None;
                            }
                        }
                        if jitter_step > 0 {
                            tokio::time::sleep(Duration::from_millis(jitter_step)).await;
                        }
                    }
                }
                let jc = ap.jc.min(16);
                let jmin = ap.jmin.min(ap.jmax).max(1) as usize;
                let jmax = ap.jmax.max(ap.jmin).clamp(1, 1024) as usize;
                for _ in 0..jc {
                    let sz = random_range_usize(jmin, jmax);
                    if let Err(e) = sock.send_to(&random_bytes(sz), target).await {
                        if is_fatal_udp_send_err(&e) {
                            return None;
                        }
                    }
                    if jitter_step > 0 {
                        tokio::time::sleep(Duration::from_millis(jitter_step.min(4))).await;
                    }
                }
            } else {
                for _ in 0..VORTEX_AWG_JC {
                    let sz = random_range_usize(VORTEX_AWG_JMIN as usize, VORTEX_AWG_JMAX as usize);
                    if let Err(e) = sock.send_to(&random_bytes(sz), target).await {
                        if is_fatal_udp_send_err(&e) {
                            return None;
                        }
                    }
                }
            }
        }
        VortexProto::MasqueH3 | VortexProto::MasqueH2 => return None,
    }

    // 3. Build WireGuard Noise_IKpsk2 Handshake Initiation (Type 1)
    let mut out_buf = vec![0u8; 2048];
    let raw_init = match tunn.format_handshake_initiation(&mut out_buf, false) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        _ => return None,
    };
    if raw_init.len() < 148 {
        return None;
    }
    let sender_idx = u32::from_le_bytes([raw_init[4], raw_init[5], raw_init[6], raw_init[7]]);

    // Determine framing parameters (WARP peers keep s1..s3=0, h1..h3=1..3; custom AWG servers use S1..S3 & H1..H3 ranges)
    let (h1_send, h2_min, h2_max, h3_min, h3_max, s1, s2, s3) =
        if proto == VortexProto::WgStandard || creds.is_warp_peer {
            (1u32, 2u32, 2u32, 3u32, 3u32, 0usize, 0usize, 0usize)
        } else if let Some(custom) = probe_amnezia.or(creds.custom_amnezia.as_ref()) {
            (
                random_u32_range(custom.h1, custom.h1_max.max(custom.h1)),
                custom.h2,
                custom.h2_max.max(custom.h2),
                custom.h3,
                custom.h3_max.max(custom.h3),
                custom.s1 as usize,
                custom.s2 as usize,
                custom.s3 as usize,
            )
        } else {
            (1u32, 2u32, 2u32, 3u32, 3u32, 0usize, 0usize, 0usize)
        };

    let mut wire_init = Vec::with_capacity(s1 + raw_init.len());
    if s1 > 0 {
        wire_init.extend_from_slice(&random_bytes(s1));
    }
    let mut body = raw_init;
    if h1_send != 1 {
        body[0..4].copy_from_slice(&h1_send.to_le_bytes());
    } else if let Some(res) = creds.reserved {
        if (res[0] | res[1] | res[2]) != 0 {
            body[1] = res[0];
            body[2] = res[1];
            body[3] = res[2];
        }
    }
    wire_init.extend_from_slice(&body);

    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms);
    sock.send_to(&wire_init, target).await.ok()?;

    // 4. Strictly verify Type-2 Handshake Response or Type-3 Cookie Reply from `target`
    let mut rx = vec![0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, sock.recv_from(&mut rx)).await {
            Ok(Ok((n, r_addr))) => {
                let reply = &rx[..n];
                // Ignore stray STUN packets or replies from unrelated endpoints
                if is_stun_packet(reply) || !ip_addr_eq(r_addr, target) {
                    continue;
                }
                let elapsed = start.elapsed().as_millis().max(1) as u64;
                // Type 2 Handshake Response (`len >= s2 + 92`)
                if reply.len() >= s2 + 92 {
                    let r_type = u32::from_le_bytes([
                        reply[s2],
                        reply[s2 + 1],
                        reply[s2 + 2],
                        reply[s2 + 3],
                    ]);
                    let r_recv = u32::from_le_bytes([
                        reply[s2 + 8],
                        reply[s2 + 9],
                        reply[s2 + 10],
                        reply[s2 + 11],
                    ]);
                    let type_ok =
                        (h2_min..=h2_max).contains(&r_type) || (h2_min == 2 && reply[s2] == 2);
                    if type_ok && r_recv == sender_idx {
                        return Some(elapsed);
                    }
                }
                // Type 3 Cookie Reply (`len >= s3 + 64`)
                if reply.len() >= s3 + 64 {
                    let r_type = u32::from_le_bytes([
                        reply[s3],
                        reply[s3 + 1],
                        reply[s3 + 2],
                        reply[s3 + 3],
                    ]);
                    let r_recv = u32::from_le_bytes([
                        reply[s3 + 4],
                        reply[s3 + 5],
                        reply[s3 + 6],
                        reply[s3 + 7],
                    ]);
                    let type_ok =
                        (h3_min..=h3_max).contains(&r_type) || (h3_min == 3 && reply[s3] == 3);
                    if type_ok && r_recv == sender_idx {
                        return Some(elapsed);
                    }
                }
                // Keep waiting until deadline in case an echo/stray packet arrived before the real handshake reply
                continue;
            }
            Ok(Err(e)) if is_transient_udp_recv_err(&e) => continue,
            _ => return None,
        }
    }
}

/// Builds VorteX's 1200-byte GREASE QUIC Version-Negotiation probe (`0xC0 0x0a0a0a0a`),
/// which forces every QUIC / MASQUE H3 server to respond immediately without full crypto.
fn build_vortex_quic_probe_packet() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xC0;
    pkt[1..5].copy_from_slice(&[0x0A, 0x0A, 0x0A, 0x0A]);
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&random_bytes(8));
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&random_bytes(8));
    pkt
}

/// Exact Rust port of VorteX `udp_quic_round` (with STUN Opener + strict source & STUN packet filtering).
async fn vortex_udp_quic_round(
    target: SocketAddr,
    timeout_ms: u64,
    stun_addr: Option<SocketAddr>,
    phys_if: Option<u32>,
) -> Option<u64> {
    let sock = match crate::tunnel::bind_physical_udp(target.is_ipv6(), phys_if) {
        Ok(s) => s,
        Err(_) => {
            let bind_str = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            UdpSocket::bind(bind_str).await.ok()?
        }
    };

    if !send_stun_opener_on_socket(&sock, target, stun_addr).await {
        return None;
    }

    let probe = build_vortex_quic_probe_packet();
    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms);
    sock.send_to(&probe, target).await.ok()?;

    let mut rx = vec![0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, sock.recv_from(&mut rx)).await {
            Ok(Ok((n, r_addr))) => {
                let reply = &rx[..n];
                if is_stun_packet(reply) || !ip_addr_eq(r_addr, target) || reply.len() < 8 {
                    continue;
                }
                return Some(start.elapsed().as_millis().max(1) as u64);
            }
            Ok(Err(e)) if is_transient_udp_recv_err(&e) => continue,
            _ => return None,
        }
    }
}

/// Exact Rust port of VorteX `masque_h2_round`: TLS 1.3 + ALPN `h2` handshake against `target`.
async fn vortex_masque_h2_round(
    target: SocketAddr,
    sni: &str,
    timeout_ms: u64,
    tls_connector: Arc<TlsConnector>,
) -> Option<(bool, Option<String>, Option<String>, u64)> {
    let host = if sni.trim().is_empty() {
        DEFAULT_MASQUE_SNI
    } else {
        sni.trim()
    };
    let server_name = ServerName::try_from(host.to_string()).ok()?;
    let start = Instant::now();
    let tcp = tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(target))
        .await
        .ok()?
        .ok()?;
    let _ = tcp.set_nodelay(true);
    let tls = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tls_connector.connect(server_name, tcp),
    )
    .await
    .ok()?
    .ok()?;
    let elapsed = start.elapsed().as_millis().max(1) as u64;
    let (_, conn) = tls.get_ref();
    let tls_ver = conn.protocol_version().map(|v| match v {
        ProtocolVersion::TLSv1_3 => "TLS 1.3".to_string(),
        ProtocolVersion::TLSv1_2 => "TLS 1.2".to_string(),
        other => format!("{other:?}"),
    });
    let alpn = conn
        .alpn_protocol()
        .map(|a| String::from_utf8_lossy(a).to_string());
    let is_h2 = alpn.as_deref() == Some("h2");
    Some((is_h2, tls_ver, alpn, elapsed))
}

async fn vortex_tcp_round(target: SocketAddr, timeout_ms: u64) -> Option<u64> {
    let start = Instant::now();
    match tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(target)).await {
        Ok(Ok(_)) => Some(start.elapsed().as_millis().max(1) as u64),
        _ => None,
    }
}

/// Exact Rust port of VorteX `probe_sni`:
/// Resolves DNS (rejects `POISONED_IPS`), probes QUIC UDP support, runs TCP + TLS 1.3 + ALPN `h2`,
/// and scores total latency (`dns + tcp + tls`).
async fn probe_sni_vortex(
    hostname: &str,
    port: u16,
    override_ip: Option<&str>,
    timeout_ms: u64,
    tls_connector: Arc<TlsConnector>,
    stun_addr: Option<SocketAddr>,
    phys_if: Option<u32>,
) -> Option<ScanResult> {
    let clean_host = hostname.trim().to_ascii_lowercase();
    if clean_host.is_empty() {
        return None;
    }

    let dns_start = Instant::now();
    let resolved_ip: IpAddr = if let Some(ov) = override_ip {
        ov.parse::<IpAddr>().ok()?
    } else {
        let mut iter = tokio::time::timeout(
            Duration::from_millis(timeout_ms.min(1400)),
            tokio::net::lookup_host((clean_host.as_str(), port)),
        )
        .await
        .ok()?
        .ok()?;
        iter.find(|a| a.is_ipv4()).or_else(|| iter.next())?.ip()
    };
    let dns_ms = if override_ip.is_some() {
        0
    } else {
        dns_start.elapsed().as_millis().max(1) as u64
    };

    let ip_str = resolved_ip.to_string();
    if POISONED_IPS.contains(&ip_str.as_str()) {
        return None;
    }

    let target = SocketAddr::new(resolved_ip, port);
    let quic_ok = vortex_udp_quic_round(target, timeout_ms.min(900), stun_addr, phys_if)
        .await
        .is_some();

    let t0 = Instant::now();
    let tcp = tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(target))
        .await
        .ok()?
        .ok()?;
    let _ = tcp.set_nodelay(true);
    let tcp_ms = t0.elapsed().as_millis().max(1) as u64;

    let server_name = ServerName::try_from(clean_host.clone()).ok()?;
    let t1 = Instant::now();
    let tls = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tls_connector.connect(server_name, tcp),
    )
    .await
    .ok()?
    .ok()?;
    let tls_ms = t1.elapsed().as_millis().max(1) as u64;
    let total_ms = dns_ms + tcp_ms + tls_ms;

    let (_, conn) = tls.get_ref();
    let tls_ver = conn.protocol_version().map(|v| match v {
        ProtocolVersion::TLSv1_3 => "TLS 1.3".to_string(),
        ProtocolVersion::TLSv1_2 => "TLS 1.2".to_string(),
        other => format!("{other:?}"),
    });
    let alpn = conn
        .alpn_protocol()
        .map(|a| String::from_utf8_lossy(a).to_string());

    let health = compute_vortex_health_score(true, quic_ok, 0, total_ms, 0);
    let mut tags = vec!["TLS".to_string()];
    if alpn.as_deref() == Some("h2") {
        tags.push("h2".into());
    }
    if quic_ok {
        tags.push("QUIC".into());
    }

    Some(ScanResult {
        ip: ip_str.clone(),
        port,
        sni: Some(clean_host.clone()),
        avg_latency_ms: total_ms,
        tcp_latency_ms: Some(tcp_ms),
        jitter_ms: 0,
        loss_percent: 0,
        tls_verified: true,
        tls_version: tls_ver,
        alpn,
        health_score: health,
        endpoint: format!("{ip_str}:{port}"),
        protocol_tag: if quic_ok {
            "SNI · TLS+QUIC".into()
        } else {
            "SNI · TLS 1.3".into()
        },
        recommended_opener: Some(if quic_ok { "stun".into() } else { "tls-fragment".into() }),
        recommended_amnezia_profile: None,
        working_amnezia_versions: tags,
        handshake_verified: true,
        udp_open: quic_ok,
        stun_opener_used: stun_addr.is_some(),
        version_summary: format!(
            "DNS:{}ms | TCP:{}ms | TLS:{}ms{}",
            dns_ms,
            tcp_ms,
            tls_ms,
            if quic_ok { " | QUIC:OK" } else { "" }
        ),
    })
}

#[allow(clippy::too_many_arguments)]
async fn probe_masque_opener_variant(
    ip: &str,
    port: u16,
    sni: &str,
    opener: &str,
    rounds: u8,
    timeout_ms: u64,
    tls_connector: Arc<TlsConnector>,
    stun_addr: Option<SocketAddr>,
    phys_if: Option<u32>,
) -> Option<ScanResult> {
    let ip_addr = ip.parse::<IpAddr>().ok()?;
    let target = SocketAddr::new(ip_addr, port);
    let mut rtts = Vec::new();
    let mut alpn = None;
    let mut tls_ver = None;
    let mut udp_open = false;

    for r in 0..rounds {
        let hit = match opener {
            "stun" => {
                let res = vortex_udp_quic_round(target, timeout_ms.min(1300), stun_addr, phys_if)
                    .await;
                if res.is_some() {
                    udp_open = true;
                    alpn = Some("h3".into());
                    tls_ver = Some("QUIC".into());
                }
                res
            }
            "quic-v2" => {
                let res = probe_quic_v2_initial(target, timeout_ms.min(1300), phys_if).await;
                if res.is_some() {
                    udp_open = true;
                    alpn = Some("h3".into());
                    tls_ver = Some("QUIC v2".into());
                }
                res
            }
            "dns" => {
                let dns_decoy = compile_vortex_cps_tag(&build_dns_cps_i3(sni));
                let res =
                    probe_udp_decoy_then_quic(target, &dns_decoy, timeout_ms.min(1300), phys_if)
                        .await;
                if res.is_some() {
                    udp_open = true;
                    alpn = Some("h3".into());
                    tls_ver = Some("QUIC".into());
                }
                res
            }
            _ => {
                // tls-fragment over H2
                let h2_target = SocketAddr::new(
                    ip_addr,
                    if MASQUE_TLS_PORTS.contains(&port) {
                        port
                    } else {
                        443
                    },
                );
                if let Some((is_h2, tv, a, ms)) =
                    vortex_masque_h2_round(h2_target, sni, timeout_ms.min(1600), tls_connector.clone())
                        .await
                {
                    if is_h2 {
                        tls_ver = tv;
                        alpn = a;
                        Some(ms)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        if let Some(ms) = hit {
            rtts.push(ms);
        } else if r == 0 {
            break;
        }
    }

    if rtts.is_empty() {
        return None;
    }
    let avg = (rtts.iter().sum::<u64>() / rtts.len() as u64).max(1);
    let jitter = compute_jitter(&rtts);
    let loss = (((rounds as usize).saturating_sub(rtts.len()) * 100) / (rounds as usize).max(1)) as u8;
    let health = compute_vortex_health_score(true, udp_open, loss, avg, jitter);

    Some(ScanResult {
        ip: ip.to_string(),
        port,
        sni: Some(sni.to_string()),
        avg_latency_ms: avg,
        tcp_latency_ms: if opener == "tls-fragment" {
            Some(avg)
        } else {
            None
        },
        jitter_ms: jitter,
        loss_percent: loss,
        tls_verified: true,
        tls_version: tls_ver,
        alpn,
        health_score: health,
        endpoint: format!("{ip}:{port}"),
        protocol_tag: format!("Opener · {opener}"),
        recommended_opener: Some(opener.to_string()),
        recommended_amnezia_profile: Some(if opener == "tls-fragment" {
            "masque-h2".into()
        } else {
            "masque-h3".into()
        }),
        working_amnezia_versions: vec![opener.to_string()],
        handshake_verified: true,
        udp_open,
        stun_opener_used: opener == "stun" && stun_addr.is_some(),
        version_summary: format!("{opener}:{avg}ms"),
    })
}

async fn probe_quic_v2_initial(
    target: SocketAddr,
    timeout_ms: u64,
    phys_if: Option<u32>,
) -> Option<u64> {
    let sock = match crate::tunnel::bind_physical_udp(target.is_ipv6(), phys_if) {
        Ok(s) => s,
        Err(_) => {
            let bind_str = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            UdpSocket::bind(bind_str).await.ok()?
        }
    };
    let mut pkt = vec![0u8; 1200];
    // RFC 9369 QUIC v2 Initial header (version 0x6b3343cf)
    pkt[0] = 0xD0;
    pkt[1..5].copy_from_slice(&[0x6B, 0x33, 0x43, 0xCF]);
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&random_bytes(8));
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&random_bytes(8));

    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms);
    sock.send_to(&pkt, target).await.ok()?;
    let mut rx = [0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, sock.recv_from(&mut rx)).await {
            Ok(Ok((n, r_addr))) => {
                if !ip_addr_eq(r_addr, target) || n < 8 {
                    continue;
                }
                return Some(start.elapsed().as_millis().max(1) as u64);
            }
            Ok(Err(e)) if is_transient_udp_recv_err(&e) => continue,
            _ => return None,
        }
    }
}

async fn probe_udp_decoy_then_quic(
    target: SocketAddr,
    decoy: &[u8],
    timeout_ms: u64,
    phys_if: Option<u32>,
) -> Option<u64> {
    let sock = match crate::tunnel::bind_physical_udp(target.is_ipv6(), phys_if) {
        Ok(s) => s,
        Err(_) => {
            let bind_str = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            UdpSocket::bind(bind_str).await.ok()?
        }
    };
    if !decoy.is_empty() {
        if let Err(e) = sock.send_to(decoy, target).await {
            if is_fatal_udp_send_err(&e) {
                return None;
            }
        }
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
    let probe = build_vortex_quic_probe_packet();
    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms);
    sock.send_to(&probe, target).await.ok()?;
    let mut rx = [0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, sock.recv_from(&mut rx)).await {
            Ok(Ok((n, r_addr))) => {
                if !ip_addr_eq(r_addr, target) || n < 8 {
                    continue;
                }
                return Some(start.elapsed().as_millis().max(1) as u64);
            }
            Ok(Err(e)) if is_transient_udp_recv_err(&e) => continue,
            _ => return None,
        }
    }
}

// ============================================================================
// Exact VorteX Ranking, Scoring & Helper Utilities
// ============================================================================

/// Exact VorteX ranking:
/// 1. `handshake_verified` (tier 0) > `udp_open` (tier 1) > `tcp-only` (tier 2)
/// 2. Lowest `loss_percent`
/// 3. Lowest `avg_latency_ms`
/// 4. Lowest `jitter_ms`
/// 5. More verified Amnezia/protocol versions
/// 6. Highest `health_score`
fn sort_results(results: &mut [ScanResult]) {
    results.sort_by(|a, b| {
        let tier = |r: &ScanResult| -> u8 {
            if r.handshake_verified {
                0
            } else if r.udp_open {
                1
            } else {
                2
            }
        };
        tier(a)
            .cmp(&tier(b))
            .then_with(|| a.loss_percent.cmp(&b.loss_percent))
            .then_with(|| a.avg_latency_ms.cmp(&b.avg_latency_ms))
            .then_with(|| a.jitter_ms.cmp(&b.jitter_ms))
            .then_with(|| {
                b.working_amnezia_versions
                    .len()
                    .cmp(&a.working_amnezia_versions.len())
            })
            .then_with(|| b.health_score.cmp(&a.health_score))
    });
}

fn compute_jitter(rtts: &[u64]) -> u64 {
    if rtts.len() < 2 {
        return 0;
    }
    let mut diff_sum = 0u64;
    for w in rtts.windows(2) {
        diff_sum += w[0].abs_diff(w[1]);
    }
    diff_sum / (rtts.len() - 1) as u64
}

fn compute_vortex_health_score(
    handshake_verified: bool,
    udp_open: bool,
    loss_percent: u8,
    avg_ms: u64,
    jitter_ms: u64,
) -> u8 {
    let mut score: i32 = 0;
    if handshake_verified {
        score += 40;
    } else if udp_open {
        score += 24;
    } else {
        score += 10;
    }
    score += match loss_percent {
        0 => 30,
        1..=35 => 16,
        _ => 4,
    };
    score += match avg_ms {
        0..=90 => 20,
        91..=160 => 17,
        161..=260 => 13,
        261..=450 => 8,
        _ => 3,
    };
    score += match jitter_ms {
        0..=20 => 10,
        21..=60 => 6,
        _ => 2,
    };
    score.clamp(0, 100) as u8
}

#[allow(deprecated)]
fn build_tls_connector() -> TlsConnector {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid default TLS protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

fn parse_ip_port(raw: &str) -> Option<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() || s.contains('/') {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (ip, port_s) = rest.split_once("]:")?;
        let port = port_s.parse::<u16>().ok()?;
        let _ = ip.parse::<IpAddr>().ok()?;
        return Some((ip.to_string(), port));
    }
    let (ip, port_s) = s.rsplit_once(':')?;
    let port = port_s.parse::<u16>().ok()?;
    let _ = ip.parse::<IpAddr>().ok()?;
    Some((ip.to_string(), port))
}

fn expand_cidrs(cidrs: &[String], max_ips: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in cidrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((ip, _)) = parse_ip_port(trimmed) {
            if seen.insert(ip.clone()) {
                out.push(ip);
            }
        } else if let Ok(net) = Ipv4Net::from_str(trimmed) {
            for _ in 0..4 {
                if out.len() >= max_ips {
                    break;
                }
                let ip = sample_random_ipv4_from_net(net).to_string();
                if seen.insert(ip.clone()) {
                    out.push(ip);
                }
            }
        } else if let Ok(ip) = IpAddr::from_str(trimmed) {
            let s = ip.to_string();
            if seen.insert(s.clone()) {
                out.push(s);
            }
        }
        if out.len() >= max_ips {
            break;
        }
    }
    out
}
