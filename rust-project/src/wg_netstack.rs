use anyhow::{anyhow, Result};
use parking_lot::Mutex;
use rand::RngCore;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot, watch};

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;

/// Conservative MSS fitting cleanly inside MTU 1280 (even with double-hop WireGuard-in-WireGuard).
const VIRTUAL_TCP_MSS: usize = 1140;
const VIRTUAL_RCV_WINDOW: u16 = 65535;
const VIRTUAL_MAX_IN_FLIGHT: usize = 32 * 1024;
const VIRTUAL_DUPLEX_BUF: usize = 256 * 1024;

#[derive(Debug, Clone)]
struct TcpInboundSeg {
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: Vec<u8>,
}

/// Pure-Rust zero-Wintun userspace TCP/UDP-over-WireGuard/AmneziaWG network stack.
/// Enables `LocalProxyOnly` (`127.0.0.1:10808`) and isolated `SplitTunnel` mode with
/// ZERO Wintun network adapter, ZERO Administrator privileges, and ZERO OS routing/DNS changes.
pub struct WgNetStack {
    local_ipv4: Ipv4Addr,
    tun_tx: mpsc::Sender<Vec<u8>>,
    shutdown_rx: watch::Receiver<bool>,
    ip_ident: AtomicU16,
    next_ephemeral_port: AtomicU16,
    tcp_demux: Mutex<HashMap<(u16, Ipv4Addr, u16), mpsc::UnboundedSender<TcpInboundSeg>>>,
    udp_waiters: Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>,
}

impl WgNetStack {
    pub fn new(
        local_ipv4: Ipv4Addr,
        tun_tx: mpsc::Sender<Vec<u8>>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let mut seed = [0u8; 2];
        rand::thread_rng().fill_bytes(&mut seed);
        let start_port = 33_000 + (u16::from_be_bytes(seed) % 24_000);
        Arc::new(Self {
            local_ipv4,
            tun_tx,
            shutdown_rx,
            ip_ident: AtomicU16::new(100),
            next_ephemeral_port: AtomicU16::new(start_port),
            tcp_demux: Mutex::new(HashMap::new()),
            udp_waiters: Mutex::new(HashMap::new()),
        })
    }

    fn next_id(&self) -> u16 {
        self.ip_ident.fetch_add(1, Ordering::Relaxed)
    }

    fn alloc_tcp_port(
        &self,
        dst_v4: Ipv4Addr,
        dst_port: u16,
        tx: mpsc::UnboundedSender<TcpInboundSeg>,
    ) -> Result<u16> {
        let mut demux = self.tcp_demux.lock();
        for _ in 0..28_000 {
            let p = self.next_ephemeral_port.fetch_add(1, Ordering::Relaxed);
            let port = 32_768 + (p % 28_000);
            let key = (port, dst_v4, dst_port);
            if !demux.contains_key(&key) {
                demux.insert(key, tx);
                return Ok(port);
            }
        }
        Err(anyhow!("WgNetStack: exhausted ephemeral TCP ports"))
    }

    /// Feeds a decrypted IPv4 packet arriving from BoringTun into the userspace TCP/UDP demultiplexer.
    pub fn on_inbound_ip_packet(&self, pkt: &[u8]) {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return;
        }
        let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
        if total_len < ihl {
            return;
        }
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        if dst_ip != self.local_ipv4 {
            return;
        }

        if proto == 17 {
            // UDP
            if total_len < ihl + 8 {
                return;
            }
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
            let payload_end = if udp_len >= 8 {
                (ihl + udp_len).min(total_len)
            } else {
                total_len
            };
            if payload_end > ihl + 8 {
                let waiter = self.udp_waiters.lock().remove(&dst_port);
                if let Some(tx) = waiter {
                    let _ = tx.send(pkt[ihl + 8..payload_end].to_vec());
                }
            }
        } else if proto == 6 {
            // TCP
            if total_len < ihl + 20 {
                return;
            }
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            let seq = u32::from_be_bytes([
                pkt[ihl + 4],
                pkt[ihl + 5],
                pkt[ihl + 6],
                pkt[ihl + 7],
            ]);
            let ack = u32::from_be_bytes([
                pkt[ihl + 8],
                pkt[ihl + 9],
                pkt[ihl + 10],
                pkt[ihl + 11],
            ]);
            let data_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
            if data_off < 20 || ihl + data_off > total_len {
                return;
            }
            let flags = pkt[ihl + 13];
            let window = u16::from_be_bytes([pkt[ihl + 14], pkt[ihl + 15]]);
            let payload = pkt[ihl + data_off..total_len].to_vec();

            let key = (dst_port, src_ip, src_port);
            let tx_opt = self.tcp_demux.lock().get(&key).cloned();
            if let Some(tx) = tx_opt {
                if tx
                    .send(TcpInboundSeg {
                        seq,
                        ack,
                        flags,
                        window,
                        payload,
                    })
                    .is_err()
                {
                    self.tcp_demux.lock().remove(&key);
                }
            } else if (flags & TCP_FLAG_RST) == 0 {
                let rst_seq = if (flags & TCP_FLAG_ACK) != 0 { ack } else { 0 };
                let rst_pkt = build_ipv4_tcp_packet(
                    self.local_ipv4,
                    dst_port,
                    src_ip,
                    src_port,
                    rst_seq,
                    seq.wrapping_add(1),
                    TCP_FLAG_RST | TCP_FLAG_ACK,
                    0,
                    &[],
                    &[],
                    self.next_id(),
                );
                let _ = self.tun_tx.try_send(rst_pkt);
            }
        }
    }

    /// Resolves a domain name to an IPv4 address by sending an RFC 1035 DNS A query directly
    /// through the encrypted BoringTun tunnel (completely immune to ISP DNS poisoning).
    pub async fn resolve_ipv4(&self, host: &str, dns_servers: &[Ipv4Addr]) -> Result<Ipv4Addr> {
        let clean = host.trim().trim_end_matches('.');
        if let Ok(IpAddr::V4(v4)) = clean.parse::<IpAddr>() {
            return Ok(v4);
        }
        if clean.is_empty() || clean.len() > 253 {
            return Err(anyhow!("Invalid DNS hostname: {host}"));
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
                return Err(anyhow!("Invalid DNS label in {host}"));
            }
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0x00);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        let fallback_dns = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
        let targets: &[Ipv4Addr] = if dns_servers.is_empty() {
            &fallback_dns
        } else {
            dns_servers
        };

        for attempt in 0..2 {
            let local_port = 40_000 + (self.next_ephemeral_port.fetch_add(1, Ordering::Relaxed) % 20_000);
            let (tx, rx) = oneshot::channel::<Vec<u8>>();
            self.udp_waiters.lock().insert(local_port, tx);

            for &dns_ip in targets.iter().take(2) {
                let pkt = build_ipv4_udp_packet(
                    self.local_ipv4,
                    local_port,
                    dns_ip,
                    53,
                    &query,
                    self.next_id(),
                );
                let _ = self.tun_tx.send(pkt).await;
            }

            let wait_ms = if attempt == 0 { 1100 } else { 1400 };
            let resp = tokio::time::timeout(Duration::from_millis(wait_ms), rx).await;
            self.udp_waiters.lock().remove(&local_port);

            if let Ok(Ok(raw)) = resp {
                if let Some(ip) = parse_dns_a_record(&raw, tx_id) {
                    return Ok(ip);
                }
            }
        }

        Err(anyhow!("Tunnel DNS lookup failed for {host}"))
    }

    /// Resolves `host` via tunnel DNS (if needed) and opens a real client-side TCP stream through BoringTun.
    pub async fn connect_tcp_host(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        dns_servers: &[Ipv4Addr],
        timeout_ms: u64,
    ) -> Result<DuplexStream> {
        let dst_v4 = if let Ok(IpAddr::V4(v4)) = host.trim().parse::<IpAddr>() {
            v4
        } else {
            self.resolve_ipv4(host, dns_servers).await?
        };
        self.connect_tcp(dst_v4, port, timeout_ms).await
    }

    /// Opens a real RFC 793 client-side TCP stream directly through BoringTun without any Wintun NIC.
    pub async fn connect_tcp(
        self: &Arc<Self>,
        dst_v4: Ipv4Addr,
        dst_port: u16,
        timeout_ms: u64,
    ) -> Result<DuplexStream> {
        let (seg_tx, mut seg_rx) = mpsc::unbounded_channel::<TcpInboundSeg>();
        let local_port = self.alloc_tcp_port(dst_v4, dst_port, seg_tx)?;
        let flow_key = (local_port, dst_v4, dst_port);

        let iss: u32 = {
            let mut b = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut b);
            u32::from_be_bytes(b)
        };
        let mss_opt = [
            0x02u8,
            0x04,
            ((VIRTUAL_TCP_MSS as u16) >> 8) as u8,
            (VIRTUAL_TCP_MSS as u16 & 0xFF) as u8,
        ];

        let syn_pkt = build_ipv4_tcp_packet(
            self.local_ipv4,
            local_port,
            dst_v4,
            dst_port,
            iss,
            0,
            TCP_FLAG_SYN,
            VIRTUAL_RCV_WINDOW,
            &mss_opt,
            &[],
            self.next_id(),
        );
        self.tun_tx
            .send(syn_pkt)
            .await
            .map_err(|_| anyhow!("WgNetStack: tunnel closed"))?;

        // Wait for SYN-ACK with retries
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1500));
        let mut next_syn_retry = Instant::now() + Duration::from_millis(450);
        let mut established: Option<(u32, u16)> = None;

        while Instant::now() < deadline {
            let now = Instant::now();
            if now >= next_syn_retry {
                let retry_syn = build_ipv4_tcp_packet(
                    self.local_ipv4,
                    local_port,
                    dst_v4,
                    dst_port,
                    iss,
                    0,
                    TCP_FLAG_SYN,
                    VIRTUAL_RCV_WINDOW,
                    &mss_opt,
                    &[],
                    self.next_id(),
                );
                let _ = self.tun_tx.send(retry_syn).await;
                next_syn_retry = now + Duration::from_millis(550);
            }
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(120));
            match tokio::time::timeout(wait, seg_rx.recv()).await {
                Ok(Some(seg)) => {
                    if (seg.flags & TCP_FLAG_RST) != 0 {
                        self.tcp_demux.lock().remove(&flow_key);
                        return Err(anyhow!("TCP connection refused by {dst_v4}:{dst_port}"));
                    }
                    let want_ack = iss.wrapping_add(1);
                    if (seg.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK))
                        == (TCP_FLAG_SYN | TCP_FLAG_ACK)
                        && seg.ack == want_ack
                    {
                        established = Some((seg.seq.wrapping_add(1), seg.window));
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {}
            }
        }

        let Some((initial_rcv_nxt, initial_peer_wnd)) = established else {
            self.tcp_demux.lock().remove(&flow_key);
            return Err(anyhow!(
                "TCP handshake timed out to {dst_v4}:{dst_port} through tunnel"
            ));
        };

        let snd_init = iss.wrapping_add(1);
        let ack_pkt = build_ipv4_tcp_packet(
            self.local_ipv4,
            local_port,
            dst_v4,
            dst_port,
            snd_init,
            initial_rcv_nxt,
            TCP_FLAG_ACK,
            VIRTUAL_RCV_WINDOW,
            &[],
            &[],
            self.next_id(),
        );
        let _ = self.tun_tx.send(ack_pkt).await;

        let (client_end, internal_end) = tokio::io::duplex(VIRTUAL_DUPLEX_BUF);
        let stack = self.clone();
        let mut shutdown_rx = self.shutdown_rx.clone();

        tokio::spawn(async move {
            let (mut app_rx, mut app_tx) = tokio::io::split(internal_end);
            let mut snd_una: u32 = snd_init;
            let mut snd_nxt: u32 = snd_init;
            let mut rcv_nxt: u32 = initial_rcv_nxt;
            let mut peer_wnd: usize = (initial_peer_wnd as usize).max(4096);
            let mut unacked: VecDeque<(u32, Vec<u8>, bool, Instant, u8)> = VecDeque::new();
            let mut ooo_buf: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
            let mut local_fin_sent = false;
            let mut remote_fin_seen = false;
            let mut app_buf = vec![0u8; VIRTUAL_TCP_MSS];
            let mut rto_tick = tokio::time::interval(Duration::from_millis(120));
            let mut last_activity = Instant::now();

            'conn: loop {
                let in_flight = snd_nxt.wrapping_sub(snd_una) as usize;
                let eff_wnd = peer_wnd.min(VIRTUAL_MAX_IN_FLIGHT).max(VIRTUAL_TCP_MSS);
                let can_send = !local_fin_sent && in_flight + VIRTUAL_TCP_MSS <= eff_wnd;

                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        let rst = build_ipv4_tcp_packet(
                            stack.local_ipv4,
                            local_port,
                            dst_v4,
                            dst_port,
                            snd_nxt,
                            rcv_nxt,
                            TCP_FLAG_RST | TCP_FLAG_ACK,
                            0,
                            &[],
                            &[],
                            stack.next_id(),
                        );
                        let _ = stack.tun_tx.try_send(rst);
                        break;
                    }
                    maybe_seg = seg_rx.recv() => {
                        let Some(seg) = maybe_seg else { break };
                        last_activity = Instant::now();

                        if (seg.flags & TCP_FLAG_RST) != 0 {
                            break;
                        }

                        if (seg.flags & TCP_FLAG_ACK) != 0 {
                            let ack_adv = seg.ack.wrapping_sub(snd_una) as i32;
                            let max_adv = snd_nxt.wrapping_sub(snd_una) as i32;
                            if ack_adv > 0 && ack_adv <= max_adv {
                                snd_una = seg.ack;
                                while let Some((seq_start, data, is_fin, _, _)) = unacked.front() {
                                    let seg_len = data.len() as u32 + if *is_fin { 1 } else { 0 };
                                    let seg_end = seq_start.wrapping_add(seg_len);
                                    if (snd_una.wrapping_sub(seg_end) as i32) >= 0 {
                                        unacked.pop_front();
                                    } else {
                                        break;
                                    }
                                }
                            }
                            if seg.window > 0 {
                                peer_wnd = (seg.window as usize).max(4096);
                            }
                        }

                        let mut need_ack = false;
                        let seg_len = seg.payload.len();
                        if seg_len > 0 {
                            need_ack = true;
                            let diff = seg.seq.wrapping_sub(rcv_nxt) as i32;
                            if diff == 0 {
                                let len = seg_len as u32;
                                if app_tx.write_all(&seg.payload).await.is_err() {
                                    break;
                                }
                                rcv_nxt = rcv_nxt.wrapping_add(len);
                            } else if diff < 0 {
                                let overlap = (-diff) as usize;
                                if overlap < seg_len {
                                    let tail = &seg.payload[overlap..];
                                    if app_tx.write_all(tail).await.is_err() {
                                        break;
                                    }
                                    rcv_nxt = rcv_nxt.wrapping_add(tail.len() as u32);
                                }
                            } else if diff > 0 && diff < 65_536 && ooo_buf.len() < 64 {
                                ooo_buf.entry(seg.seq).or_insert(seg.payload);
                            }

                            // Drain any contiguous out-of-order segments now aligned with rcv_nxt
                            loop {
                                let next_key = ooo_buf.keys().next().copied();
                                let Some(k) = next_key else { break };
                                let d = k.wrapping_sub(rcv_nxt) as i32;
                                if d > 0 {
                                    break;
                                }
                                let chunk = ooo_buf.remove(&k).unwrap_or_default();
                                if d == 0 {
                                    if !chunk.is_empty() {
                                        if app_tx.write_all(&chunk).await.is_err() {
                                            break 'conn;
                                        }
                                        rcv_nxt = rcv_nxt.wrapping_add(chunk.len() as u32);
                                    }
                                } else {
                                    let overlap = (-d) as usize;
                                    if overlap < chunk.len() {
                                        let tail = &chunk[overlap..];
                                        if app_tx.write_all(tail).await.is_err() {
                                            break 'conn;
                                        }
                                        rcv_nxt = rcv_nxt.wrapping_add(tail.len() as u32);
                                    }
                                }
                            }
                        }

                        if (seg.flags & TCP_FLAG_FIN) != 0 {
                            let fin_seq = seg.seq.wrapping_add(seg_len as u32);
                            if fin_seq == rcv_nxt && !remote_fin_seen {
                                rcv_nxt = rcv_nxt.wrapping_add(1);
                                remote_fin_seen = true;
                                need_ack = true;
                                let _ = app_tx.shutdown().await;
                            }
                        }

                        if need_ack {
                            let ack_p = build_ipv4_tcp_packet(
                                stack.local_ipv4,
                                local_port,
                                dst_v4,
                                dst_port,
                                snd_nxt,
                                rcv_nxt,
                                TCP_FLAG_ACK,
                                VIRTUAL_RCV_WINDOW,
                                &[],
                                &[],
                                stack.next_id(),
                            );
                            let _ = stack.tun_tx.send(ack_p).await;
                        }

                        if local_fin_sent && remote_fin_seen && unacked.is_empty() {
                            break;
                        }
                    }
                    read_res = app_rx.read(&mut app_buf), if can_send => {
                        match read_res {
                            Ok(0) => {
                                local_fin_sent = true;
                                let seq_here = snd_nxt;
                                snd_nxt = snd_nxt.wrapping_add(1);
                                let fin_pkt = build_ipv4_tcp_packet(
                                    stack.local_ipv4,
                                    local_port,
                                    dst_v4,
                                    dst_port,
                                    seq_here,
                                    rcv_nxt,
                                    TCP_FLAG_FIN | TCP_FLAG_ACK,
                                    VIRTUAL_RCV_WINDOW,
                                    &[],
                                    &[],
                                    stack.next_id(),
                                );
                                unacked.push_back((seq_here, Vec::new(), true, Instant::now(), 0));
                                let _ = stack.tun_tx.send(fin_pkt).await;
                                if remote_fin_seen && unacked.is_empty() {
                                    break;
                                }
                            }
                            Ok(n) => {
                                last_activity = Instant::now();
                                let data = app_buf[..n].to_vec();
                                let seq_here = snd_nxt;
                                snd_nxt = snd_nxt.wrapping_add(n as u32);
                                let data_pkt = build_ipv4_tcp_packet(
                                    stack.local_ipv4,
                                    local_port,
                                    dst_v4,
                                    dst_port,
                                    seq_here,
                                    rcv_nxt,
                                    TCP_FLAG_PSH | TCP_FLAG_ACK,
                                    VIRTUAL_RCV_WINDOW,
                                    &[],
                                    &data,
                                    stack.next_id(),
                                );
                                unacked.push_back((seq_here, data, false, Instant::now(), 0));
                                if stack.tun_tx.send(data_pkt).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    _ = rto_tick.tick() => {
                        if last_activity.elapsed() > Duration::from_secs(90) {
                            break;
                        }
                        if let Some((seq_start, data, is_fin, sent_at, retries)) = unacked.front_mut() {
                            let rto_ms = (320u64 << (*retries).min(4)).min(3500);
                            if sent_at.elapsed() >= Duration::from_millis(rto_ms) {
                                if *retries >= 9 {
                                    break;
                                }
                                *retries += 1;
                                *sent_at = Instant::now();
                                let flags = if *is_fin {
                                    TCP_FLAG_FIN | TCP_FLAG_ACK
                                } else {
                                    TCP_FLAG_PSH | TCP_FLAG_ACK
                                };
                                let retx = build_ipv4_tcp_packet(
                                    stack.local_ipv4,
                                    local_port,
                                    dst_v4,
                                    dst_port,
                                    *seq_start,
                                    rcv_nxt,
                                    flags,
                                    VIRTUAL_RCV_WINDOW,
                                    &[],
                                    data,
                                    stack.next_id(),
                                );
                                let _ = stack.tun_tx.send(retx).await;
                            }
                        } else if local_fin_sent && remote_fin_seen {
                            break;
                        }
                    }
                }
            }

            stack.tcp_demux.lock().remove(&flow_key);
        });

        Ok(client_end)
    }

    /// Performs a 100% REAL end-to-end HTTP egress probe through BoringTun (`WgNetStack`)
    /// to Cloudflare `/cdn-cgi/trace`, returning the verified public egress IP.
    /// Guarantees that `Connected` is NEVER shown unless real bidirectional encrypted traffic flows!
    pub async fn verify_real_egress(
        self: &Arc<Self>,
        dns_servers: &[Ipv4Addr],
        timeout_ms: u64,
    ) -> Result<String> {
        let probe_targets: [(Ipv4Addr, &str, &str); 3] = [
            (
                Ipv4Addr::new(1, 1, 1, 1),
                "www.cloudflare.com",
                "/cdn-cgi/trace",
            ),
            (
                Ipv4Addr::new(1, 0, 0, 1),
                "www.cloudflare.com",
                "/cdn-cgi/trace",
            ),
            (
                Ipv4Addr::new(104, 16, 132, 229),
                "www.cloudflare.com",
                "/cdn-cgi/trace",
            ),
        ];

        let per_try = (timeout_ms / 2).clamp(1800, 4500);
        let mut last_err = String::from("no response");

        for (ip, host, path) in probe_targets {
            match self.http_trace_probe(ip, host, path, per_try).await {
                Ok(egress_ip) => return Ok(egress_ip),
                Err(e) => last_err = e.to_string(),
            }
        }

        // Fallback: resolve api.ipify.org via tunnel DNS and fetch plain HTTP IP
        if let Ok(ipify_v4) = self.resolve_ipv4("api.ipify.org", dns_servers).await {
            if let Ok(ip) = self
                .http_plain_ip_probe(ipify_v4, "api.ipify.org", "/", per_try)
                .await
            {
                return Ok(ip);
            }
        }

        Err(anyhow!(
            "Real tunnel data-plane verification failed (no packets returned through tunnel: {last_err})"
        ))
    }

    async fn http_trace_probe(
        self: &Arc<Self>,
        target_ip: Ipv4Addr,
        host_header: &str,
        path: &str,
        timeout_ms: u64,
    ) -> Result<String> {
        let mut stream = self.connect_tcp(target_ip, 80, timeout_ms).await?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Vortex-RS/1.0\r\nConnection: close\r\n\r\n"
        );
        tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            stream.write_all(req.as_bytes()),
        )
        .await
        .map_err(|_| anyhow!("HTTP probe write timeout"))??;

        let mut resp = Vec::with_capacity(2048);
        let mut tmp = [0u8; 1024];
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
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
        extract_trace_ip(&txt)
            .ok_or_else(|| anyhow!("No valid egress IP in trace response from {target_ip}"))
    }

    async fn http_plain_ip_probe(
        self: &Arc<Self>,
        target_ip: Ipv4Addr,
        host_header: &str,
        path: &str,
        timeout_ms: u64,
    ) -> Result<String> {
        let mut stream = self.connect_tcp(target_ip, 80, timeout_ms).await?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Vortex-RS/1.0\r\nConnection: close\r\n\r\n"
        );
        tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            stream.write_all(req.as_bytes()),
        )
        .await
        .map_err(|_| anyhow!("HTTP IP probe write timeout"))??;

        let mut resp = Vec::with_capacity(1024);
        let mut tmp = [0u8; 512];
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < deadline && resp.len() < 4096 {
            let rem = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => resp.extend_from_slice(&tmp[..n]),
                _ => break,
            }
        }
        let txt = String::from_utf8_lossy(&resp);
        if let Some((_, body)) = txt.split_once("\r\n\r\n") {
            let cand = body.trim();
            if cand.parse::<IpAddr>().is_ok() {
                return Ok(cand.to_string());
            }
        }
        Err(anyhow!("Invalid plain IP response from {host_header}"))
    }
}

pub fn extract_trace_ip(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(ip) = line.strip_prefix("ip=") {
            let trimmed = ip.trim();
            if trimmed.parse::<IpAddr>().is_ok() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn parse_dns_a_record(resp: &[u8], expected_tx_id: u16) -> Option<Ipv4Addr> {
    let n = resp.len();
    if n < 12 || u16::from_be_bytes([resp[0], resp[1]]) != expected_tx_id {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;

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
        pos += 4;
        if pos > n {
            return None;
        }
    }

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

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn add_bytes_checksum(sum: &mut u32, data: &[u8]) {
    let mut i = 0;
    while i + 1 < data.len() {
        *sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        *sum += u16::from_be_bytes([data[i], 0]) as u32;
    }
}

fn build_ipv4_udp_packet(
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

    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(17);
    pkt.extend_from_slice(&[0u8, 0u8]);
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());

    let mut ip_sum: u32 = 0;
    add_bytes_checksum(&mut ip_sum, &pkt[..20]);
    let ip_csum = finish_checksum(ip_sum).to_be_bytes();
    pkt[10] = ip_csum[0];
    pkt[11] = ip_csum[1];

    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0u8, 0u8]);
    pkt.extend_from_slice(payload);

    // Proper IPv4 UDP checksum
    let mut udp_sum: u32 = 0;
    add_bytes_checksum(&mut udp_sum, &src_ip.octets());
    add_bytes_checksum(&mut udp_sum, &dst_ip.octets());
    udp_sum += 17u32;
    udp_sum += udp_len as u32;
    add_bytes_checksum(&mut udp_sum, &pkt[20..]);
    let u_csum = finish_checksum(udp_sum);
    let u_bytes = if u_csum == 0 {
        0xFFFFu16.to_be_bytes()
    } else {
        u_csum.to_be_bytes()
    };
    pkt[26] = u_bytes[0];
    pkt[27] = u_bytes[1];
    pkt
}

#[allow(clippy::too_many_arguments)]
fn build_ipv4_tcp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
    ident: u16,
) -> Vec<u8> {
    let opt_pad = (4 - (options.len() % 4)) % 4;
    let tcp_hdr_len = 20 + options.len() + opt_pad;
    let tcp_len = (tcp_hdr_len + payload.len()) as u16;
    let total_len = (20 + tcp_hdr_len + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);

    // IPv4 header
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(6); // TCP
    pkt.extend_from_slice(&[0u8, 0u8]);
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());

    let mut ip_sum: u32 = 0;
    add_bytes_checksum(&mut ip_sum, &pkt[..20]);
    let ip_csum = finish_checksum(ip_sum).to_be_bytes();
    pkt[10] = ip_csum[0];
    pkt[11] = ip_csum[1];

    // TCP header
    let data_off_byte = (((tcp_hdr_len / 4) as u8) << 4) & 0xF0;
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(data_off_byte);
    pkt.push(flags);
    pkt.extend_from_slice(&window.to_be_bytes());
    pkt.extend_from_slice(&[0u8, 0u8]); // checksum placeholder
    pkt.extend_from_slice(&[0u8, 0u8]); // urgent pointer
    pkt.extend_from_slice(options);
    for _ in 0..opt_pad {
        pkt.push(0);
    }
    pkt.extend_from_slice(payload);

    // TCP checksum with IPv4 pseudo-header
    let mut tcp_sum: u32 = 0;
    add_bytes_checksum(&mut tcp_sum, &src_ip.octets());
    add_bytes_checksum(&mut tcp_sum, &dst_ip.octets());
    tcp_sum += 6u32;
    tcp_sum += tcp_len as u32;
    add_bytes_checksum(&mut tcp_sum, &pkt[20..]);
    let tcp_csum = finish_checksum(tcp_sum).to_be_bytes();
    pkt[36] = tcp_csum[0];
    pkt[37] = tcp_csum[1];
    pkt
}
