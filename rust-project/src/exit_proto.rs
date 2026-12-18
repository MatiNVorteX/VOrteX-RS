use crate::chaining::{decode_base64_flexible, percent_decode_simple, ExitNode};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, Result};
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::Md5;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha1::Sha1;
use sha2::{Digest, Sha224};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use url::Url;

/// Raw underlying transport stream (plain TCP, TLS, or userspace WgNetStack virtual stream).
pub enum RawTransport {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    Virtual(tokio::io::DuplexStream),
}

impl AsyncRead for RawTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Virtual(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RawTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, data),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, data),
            Self::Virtual(s) => Pin::new(s).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Virtual(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Virtual(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Supported Shadowsocks AEAD cipher suites (SIP004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl SsCipherKind {
    fn from_method(method: &str) -> Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(anyhow!(
                "Unsupported Shadowsocks method '{other}' (supported: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305)"
            )),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

pub struct SsAeadCipher {
    kind: SsCipherKind,
    subkey: Vec<u8>,
    nonce: [u8; 12],
}

impl SsAeadCipher {
    fn new(kind: SsCipherKind, master_key: &[u8], salt: &[u8]) -> Result<Self> {
        let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
        let mut subkey = vec![0u8; kind.key_len()];
        hk.expand(b"ss-subkey", &mut subkey)
            .map_err(|_| anyhow!("HKDF expansion failed"))?;
        Ok(Self {
            kind,
            subkey,
            nonce: [0u8; 12],
        })
    }

    fn increment_nonce(&mut self) {
        for b in &mut self.nonce {
            let (next, overflow) = b.overflowing_add(1);
            *b = next;
            if !overflow {
                break;
            }
        }
    }

    fn encrypt_raw(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let out = match self.kind {
            SsCipherKind::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(&self.subkey)
                    .map_err(|_| anyhow!("Invalid AES-128-GCM key"))?;
                c.encrypt(aes_gcm::Nonce::from_slice(&self.nonce), plaintext)
                    .map_err(|_| anyhow!("AES-128-GCM encrypt failed"))?
            }
            SsCipherKind::Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(&self.subkey)
                    .map_err(|_| anyhow!("Invalid AES-256-GCM key"))?;
                c.encrypt(aes_gcm::Nonce::from_slice(&self.nonce), plaintext)
                    .map_err(|_| anyhow!("AES-256-GCM encrypt failed"))?
            }
            SsCipherKind::ChaCha20Poly1305 => {
                let c = ChaCha20Poly1305::new_from_slice(&self.subkey)
                    .map_err(|_| anyhow!("Invalid ChaCha20-Poly1305 key"))?;
                c.encrypt(chacha20poly1305::Nonce::from_slice(&self.nonce), plaintext)
                    .map_err(|_| anyhow!("ChaCha20-Poly1305 encrypt failed"))?
            }
        };
        self.increment_nonce();
        Ok(out)
    }

    fn decrypt_raw(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let out = match self.kind {
            SsCipherKind::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(&self.subkey)
                    .map_err(|_| anyhow!("Invalid AES-128-GCM key"))?;
                c.decrypt(aes_gcm::Nonce::from_slice(&self.nonce), ciphertext)
                    .map_err(|_| anyhow!("AES-128-GCM decrypt failed"))?
            }
            SsCipherKind::Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(&self.subkey)
                    .map_err(|_| anyhow!("Invalid AES-256-GCM key"))?;
                c.decrypt(aes_gcm::Nonce::from_slice(&self.nonce), ciphertext)
                    .map_err(|_| anyhow!("AES-256-GCM decrypt failed"))?
            }
            SsCipherKind::ChaCha20Poly1305 => {
                let c = ChaCha20Poly1305::new_from_slice(&self.subkey)
                    .map_err(|_| anyhow!("Invalid ChaCha20-Poly1305 key"))?;
                c.decrypt(chacha20poly1305::Nonce::from_slice(&self.nonce), ciphertext)
                    .map_err(|_| anyhow!("ChaCha20-Poly1305 decrypt failed"))?
            }
        };
        self.increment_nonce();
        Ok(out)
    }

    /// Encodes a Shadowsocks AEAD chunk: `AEAD(len_u16_be) || AEAD(payload)`.
    pub fn encrypt_chunk(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for piece in payload.chunks(0x3FFF) {
            let len_bytes = (piece.len() as u16).to_be_bytes();
            let enc_len = self.encrypt_raw(&len_bytes)?;
            let enc_body = self.encrypt_raw(piece)?;
            out.extend_from_slice(&enc_len);
            out.extend_from_slice(&enc_body);
        }
        Ok(out)
    }
}

pub struct SsAeadRelayState {
    pub kind: SsCipherKind,
    pub master_key: Vec<u8>,
    pub tx_cipher: SsAeadCipher,
}

/// Wire framing protocol for an active Exit Node connection.
pub enum ExitFraming {
    Raw,
    VlessRaw,
    WebSocket { strip_vless: bool },
    ShadowsocksAead(Box<SsAeadRelayState>),
}

/// Connected Exit Node stream with framing metadata.
pub struct ExitConnection {
    pub transport: RawTransport,
    pub framing: ExitFraming,
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut out);
    out
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut hasher = Md5::new();
        if !prev.is_empty() {
            hasher.update(&prev);
        }
        hasher.update(password);
        let digest = hasher.finalize();
        key.extend_from_slice(&digest);
        prev = digest.to_vec();
    }
    key.truncate(key_len);
    key
}

pub fn encode_ws_client_frame(payload: &[u8]) -> Vec<u8> {
    let mask_vec = random_bytes(4);
    let mask = [mask_vec[0], mask_vec[1], mask_vec[2], mask_vec[3]];
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x82); // FIN + Binary frame
    if payload.len() < 126 {
        out.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= 65535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        out.push(*b ^ mask[i % 4]);
    }
    out
}

/// Sends an initial application payload (e.g. rewritten plain HTTP request) over any `ExitConnection`
/// while preserving its exact protocol framing (Raw, VLESS, WebSocket, or Shadowsocks AEAD).
pub async fn send_exit_payload(exit: &mut ExitConnection, payload: &[u8]) -> Result<()> {
    match &mut exit.framing {
        ExitFraming::Raw | ExitFraming::VlessRaw => {
            exit.transport.write_all(payload).await?;
            exit.transport.flush().await?;
        }
        ExitFraming::WebSocket { .. } => {
            let frame = encode_ws_client_frame(payload);
            exit.transport.write_all(&frame).await?;
            exit.transport.flush().await?;
        }
        ExitFraming::ShadowsocksAead(state) => {
            let chunk = state.tx_cipher.encrypt_chunk(payload)?;
            exit.transport.write_all(&chunk).await?;
            exit.transport.flush().await?;
        }
    }
    Ok(())
}

/// Relays data bidirectionally between a local Windows application socket and an Exit Node connection,
/// accurately accounting live TX/RX bytes and cleanly handling Raw, VLESS, RFC 6455 WebSocket, and Shadowsocks AEAD.
pub async fn relay_bidirectional(
    client: TcpStream,
    exit: ExitConnection,
    tx_counter: Arc<AtomicU64>,
    rx_counter: Arc<AtomicU64>,
) -> Result<()> {
    let (mut c_read, mut c_write) = tokio::io::split(client);
    let (mut e_read, mut e_write) = tokio::io::split(exit.transport);

    match exit.framing {
        ExitFraming::ShadowsocksAead(state) => {
            let mut tx_cipher = state.tx_cipher;
            let rx_kind = state.kind;
            let rx_master = state.master_key;

            let tx_c = tx_counter.clone();
            let c_to_e = async move {
                let mut buf = vec![0u8; 14336];
                loop {
                    let n = c_read.read(&mut buf).await?;
                    if n == 0 {
                        let _ = e_write.shutdown().await;
                        break;
                    }
                    let enc = tx_cipher
                        .encrypt_chunk(&buf[..n])
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
                    e_write.write_all(&enc).await?;
                    tx_c.fetch_add(n as u64, Ordering::Relaxed);
                }
                Ok::<(), std::io::Error>(())
            };

            let rx_c = rx_counter.clone();
            let e_to_c = async move {
                let salt_len = rx_kind.key_len();
                let mut rx_salt = vec![0u8; salt_len];
                if e_read.read_exact(&mut rx_salt).await.is_err() {
                    let _ = c_write.shutdown().await;
                    return Ok::<(), std::io::Error>(());
                }
                let mut rx_cipher = SsAeadCipher::new(rx_kind, &rx_master, &rx_salt)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
                let mut enc_len = [0u8; 2 + 16];
                loop {
                    if e_read.read_exact(&mut enc_len).await.is_err() {
                        break;
                    }
                    let Ok(len_plain) = rx_cipher.decrypt_raw(&enc_len) else {
                        break;
                    };
                    if len_plain.len() != 2 {
                        break;
                    }
                    let payload_len =
                        (u16::from_be_bytes([len_plain[0], len_plain[1]]) & 0x3FFF) as usize;
                    let mut enc_body = vec![0u8; payload_len + 16];
                    if e_read.read_exact(&mut enc_body).await.is_err() {
                        break;
                    }
                    let Ok(plain) = rx_cipher.decrypt_raw(&enc_body) else {
                        break;
                    };
                    if !plain.is_empty() {
                        c_write.write_all(&plain).await?;
                        rx_c.fetch_add(plain.len() as u64, Ordering::Relaxed);
                    }
                }
                let _ = c_write.shutdown().await;
                Ok::<(), std::io::Error>(())
            };

            let _ = tokio::join!(c_to_e, e_to_c);
            Ok(())
        }
        other => {
            let (is_ws, strip_vless) = match other {
                ExitFraming::WebSocket { strip_vless } => (true, strip_vless),
                ExitFraming::VlessRaw => (false, true),
                _ => (false, false),
            };

            let tx_c = tx_counter.clone();
            let c_to_e = async move {
                let mut buf = vec![0u8; 16384];
                loop {
                    let n = c_read.read(&mut buf).await?;
                    if n == 0 {
                        let _ = e_write.shutdown().await;
                        break;
                    }
                    if is_ws {
                        let frame = encode_ws_client_frame(&buf[..n]);
                        e_write.write_all(&frame).await?;
                        e_write.flush().await?;
                    } else {
                        e_write.write_all(&buf[..n]).await?;
                    }
                    tx_c.fetch_add(n as u64, Ordering::Relaxed);
                }
                Ok::<(), std::io::Error>(())
            };

            let rx_c = rx_counter.clone();
            let e_to_c = async move {
                if is_ws {
                    let mut need_strip = strip_vless;
                    loop {
                        let mut hdr = [0u8; 2];
                        if e_read.read_exact(&mut hdr).await.is_err() {
                            break;
                        }
                        let opcode = hdr[0] & 0x0F;
                        let masked = (hdr[1] & 0x80) != 0;
                        let mut len = (hdr[1] & 0x7F) as usize;
                        if len == 126 {
                            let mut b = [0u8; 2];
                            e_read.read_exact(&mut b).await?;
                            len = u16::from_be_bytes(b) as usize;
                        } else if len == 127 {
                            let mut b = [0u8; 8];
                            e_read.read_exact(&mut b).await?;
                            len = u64::from_be_bytes(b) as usize;
                        }
                        if len > 16 * 1024 * 1024 {
                            break;
                        }
                        let mut mask_key = [0u8; 4];
                        if masked {
                            e_read.read_exact(&mut mask_key).await?;
                        }
                        let mut data = vec![0u8; len];
                        if len > 0 {
                            e_read.read_exact(&mut data).await?;
                            if masked {
                                for (i, b) in data.iter_mut().enumerate() {
                                    *b ^= mask_key[i % 4];
                                }
                            }
                        }
                        match opcode {
                            0x08 => break,
                            0x09 | 0x0A => continue,
                            _ => {
                                let slice: &[u8] = if need_strip && data.len() >= 2 {
                                    need_strip = false;
                                    let addon_len = data[1] as usize;
                                    let skip = (2 + addon_len).min(data.len());
                                    &data[skip..]
                                } else {
                                    &data
                                };
                                if !slice.is_empty() {
                                    c_write.write_all(slice).await?;
                                    rx_c.fetch_add(slice.len() as u64, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                } else {
                    if strip_vless {
                        let mut vhdr = [0u8; 2];
                        if e_read.read_exact(&mut vhdr).await.is_ok() {
                            let addon_len = vhdr[1] as usize;
                            if addon_len > 0 {
                                let mut skip = vec![0u8; addon_len];
                                let _ = e_read.read_exact(&mut skip).await;
                            }
                        } else {
                            return Ok(());
                        }
                    }
                    let mut buf = vec![0u8; 16384];
                    loop {
                        let n = e_read.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        c_write.write_all(&buf[..n]).await?;
                        rx_c.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
                let _ = c_write.shutdown().await;
                Ok::<(), std::io::Error>(())
            };

            let _ = tokio::join!(c_to_e, e_to_c);
            Ok(())
        }
    }
}

/// Accepts server certificates for user-selected proxy nodes with custom/SNI-fronted certificates.
#[derive(Debug)]
struct PermissiveNodeCertVerifier;

impl ServerCertVerifier for PermissiveNodeCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn build_node_tls_connector(allow_insecure: bool) -> TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if allow_insecure {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PermissiveNodeCertVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

/// Dials a TCP connection to the Exit Node. Tries default routing first (routes through Wintun WARP
/// when active for true WARP -> Exit Node double-hop!). If that fails and `phys_if` is provided,
/// falls back to direct physical NIC (`IP_UNICAST_IF`) so local or direct-only Exit Nodes work too.
async fn dial_exit_tcp(host: &str, port: u16, phys_if: Option<u32>) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| anyhow!("DNS lookup failed for Exit Node {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(anyhow!("No IP resolved for Exit Node {host}"));
    }
    let primary_addr = addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .unwrap_or(addrs[0]);

    // 1. Primary path: default route (routes through Wintun WARP tunnel when active -> double hop!)
    let first_attempt = tokio::time::timeout(
        Duration::from_millis(4500),
        TcpStream::connect(primary_addr),
    )
    .await;
    if let Ok(Ok(stream)) = first_attempt {
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    // 2. Fallback path: physical NIC direct bypass if provided
    if primary_addr.is_ipv4() {
        if let Some(if_idx) = phys_if {
            if let Ok(sock) = TcpSocket::new_v4() {
                let _ = crate::wintun_drv::bind_raw_socket_to_if_index(&sock, if_idx);
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(Duration::from_millis(3500), sock.connect(primary_addr))
                        .await
                {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
            }
        }
    }

    Err(anyhow!(
        "Unable to connect to Exit Node {host}:{port} (unreachable or blocked)"
    ))
}

/// Dials `target_host:target_port` THROUGH the selected `ExitNode` using its real protocol
/// (SOCKS5, HTTP/HTTPS CONNECT, Trojan TCP/TLS/WS/HTTPUpgrade, VLESS TCP/TLS/WS/HTTPUpgrade, Shadowsocks AEAD).
pub async fn connect_via_exit_node(
    node: &ExitNode,
    target_host: &str,
    target_port: u16,
    timeout_ms: u64,
) -> Result<ExitConnection> {
    connect_via_exit_node_with_fallback(node, target_host, target_port, timeout_ms, None).await
}

pub async fn connect_via_exit_node_with_fallback(
    node: &ExitNode,
    target_host: &str,
    target_port: u16,
    timeout_ms: u64,
    phys_if: Option<u32>,
) -> Result<ExitConnection> {
    tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        connect_via_exit_node_inner(node, target_host, target_port, phys_if),
    )
    .await
    .map_err(|_| anyhow!("Exit Node connection timed out ({}:{})", node.host, node.port))?
}

/// Verifies end-to-end internet egress THROUGH the selected Exit Node and returns its real public IP.
pub async fn verify_exit_node_egress_ip(
    node: &ExitNode,
    phys_if: Option<u32>,
    timeout_ms: u64,
) -> Result<String> {
    let probes = [("api.ipify.org", "/"), ("icanhazip.com", "/"), ("ifconfig.me", "/ip")];
    let mut last_err = anyhow!("Exit Node egress verification failed");

    for (host, path) in probes {
        let mut conn = match connect_via_exit_node_with_fallback(node, host, 80, timeout_ms, phys_if).await {
            Ok(c) => c,
            Err(e) => {
                last_err = e;
                continue;
            }
        };

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        if let Err(e) = send_exit_payload(&mut conn, req.as_bytes()).await {
            last_err = e;
            continue;
        }

        match tokio::time::timeout(
            Duration::from_millis(timeout_ms.min(6000)),
            read_exit_http_response(&mut conn),
        )
        .await
        {
            Ok(Ok(raw)) => {
                let text = String::from_utf8_lossy(&raw);
                if let Some((_, body)) = text.split_once("\r\n\r\n") {
                    for token in body.split_whitespace() {
                        let clean = token.trim();
                        if clean.parse::<IpAddr>().is_ok() {
                            return Ok(clean.to_string());
                        }
                    }
                }
                last_err = anyhow!("Exit Node returned unexpected IP response");
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = anyhow!("Timed out reading Exit IP via {host}"),
        }
    }

    Err(last_err)
}

/// Fast single-RTT end-to-end protocol & decryption check through an Exit Node
/// (catches 0-RTT false positives like Shadowsocks wrong-key / plugin mismatch / dead VLESS/Trojan).
pub async fn verify_exit_node_fast(
    node: &ExitNode,
    phys_if: Option<u32>,
    timeout_ms: u64,
) -> Result<u64> {
    let start = std::time::Instant::now();
    let mut conn =
        connect_via_exit_node_with_fallback(node, "1.1.1.1", 80, timeout_ms, phys_if).await?;
    let req = b"HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n";
    send_exit_payload(&mut conn, req).await?;
    let raw = tokio::time::timeout(
        Duration::from_millis(timeout_ms.min(4500)),
        read_exit_http_prefix(&mut conn, 16),
    )
    .await
    .map_err(|_| anyhow!("Timed out waiting for Exit Node reply"))??;

    let text = String::from_utf8_lossy(&raw);
    if !text.starts_with("HTTP/") {
        return Err(anyhow!("Exit Node returned invalid HTTP response"));
    }
    Ok(start.elapsed().as_millis().max(1) as u64)
}

async fn read_exit_http_prefix(exit: &mut ExitConnection, min_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    match &mut exit.framing {
        ExitFraming::Raw => {
            let mut buf = [0u8; 512];
            while out.len() < min_bytes {
                let n = exit.transport.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
        }
        ExitFraming::VlessRaw => {
            let mut vhdr = [0u8; 2];
            exit.transport.read_exact(&mut vhdr).await?;
            let addon_len = vhdr[1] as usize;
            if addon_len > 0 {
                let mut skip = vec![0u8; addon_len];
                exit.transport.read_exact(&mut skip).await?;
            }
            let mut buf = [0u8; 512];
            while out.len() < min_bytes {
                let n = exit.transport.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
        }
        ExitFraming::WebSocket { strip_vless } => {
            let mut need_strip = *strip_vless;
            while out.len() < min_bytes {
                let mut hdr = [0u8; 2];
                exit.transport.read_exact(&mut hdr).await?;
                let opcode = hdr[0] & 0x0F;
                let masked = (hdr[1] & 0x80) != 0;
                let mut len = (hdr[1] & 0x7F) as usize;
                if len == 126 {
                    let mut b = [0u8; 2];
                    exit.transport.read_exact(&mut b).await?;
                    len = u16::from_be_bytes(b) as usize;
                } else if len == 127 {
                    let mut b = [0u8; 8];
                    exit.transport.read_exact(&mut b).await?;
                    len = u64::from_be_bytes(b) as usize;
                }
                if len > 256 * 1024 {
                    break;
                }
                let mut mask_key = [0u8; 4];
                if masked {
                    exit.transport.read_exact(&mut mask_key).await?;
                }
                let mut data = vec![0u8; len];
                if len > 0 {
                    exit.transport.read_exact(&mut data).await?;
                    if masked {
                        for (i, b) in data.iter_mut().enumerate() {
                            *b ^= mask_key[i % 4];
                        }
                    }
                }
                if opcode == 0x08 {
                    break;
                }
                if opcode == 0x09 || opcode == 0x0A {
                    continue;
                }
                let slice: &[u8] = if need_strip && data.len() >= 2 {
                    need_strip = false;
                    let addon_len = data[1] as usize;
                    let skip = (2 + addon_len).min(data.len());
                    &data[skip..]
                } else {
                    &data
                };
                out.extend_from_slice(slice);
            }
        }
        ExitFraming::ShadowsocksAead(state) => {
            let salt_len = state.kind.key_len();
            let mut rx_salt = vec![0u8; salt_len];
            exit.transport.read_exact(&mut rx_salt).await?;
            check_non_ss_server_reply(&rx_salt)?;
            let mut rx_cipher = SsAeadCipher::new(state.kind, &state.master_key, &rx_salt)?;
            let mut enc_len = [0u8; 2 + 16];
            exit.transport.read_exact(&mut enc_len).await?;
            let len_plain = rx_cipher.decrypt_raw(&enc_len).map_err(|_| {
                anyhow!("Shadowsocks AEAD key/cipher mismatch (server rejected credentials)")
            })?;
            if len_plain.len() != 2 {
                return Err(anyhow!("Invalid Shadowsocks AEAD length frame"));
            }
            let payload_len =
                (u16::from_be_bytes([len_plain[0], len_plain[1]]) & 0x3FFF) as usize;
            let mut enc_body = vec![0u8; payload_len + 16];
            exit.transport.read_exact(&mut enc_body).await?;
            let plain = rx_cipher.decrypt_raw(&enc_body).map_err(|_| {
                anyhow!("Shadowsocks AEAD payload decrypt failed")
            })?;
            out.extend_from_slice(&plain);
        }
    }
    Ok(out)
}

fn check_non_ss_server_reply(rx_salt: &[u8]) -> Result<()> {
    if rx_salt.starts_with(b"HTTP/") || rx_salt.starts_with(b"<html") || rx_salt.starts_with(b"<HTML") {
        return Err(anyhow!(
            "Shadowsocks port returned plain HTTP (likely requires plugin/obfs or dead node)"
        ));
    }
    if rx_salt.len() >= 3 && rx_salt[0] == 0x15 && rx_salt[1] == 0x03 {
        return Err(anyhow!(
            "Shadowsocks port returned TLS alert (node expects TLS plugin/transport)"
        ));
    }
    Ok(())
}

async fn read_exit_http_response(exit: &mut ExitConnection) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(1024);
    match &mut exit.framing {
        ExitFraming::Raw => {
            let mut buf = [0u8; 2048];
            while out.len() < 8192 {
                let n = exit.transport.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                if out.windows(4).any(|w| w == b"\r\n\r\n") && out.len() > 40 {
                    if let Ok(Some(ip_done)) = check_http_body_has_ip(&out) {
                        if ip_done {
                            break;
                        }
                    }
                }
            }
        }
        ExitFraming::VlessRaw => {
            let mut vhdr = [0u8; 2];
            exit.transport.read_exact(&mut vhdr).await?;
            let addon_len = vhdr[1] as usize;
            if addon_len > 0 {
                let mut skip = vec![0u8; addon_len];
                exit.transport.read_exact(&mut skip).await?;
            }
            let mut buf = [0u8; 2048];
            while out.len() < 8192 {
                let n = exit.transport.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                if let Ok(Some(true)) = check_http_body_has_ip(&out) {
                    break;
                }
            }
        }
        ExitFraming::WebSocket { strip_vless } => {
            let mut need_strip = *strip_vless;
            while out.len() < 8192 {
                let mut hdr = [0u8; 2];
                if exit.transport.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let opcode = hdr[0] & 0x0F;
                let masked = (hdr[1] & 0x80) != 0;
                let mut len = (hdr[1] & 0x7F) as usize;
                if len == 126 {
                    let mut b = [0u8; 2];
                    exit.transport.read_exact(&mut b).await?;
                    len = u16::from_be_bytes(b) as usize;
                } else if len == 127 {
                    let mut b = [0u8; 8];
                    exit.transport.read_exact(&mut b).await?;
                    len = u64::from_be_bytes(b) as usize;
                }
                if len > 256 * 1024 {
                    break;
                }
                let mut mask_key = [0u8; 4];
                if masked {
                    exit.transport.read_exact(&mut mask_key).await?;
                }
                let mut data = vec![0u8; len];
                if len > 0 {
                    exit.transport.read_exact(&mut data).await?;
                    if masked {
                        for (i, b) in data.iter_mut().enumerate() {
                            *b ^= mask_key[i % 4];
                        }
                    }
                }
                if opcode == 0x08 {
                    break;
                }
                if opcode == 0x09 || opcode == 0x0A {
                    continue;
                }
                let slice: &[u8] = if need_strip && data.len() >= 2 {
                    need_strip = false;
                    let addon_len = data[1] as usize;
                    let skip = (2 + addon_len).min(data.len());
                    &data[skip..]
                } else {
                    &data
                };
                out.extend_from_slice(slice);
                if let Ok(Some(true)) = check_http_body_has_ip(&out) {
                    break;
                }
            }
        }
        ExitFraming::ShadowsocksAead(state) => {
            let salt_len = state.kind.key_len();
            let mut rx_salt = vec![0u8; salt_len];
            exit.transport.read_exact(&mut rx_salt).await?;
            check_non_ss_server_reply(&rx_salt)?;
            let mut rx_cipher = SsAeadCipher::new(state.kind, &state.master_key, &rx_salt)?;
            let mut enc_len = [0u8; 2 + 16];
            while out.len() < 8192 {
                if exit.transport.read_exact(&mut enc_len).await.is_err() {
                    break;
                }
                let len_plain = rx_cipher.decrypt_raw(&enc_len).map_err(|_| {
                    anyhow!("Shadowsocks AEAD key/cipher mismatch (server rejected credentials)")
                })?;
                if len_plain.len() != 2 {
                    break;
                }
                let payload_len =
                    (u16::from_be_bytes([len_plain[0], len_plain[1]]) & 0x3FFF) as usize;
                let mut enc_body = vec![0u8; payload_len + 16];
                exit.transport.read_exact(&mut enc_body).await?;
                let plain = rx_cipher.decrypt_raw(&enc_body).map_err(|_| {
                    anyhow!("Shadowsocks AEAD payload decrypt failed")
                })?;
                out.extend_from_slice(&plain);
                if let Ok(Some(true)) = check_http_body_has_ip(&out) {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn check_http_body_has_ip(buf: &[u8]) -> Result<Option<bool>> {
    let s = String::from_utf8_lossy(buf);
    if let Some((_, body)) = s.split_once("\r\n\r\n") {
        for tok in body.split_whitespace() {
            if tok.trim().parse::<IpAddr>().is_ok() {
                return Ok(Some(true));
            }
        }
    }
    Ok(None)
}

async fn connect_via_exit_node_inner(
    node: &ExitNode,
    target_host: &str,
    target_port: u16,
    phys_if: Option<u32>,
) -> Result<ExitConnection> {
    let proto = node.protocol.to_ascii_uppercase();
    match proto.as_str() {
        "SOCKS5" | "SOCKS" => dial_socks5_exit(node, target_host, target_port, phys_if).await,
        "HTTP" | "HTTPS" => dial_http_connect_exit(node, target_host, target_port, phys_if).await,
        "TROJAN" => dial_trojan_exit(node, target_host, target_port, phys_if).await,
        "VLESS" => dial_vless_exit(node, target_host, target_port, phys_if).await,
        "SS" => dial_shadowsocks_exit(node, target_host, target_port, phys_if).await,
        other => Err(anyhow!(
            "Protocol '{other}' is not natively proxy-chainable — select VLESS (TCP/TLS/WS/HTTPUpgrade), Trojan, Shadowsocks (SS), SOCKS5, HTTP/HTTPS, or use Multi-Hop WireGuard for WG"
        )),
    }
}

async fn dial_socks5_exit(
    node: &ExitNode,
    target_host: &str,
    target_port: u16,
    phys_if: Option<u32>,
) -> Result<ExitConnection> {
    let mut stream = dial_exit_tcp(&node.host, node.port, phys_if).await?;
    let parsed = Url::parse(&node.raw_uri).ok();
    let user = parsed
        .as_ref()
        .map(|u| percent_decode_simple(u.username()))
        .filter(|s| !s.is_empty());
    let pass = parsed
        .as_ref()
        .and_then(|u| u.password().map(percent_decode_simple))
        .unwrap_or_default();

    if user.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        return Err(anyhow!("Invalid SOCKS5 Exit Node response"));
    }
    if resp[1] == 0x02 {
        let u = user.unwrap_or_default();
        let mut auth = Vec::with_capacity(3 + u.len() + pass.len());
        auth.push(0x01);
        auth.push(u.len() as u8);
        auth.extend_from_slice(u.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        stream.write_all(&auth).await?;
        let mut a_resp = [0u8; 2];
        stream.read_exact(&mut a_resp).await?;
        if a_resp[1] != 0x00 {
            return Err(anyhow!("SOCKS5 Exit Node authentication failed"));
        }
    } else if resp[1] != 0x00 {
        return Err(anyhow!("SOCKS5 Exit Node rejected auth method"));
    }

    let mut req = vec![0x05, 0x01, 0x00];
    encode_socks_addr(&mut req, target_host, target_port);
    stream.write_all(&req).await?;

    let mut reply_hdr = [0u8; 4];
    stream.read_exact(&mut reply_hdr).await?;
    if reply_hdr[1] != 0x00 {
        return Err(anyhow!(
            "SOCKS5 Exit Node CONNECT rejected (code {})",
            reply_hdr[1]
        ));
    }
    match reply_hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut skip = vec![0u8; l[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => {}
    }

    Ok(ExitConnection {
        transport: RawTransport::Plain(stream),
        framing: ExitFraming::Raw,
    })
}

async fn dial_http_connect_exit(
    node: &ExitNode,
    target_host: &str,
    target_port: u16,
    phys_if: Option<u32>,
) -> Result<ExitConnection> {
    let tcp = dial_exit_tcp(&node.host, node.port, phys_if).await?;
    let mut transport = if node.protocol.eq_ignore_ascii_case("HTTPS") {
        let sni = node.sni.clone().unwrap_or_else(|| node.host.clone());
        let connector = build_node_tls_connector(true);
        let server_name =
            ServerName::try_from(sni.clone()).map_err(|_| anyhow!("Invalid HTTPS proxy SNI: {sni}"))?;
        let tls = connector.connect(server_name, tcp).await?;
        RawTransport::Tls(Box::new(tls))
    } else {
        RawTransport::Plain(tcp)
    };

    let mut req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Ok(u) = Url::parse(&node.raw_uri) {
        if !u.username().is_empty() {
            let user = percent_decode_simple(u.username());
            let pass = u.password().map(percent_decode_simple).unwrap_or_default();
            let creds = format!("{user}:{pass}");
            let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
            req.push_str(&format!("Proxy-Authorization: Basic {b64}\r\n"));
        }
    }
    req.push_str("\r\n");
    transport.write_all(req.as_bytes()).await?;
    transport.flush().await?;

    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 4096 {
        transport.read_exact(&mut byte).await?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&buf);
    if !header_str.contains(" 200 ") {
        return Err(anyhow!("HTTP Exit Node CONNECT failed"));
    }
    Ok(ExitConnection {
        transport,
        framing: ExitFraming::Raw,
    })
}

async fn dial_shadowsocks_exit(
    node: &ExitNode,
    target_host: &str,
    target_port: u16,
    phys_if: Option<u32>,
) -> Result<ExitConnection> {
    let (method, password) = parse_ss_credentials(&node.raw_uri)?;
    let kind = SsCipherKind::from_method(&method)?;
    let master_key = evp_bytes_to_key(password.as_bytes(), kind.key_len());
    let tx_salt = random_bytes(kind.key_len());
    let mut tx_cipher = SsAeadCipher::new(kind, &master_key, &tx_salt)?;

    let mut target_addr = Vec::with_capacity(64);
    encode_socks_addr(&mut target_addr, target_host, target_port);
    let enc_target = tx_cipher.encrypt_chunk(&target_addr)?;

    let mut tcp = dial_exit_tcp(&node.host, node.port, phys_if).await?;
    let mut initial = Vec::with_capacity(tx_salt.len() + enc_target.len());
    initial.extend_from_slice(&tx_salt);
    initial.extend_from_slice(&enc_target);
    tcp.write_all(&initial).await?;
    tcp.flush().await?;

    Ok(ExitConnection {
        transport: RawTransport::Plain(tcp),
        framing: ExitFraming::ShadowsocksAead(Box::new(SsAeadRelayState {
            kind,
            master_key,
            tx_cipher,
        })),
    })
}

fn parse_ss_credentials(raw_uri: &str) -> Result<(String, String)> {
    let rest = raw_uri
        .strip_prefix("ss://")
        .ok_or_else(|| anyhow!("Not a Shadowsocks URI"))?;
    let main_no_frag = rest.split('#').next().unwrap_or(rest);
    let (main_no_query, query_opt) = match main_no_frag.split_once('?') {
        Some((m, q)) => (m.trim().trim_end_matches('/'), Some(q)),
        None => (main_no_frag.trim().trim_end_matches('/'), None),
    };

    // Detect SIP003 plugins (e.g. v2ray-plugin, obfs-local, simple-obfs) which alter the TCP framing
    // and would otherwise trigger `AES-256-GCM decrypt failed` on raw Shadowsocks AEAD sockets.
    if let Some(q) = query_opt {
        let q_decoded = percent_decode_simple(q).to_ascii_lowercase();
        if q_decoded.contains("plugin=") && !q_decoded.contains("plugin=&") {
            return Err(anyhow!(
                "Shadowsocks SIP003 plugin transport is not supported directly — choose a plain SS/VLESS/Trojan node"
            ));
        }
    }

    let userinfo = if let Some((left, _)) = main_no_query.rsplit_once('@') {
        let left_clean = percent_decode_simple(left.trim());
        // Check if `left_clean` is already plaintext `method:password` (e.g. `aes-256-gcm:secret`)
        let looks_plain_method = left_clean.split_once(':').map(|(m, _)| {
            let ml = m.trim().to_ascii_lowercase();
            ml.starts_with("aes-")
                || ml.starts_with("chacha20")
                || ml.starts_with("2022-")
                || ml.starts_with("rc4")
                || ml == "none"
                || ml == "plain"
        }).unwrap_or(false);

        if looks_plain_method {
            left_clean
        } else {
            decode_base64_flexible(&left_clean)
                .or_else(|| decode_base64_flexible(left.trim()))
                .ok_or_else(|| anyhow!("Invalid SIP002 Shadowsocks Base64 credentials"))?
        }
    } else {
        let decoded = decode_base64_flexible(main_no_query)
            .or_else(|| decode_base64_flexible(&percent_decode_simple(main_no_query)))
            .ok_or_else(|| anyhow!("Invalid legacy Shadowsocks Base64 URI"))?;
        let (left, _) = decoded
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("Invalid legacy Shadowsocks decoded format"))?;
        left.to_string()
    };

    let (method, password) = userinfo
        .split_once(':')
        .ok_or_else(|| anyhow!("Shadowsocks URI missing method:password"))?;
    Ok((method.trim().to_string(), password.to_string()))
}

async fn dial_trojan_exit(
    node: &ExitNode,
    target_host: &str,
    target_port: u16,
    phys_if: Option<u32>,
) -> Result<ExitConnection> {
    let parsed = Url::parse(&node.raw_uri)?;
    let password = percent_decode_simple(parsed.username());
    if password.is_empty() {
        return Err(anyhow!("Trojan URI missing password"));
    }

    let mut hasher = Sha224::new();
    hasher.update(password.as_bytes());
    let hash_hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let security = query_param(&parsed, "security")
        .unwrap_or_else(|| "tls".into())
        .to_ascii_lowercase();
    let sni = query_param(&parsed, "sni")
        .or_else(|| query_param(&parsed, "peer"))
        .or_else(|| query_param(&parsed, "host"))
        .or_else(|| node.sni.clone())
        .unwrap_or_else(|| node.host.clone());
    let net_type = query_param(&parsed, "type")
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    let allow_insecure = query_param(&parsed, "allowInsecure")
        .or_else(|| query_param(&parsed, "insecure"))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);

    let tcp = dial_exit_tcp(&node.host, node.port, phys_if).await?;
    let mut transport = if security == "none" {
        RawTransport::Plain(tcp)
    } else {
        let connector = build_node_tls_connector(allow_insecure);
        let clean_sni = sni.trim().trim_matches(&['[', ']'][..]).to_string();
        let server_name = ServerName::try_from(clean_sni.clone())
            .map_err(|_| anyhow!("Invalid Trojan SNI: {clean_sni}"))?;
        let tls = connector.connect(server_name, tcp).await?;
        RawTransport::Tls(Box::new(tls))
    };

    let mut header = Vec::with_capacity(96);
    header.extend_from_slice(hash_hex.as_bytes());
    header.extend_from_slice(b"\r\n");
    header.push(0x01); // CONNECT
    encode_socks_addr(&mut header, target_host, target_port);
    header.extend_from_slice(b"\r\n");

    match net_type.as_str() {
        "ws" => {
            let ws_path = query_param(&parsed, "path").unwrap_or_else(|| "/".into());
            let ws_host = query_param(&parsed, "host").unwrap_or_else(|| sni.clone());
            perform_ws_upgrade(&mut transport, &ws_host, &ws_path).await?;
            let frame = encode_ws_client_frame(&header);
            transport.write_all(&frame).await?;
            transport.flush().await?;
            Ok(ExitConnection {
                transport,
                framing: ExitFraming::WebSocket { strip_vless: false },
            })
        }
        "httpupgrade" => {
            let path = query_param(&parsed, "path").unwrap_or_else(|| "/".into());
            let host = query_param(&parsed, "host").unwrap_or_else(|| sni.clone());
            perform_ws_upgrade(&mut transport, &host, &path).await?;
            transport.write_all(&header).await?;
            transport.flush().await?;
            Ok(ExitConnection {
                transport,
                framing: ExitFraming::Raw,
            })
        }
        _ => {
            transport.write_all(&header).await?;
            transport.flush().await?;
            Ok(ExitConnection {
                transport,
                framing: ExitFraming::Raw,
            })
        }
    }
}

async fn dial_vless_exit(
    node: &ExitNode,
    target_host: &str,
    target_port: u16,
    phys_if: Option<u32>,
) -> Result<ExitConnection> {
    let parsed = Url::parse(&node.raw_uri)?;
    let uuid_str = percent_decode_simple(parsed.username());
    let uuid_bytes = parse_uuid_16(&uuid_str)?;

    let security = query_param(&parsed, "security")
        .unwrap_or_else(|| "none".into())
        .to_ascii_lowercase();
    let net_type = query_param(&parsed, "type")
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    let sni = query_param(&parsed, "sni")
        .or_else(|| query_param(&parsed, "host"))
        .or_else(|| node.sni.clone())
        .unwrap_or_else(|| node.host.clone());
    let allow_insecure = query_param(&parsed, "allowInsecure")
        .or_else(|| query_param(&parsed, "insecure"))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);

    if security == "reality" {
        return Err(anyhow!(
            "VLESS-Reality node selected — select a VLESS (TLS/WS/TCP/HTTPUpgrade), Trojan, Shadowsocks (SS), SOCKS5, or HTTP Exit Node"
        ));
    }
    if matches!(net_type.as_str(), "grpc" | "xhttp" | "splithttp" | "kcp") {
        return Err(anyhow!(
            "VLESS transport '{net_type}' is not supported yet — choose tcp, ws, or httpupgrade"
        ));
    }

    let tcp = dial_exit_tcp(&node.host, node.port, phys_if).await?;
    let use_tls = security == "tls"
        || (security != "none" && matches!(node.port, 443 | 8443 | 2053 | 2083 | 2087 | 2096));
    let mut transport = if use_tls {
        let connector = build_node_tls_connector(allow_insecure);
        let clean_sni = sni.trim().trim_matches(&['[', ']'][..]).to_string();
        let server_name = ServerName::try_from(clean_sni.clone())
            .map_err(|_| anyhow!("Invalid VLESS SNI: {clean_sni}"))?;
        let tls = connector.connect(server_name, tcp).await?;
        RawTransport::Tls(Box::new(tls))
    } else {
        RawTransport::Plain(tcp)
    };

    // VLESS v0 Request Header: [0x00, UUID(16), AddonLen(0x00), Cmd(0x01=TCP), Port(2 BE), AddrType, Addr]
    let mut vless_hdr = Vec::with_capacity(64);
    vless_hdr.push(0x00);
    vless_hdr.extend_from_slice(&uuid_bytes);
    vless_hdr.push(0x00);
    vless_hdr.push(0x01);
    vless_hdr.extend_from_slice(&target_port.to_be_bytes());
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                vless_hdr.push(0x01);
                vless_hdr.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                vless_hdr.push(0x03);
                vless_hdr.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let dom = target_host.as_bytes();
        let l = dom.len().min(255);
        vless_hdr.push(0x02);
        vless_hdr.push(l as u8);
        vless_hdr.extend_from_slice(&dom[..l]);
    }

    match net_type.as_str() {
        "ws" => {
            let ws_path = query_param(&parsed, "path").unwrap_or_else(|| "/".into());
            let ws_host = query_param(&parsed, "host").unwrap_or_else(|| sni.clone());
            perform_ws_upgrade(&mut transport, &ws_host, &ws_path).await?;
            let frame = encode_ws_client_frame(&vless_hdr);
            transport.write_all(&frame).await?;
            transport.flush().await?;
            Ok(ExitConnection {
                transport,
                framing: ExitFraming::WebSocket { strip_vless: true },
            })
        }
        "httpupgrade" => {
            let path = query_param(&parsed, "path").unwrap_or_else(|| "/".into());
            let host = query_param(&parsed, "host").unwrap_or_else(|| sni.clone());
            perform_ws_upgrade(&mut transport, &host, &path).await?;
            transport.write_all(&vless_hdr).await?;
            transport.flush().await?;
            Ok(ExitConnection {
                transport,
                framing: ExitFraming::VlessRaw,
            })
        }
        _ => {
            transport.write_all(&vless_hdr).await?;
            transport.flush().await?;
            Ok(ExitConnection {
                transport,
                framing: ExitFraming::VlessRaw,
            })
        }
    }
}

async fn perform_ws_upgrade(stream: &mut RawTransport, host: &str, path: &str) -> Result<()> {
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let nonce_key = base64::engine::general_purpose::STANDARD.encode(random_bytes(16));
    let req = format!(
        "GET {clean_path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {nonce_key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut resp = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    while resp.len() < 4096 {
        stream.read_exact(&mut b).await?;
        resp.push(b[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&resp);
    if !header_str.contains("101") {
        return Err(anyhow!("WebSocket upgrade rejected by Exit Node"));
    }
    Ok(())
}

fn encode_socks_addr(out: &mut Vec<u8>, host: &str, port: u16) {
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let bytes = host.as_bytes();
        let len = bytes.len().min(255);
        out.push(0x03);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.extend_from_slice(&port.to_be_bytes());
}

fn query_param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.to_string())
        .filter(|s| !s.is_empty())
}

fn parse_uuid_16(s: &str) -> Result<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(anyhow!("Invalid VLESS UUID length"));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow!("Invalid VLESS UUID hex"))?;
    }
    Ok(out)
}
