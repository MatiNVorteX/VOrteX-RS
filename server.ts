import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { createServer as createViteServer } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PUBLIC_PATTERNIHA_URL =
  'https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt';

const WARP_REG_ENDPOINTS = [
  'https://api.cloudflareclient.com/v0a2158/reg',
  'https://api.cloudflareclient.com/v0i1909051800/reg',
];

const RUST_PROJECT_FILES = [
  '.cargo/config.toml',
  'Cargo.toml',
  'build.rs',
  'assets/vortex-rs-logo.svg',
  'src/main.rs',
  'src/logo.rs',
  'src/config.rs',
  'src/warp.rs',
  'src/wg_netstack.rs',
  'src/wintun_drv.rs',
  'src/windivert_drv.rs',
  'src/exit_proto.rs',
  'src/tunnel.rs',
  'src/chaining.rs',
  'src/scanner.rs',
  'src/ui.rs',
] as const;

interface ParsedExitNode {
  id: string;
  protocol: string;
  name: string;
  host: string;
  port: number;
  sni: string | null;
  rawUri: string;
  source: 'private' | 'public';
  latencyMs: number | null;
  warpLatencyMs: number | null;
  resolvedIp: string | null;
  location: string | null;
  countryCode: string | null;
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) return isPrivateOrReservedIpv4(ip);
  if (version === 6) {
    const low = ip.toLowerCase();
    if (
      low === '::' ||
      low === '::1' ||
      low.startsWith('fe80:') ||
      low.startsWith('fc') ||
      low.startsWith('fd') ||
      low.startsWith('ff') ||
      low.startsWith('::ffff:')
    ) {
      if (low.startsWith('::ffff:')) {
        return isPrivateOrReservedIpv4(low.slice(7));
      }
      return true;
    }
    return false;
  }
  return true;
}

async function resolvePublicHost(host: string): Promise<string | null> {
  const trimmed = host.trim().replace(/^\[|\]$/g, '');
  if (!trimmed || trimmed.length > 253) return null;
  if (net.isIP(trimmed)) {
    return isPrivateOrReservedIp(trimmed) ? null : trimmed;
  }
  const lower = trimmed.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.local') || lower.endsWith('.internal')) {
    return null;
  }
  try {
    const records = await dns.lookup(trimmed, { all: true });
    if (!records.length) return null;
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return null;
      }
    }
    return records[0].address;
  } catch {
    return null;
  }
}

async function lookupGeoIpBatch(
  publicIps: string[],
): Promise<Map<string, { countryCode: string; location: string }>> {
  const map = new Map<string, { countryCode: string; location: string }>();
  const unique = Array.from(new Set(publicIps.filter((ip) => !isPrivateOrReservedIp(ip))));
  if (!unique.length) return map;

  for (let i = 0; i < unique.length; i += 90) {
    const chunk = unique.slice(i, i + 90);
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5500);
      const resp = await fetch(
        'http://ip-api.com/batch?fields=status,countryCode,country,city,query',
        {
          method: 'POST',
          signal: controller.signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(chunk),
        },
      );
      clearTimeout(timer);
      if (!resp.ok) continue;
      const items = (await resp.json()) as Array<Record<string, unknown>>;
      if (!Array.isArray(items)) continue;
      for (const item of items) {
        if (item.status === 'success' && typeof item.query === 'string') {
          const cc = typeof item.countryCode === 'string' ? item.countryCode : '??';
          const city =
            (typeof item.city === 'string' && item.city.trim()) ||
            (typeof item.country === 'string' && item.country.trim()) ||
            'Unknown';
          map.set(item.query, { countryCode: cc, location: `${cc} · ${city}` });
        }
      }
    } catch {
      // Ignore transient GeoIP lookup failures
    }
  }
  return map;
}

function decodeBase64Flexible(raw: string): string | null {
  const compact = raw.replace(/\s+/g, '');
  if (!compact || compact.length < 16) return null;
  try {
    const norm = compact.replace(/-/g, '+').replace(/_/g, '/');
    const pad = norm.length % 4 === 0 ? norm : norm + '='.repeat(4 - (norm.length % 4));
    const decoded = Buffer.from(pad, 'base64').toString('utf8');
    if (decoded.includes('://') || decoded.includes('"add"')) {
      return decoded;
    }
    return null;
  } catch {
    return null;
  }
}

function parseSingleUri(
  uri: string,
  idx: number,
  source: 'private' | 'public',
): ParsedExitNode | null {
  const clean = uri.trim();
  if (!clean || clean.startsWith('#')) return null;

  if (clean.startsWith('vmess://')) {
    const jsonText = decodeBase64Flexible(clean.slice(8));
    if (!jsonText) return null;
    try {
      const obj = JSON.parse(jsonText) as Record<string, unknown>;
      const host = typeof obj.add === 'string' ? obj.add.trim() : '';
      const portNum = Number(obj.port);
      if (!host || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
      const name =
        typeof obj.ps === 'string' && obj.ps.trim() ? obj.ps.trim() : `VMess-${host}:${portNum}`;
      const sni =
        (typeof obj.sni === 'string' && obj.sni.trim()) ||
        (typeof obj.host === 'string' && obj.host.trim()) ||
        null;
      return {
        id: `vmess-${idx}-${host}:${portNum}`,
        protocol: 'VMESS',
        name,
        host,
        port: portNum,
        sni,
        rawUri: clean,
        source,
        latencyMs: null,
        warpLatencyMs: null,
        resolvedIp: null,
        location: null,
        countryCode: null,
      };
    } catch {
      return null;
    }
  }

  try {
    const parsed = new URL(clean);
    const proto = parsed.protocol.replace(/:$/, '').toUpperCase();
    const allowed = new Set([
      'VLESS',
      'TROJAN',
      'SS',
      'SOCKS5',
      'SOCKS',
      'HTTP',
      'HTTPS',
      'WG',
      'WIREGUARD',
      'HY2',
      'HYSTERIA2',
      'TUIC',
    ]);
    if (!allowed.has(proto)) return null;

    let host = parsed.hostname;
    let port = parsed.port ? Number(parsed.port) : 443;

    if (proto === 'SS' && !host.includes('.') && !host.includes(':')) {
      const b64Part = clean.slice(5).split('#')[0];
      const decoded = decodeBase64Flexible(b64Part);
      if (decoded && decoded.includes('@')) {
        const afterAt = decoded.split('@').pop() || '';
        const [h, p] = afterAt.split(':');
        if (h) host = h;
        if (p && Number(p) > 0) port = Number(p);
      }
    }

    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;

    let name = `${proto}-${host}:${port}`;
    if (parsed.hash && parsed.hash.length > 1) {
      try {
        name = decodeURIComponent(parsed.hash.slice(1)).trim() || name;
      } catch {
        name = parsed.hash.slice(1).trim() || name;
      }
    }

    const sni =
      parsed.searchParams.get('sni') ||
      parsed.searchParams.get('peer') ||
      parsed.searchParams.get('host') ||
      null;

    return {
      id: `${proto.toLowerCase()}-${idx}-${host}:${port}`,
      protocol: proto,
      name,
      host,
      port,
      sni: sni ? sni.trim() : null,
      rawUri: clean,
      source,
      latencyMs: null,
      warpLatencyMs: null,
      resolvedIp: null,
      location: null,
      countryCode: null,
    };
  } catch {
    return null;
  }
}

function parseSubscriptionBody(text: string, source: 'private' | 'public'): ParsedExitNode[] {
  const trimmed = text.trim();
  const content =
    !trimmed.includes('://') && trimmed.length > 16
      ? decodeBase64Flexible(trimmed) ?? trimmed
      : trimmed;

  const lines = content.split(/\r?\n/);
  const nodes: ParsedExitNode[] = [];
  const seen = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const node = parseSingleUri(lines[i], i, source);
    if (!node) continue;
    const dedupKey = `${node.protocol}|${node.host}|${node.port}|${node.name}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);
    nodes.push(node);
    if (nodes.length >= 400) break;
  }
  return nodes;
}

const CURATED_WARP_ENDPOINTS: Array<{ ip: string; port: number }> = [
  { ip: '162.159.192.1', port: 2408 },
  { ip: '162.159.192.1', port: 500 },
  { ip: '162.159.192.1', port: 4500 },
  { ip: '162.159.193.1', port: 2408 },
  { ip: '162.159.193.10', port: 854 },
  { ip: '162.159.195.15', port: 1701 },
  { ip: '162.159.196.1', port: 2408 },
  { ip: '188.114.96.1', port: 2408 },
  { ip: '188.114.96.3', port: 878 },
  { ip: '188.114.96.7', port: 939 },
  { ip: '188.114.97.1', port: 2408 },
  { ip: '188.114.97.7', port: 1074 },
  { ip: '188.114.98.1', port: 4500 },
  { ip: '188.114.99.1', port: 500 },
  { ip: '188.114.99.2', port: 8886 },
  { ip: '188.114.100.1', port: 4198 },
];

function buildTlsClientHelloDecoy(sni: string): Buffer {
  const hostBuf = Buffer.from((sni || 'consumer-masque.cloudflareclient.com').toLowerCase(), 'ascii');
  const sniExt = Buffer.alloc(9 + hostBuf.length);
  sniExt.writeUInt16BE(0, 0);
  sniExt.writeUInt16BE(hostBuf.length + 5, 2);
  sniExt.writeUInt16BE(hostBuf.length + 3, 4);
  sniExt[6] = 0;
  sniExt.writeUInt16BE(hostBuf.length, 7);
  hostBuf.copy(sniExt, 9);
  const hdr = Buffer.from('16030100700100006c0303', 'hex');
  return Buffer.concat([hdr, crypto.randomBytes(32), Buffer.from('000004130113020100', 'hex'), sniExt]);
}

function buildGreaseQuicProbe(): Buffer {
  const pkt = Buffer.alloc(1200);
  pkt[0] = 0xc0;
  pkt[1] = 0x0a;
  pkt[2] = 0x0a;
  pkt[3] = 0x0a;
  pkt[4] = 0x0a;
  pkt[5] = 8;
  crypto.randomBytes(8).copy(pkt, 6);
  pkt[14] = 8;
  crypto.randomBytes(8).copy(pkt, 15);
  return pkt;
}

function udpAmneziaProbeOnce(
  ip: string,
  port: number,
  amneziaVersion: 'all' | '1' | '1.5' | '2' | '3.1',
  sni: string,
  timeoutMs: number,
): Promise<number | null> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    let settled = false;
    const finish = (val: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.close();
      } catch {
        // Ignore double close
      }
      resolve(val);
    };

    const timer = setTimeout(() => finish(null), timeoutMs);
    sock.on('error', () => finish(null));

    const start = performance.now();
    sock.on('message', (msg) => {
      if (msg.length >= 8) {
        finish(Math.max(1, Math.round(performance.now() - start)));
      }
    });

    const burstCfg =
      amneziaVersion === '1'
        ? { jc: 4, jmin: 40, jmax: 72, decoys: 0 }
        : amneziaVersion === '1.5'
          ? { jc: 5, jmin: 48, jmax: 112, decoys: 1 }
          : amneziaVersion === '2'
            ? { jc: 6, jmin: 56, jmax: 168, decoys: 2 }
            : { jc: 8, jmin: 64, jmax: 240, decoys: 3 };

    if (burstCfg.decoys >= 1) {
      sock.send(buildTlsClientHelloDecoy(sni), port, ip);
    }
    if (burstCfg.decoys >= 2) {
      sock.send(Buffer.concat([Buffer.from('d06b3343cf08', 'hex'), crypto.randomBytes(36)]), port, ip);
    }
    if (burstCfg.decoys >= 3) {
      sock.send(Buffer.concat([Buffer.from('000100002112a442', 'hex'), crypto.randomBytes(12)]), port, ip);
    }
    for (let j = 0; j < burstCfg.jc; j++) {
      const len = burstCfg.jmin + Math.floor(Math.random() * (burstCfg.jmax - burstCfg.jmin + 1));
      sock.send(crypto.randomBytes(len), port, ip);
    }
    sock.send(buildGreaseQuicProbe(), port, ip);
  });
}

function sampleIpsFromCidrs(cidrs: string[], maxCount: number): string[] {
  const pool: string[] = [];
  for (const raw of cidrs) {
    const item = raw.trim();
    if (!item) continue;
    if (net.isIP(item) === 4) {
      if (!isPrivateOrReservedIpv4(item)) pool.push(item);
      continue;
    }
    const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(item);
    if (!match) continue;
    const octets = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
    const prefix = Number(match[5]);
    if (octets.some((o) => o < 0 || o > 255) || prefix < 16 || prefix > 32) continue;

    const baseInt =
      (((octets[0] << 24) >>> 0) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
    const hostBits = 32 - prefix;
    const mask = hostBits === 32 ? 0 : (~((1 << hostBits) - 1) >>> 0);
    const network = (baseInt & mask) >>> 0;
    const totalHosts = Math.min(256, Math.max(1, (1 << hostBits) - 2));

    for (let offset = 1; offset <= totalHosts; offset++) {
      const candidate = (network + offset) >>> 0;
      const ipStr = [
        (candidate >>> 24) & 255,
        (candidate >>> 16) & 255,
        (candidate >>> 8) & 255,
        candidate & 255,
      ].join('.');
      if (!isPrivateOrReservedIpv4(ipStr)) {
        pool.push(ipStr);
      }
    }
  }

  for (let i = pool.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }
  return pool.slice(0, Math.min(48, Math.max(1, maxCount)));
}

function tcpProbeOnce(ip: string, port: number, timeoutMs: number): Promise<number | null> {
  return new Promise((resolve) => {
    const start = performance.now();
    const socket = net.createConnection({ host: ip, port });
    let settled = false;
    const finish = (val: number | null) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(val);
    };
    socket.setTimeout(timeoutMs, () => finish(null));
    socket.once('connect', () => finish(Math.max(1, Math.round(performance.now() - start))));
    socket.once('error', () => finish(null));
  });
}

function tlsSniDeepProbeOnce(
  ip: string,
  port: number,
  sni: string,
  timeoutMs: number,
): Promise<{
  tcpMs: number;
  totalMs: number;
  verified: boolean;
  tlsVersion: string | null;
  alpn: string | null;
} | null> {
  return new Promise((resolve) => {
    const start = performance.now();
    let tcpMs = 0;
    let settled = false;
    const rawTcp = net.createConnection({ host: ip, port });

    const finish = (
      val: {
        tcpMs: number;
        totalMs: number;
        verified: boolean;
        tlsVersion: string | null;
        alpn: string | null;
      } | null,
    ) => {
      if (settled) return;
      settled = true;
      rawTcp.destroy();
      resolve(val);
    };

    const timer = setTimeout(() => finish(null), timeoutMs);

    rawTcp.once('error', () => {
      clearTimeout(timer);
      finish(null);
    });

    rawTcp.once('connect', () => {
      tcpMs = Math.max(1, Math.round(performance.now() - start));
      const tlsSock = tls.connect({
        socket: rawTcp,
        servername: sni,
        ALPNProtocols: ['h2', 'http/1.1'],
        rejectUnauthorized: false,
      });

      tlsSock.once('secureConnect', () => {
        clearTimeout(timer);
        const totalMs = Math.max(1, Math.round(performance.now() - start));
        const rawVer = tlsSock.getProtocol();
        const tlsVersion =
          rawVer === 'TLSv1.3' ? 'TLS 1.3' : rawVer === 'TLSv1.2' ? 'TLS 1.2' : rawVer || null;
        const alpn =
          typeof tlsSock.alpnProtocol === 'string' && tlsSock.alpnProtocol
            ? tlsSock.alpnProtocol
            : null;
        const verified = Boolean(tlsSock.authorized);
        tlsSock.destroy();
        finish({ tcpMs, totalMs, verified, tlsVersion, alpn });
      });

      tlsSock.once('error', () => {
        clearTimeout(timer);
        tlsSock.destroy();
        finish(null);
      });
    });
  });
}

function computeHealthScore(opts: {
  lossPercent: number;
  tlsVersion: string | null;
  tlsVerified: boolean;
  alpn: string | null;
  avgLatencyMs: number | null;
  jitterMs: number | null;
}): number {
  if (opts.avgLatencyMs === null) return 0;
  let score = opts.lossPercent === 0 ? 40 : opts.lossPercent <= 34 ? 22 : 8;
  if (opts.tlsVersion === 'TLS 1.3') score += 20;
  else if (opts.tlsVerified) score += 10;
  if (opts.alpn === 'h2') score += 15;
  else if (opts.alpn) score += 7;

  if (opts.avgLatencyMs <= 120) score += 15;
  else if (opts.avgLatencyMs <= 260) score += 11;
  else if (opts.avgLatencyMs <= 450) score += 7;
  else score += 3;

  const jitter = opts.jitterMs ?? 0;
  if (jitter <= 25) score += 10;
  else if (jitter <= 75) score += 6;
  else score += 2;

  return Math.max(0, Math.min(100, score));
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '512kb' }));

  // 1. Return complete Rust Windows source files from /rust-project
  app.get('/api/rust-project', (_req, res) => {
    const baseDir = path.resolve(__dirname, 'rust-project');
    const files: Array<{ path: string; content: string; lines: number; bytes: number }> = [];

    for (const relPath of RUST_PROJECT_FILES) {
      const resolved = path.resolve(baseDir, relPath);
      if (!resolved.startsWith(baseDir + path.sep)) {
        continue;
      }
      if (fs.existsSync(resolved)) {
        const content = fs.readFileSync(resolved, 'utf8');
        files.push({
          path: `vortex-rs/${relPath}`,
          content,
          lines: content.split('\n').length,
          bytes: Buffer.byteLength(content, 'utf8'),
        });
      }
    }

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      projectName: 'vortex-rs',
      files,
    });
  });

  // 1b. Real Curve25519 keygen + Cloudflare WARP account registration
  app.post('/api/warp-register', async (_req, res) => {
    try {
      const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
      const privDer = privateKey.export({ format: 'der', type: 'pkcs8' });
      const pubDer = publicKey.export({ format: 'der', type: 'spki' });
      const rawPriv = privDer.subarray(privDer.length - 32);
      const rawPub = pubDer.subarray(pubDer.length - 32);
      const privB64 = rawPriv.toString('base64');
      const pubB64 = rawPub.toString('base64');

      let lastErr = 'Cloudflare WARP API unreachable';
      for (const baseUrl of WARP_REG_ENDPOINTS) {
        try {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 12000);
          const regResp = await fetch(baseUrl, {
            method: 'POST',
            signal: controller.signal,
            headers: {
              'Content-Type': 'application/json; charset=UTF-8',
              'User-Agent': 'okhttp/3.12.1',
              'CF-Client-Version': 'a-6.11-2223',
            },
            body: JSON.stringify({
              key: pubB64,
              install_id: '',
              fcm_token: '',
              tos: new Date().toISOString(),
              model: 'PC',
              serial_number: '',
              type: 'Windows',
              locale: 'en_US',
            }),
          });
          clearTimeout(timer);

          if (!regResp.ok) {
            lastErr = `WARP API HTTP ${regResp.status}`;
            continue;
          }

          const json = (await regResp.json()) as Record<string, any>;
          const root = json.result ?? json;
          const deviceId = String(root?.id ?? '');
          const token = String(root?.token ?? '');

          if (deviceId && token) {
            const pController = new AbortController();
            const pTimer = setTimeout(() => pController.abort(), 6000);
            await fetch(`${baseUrl}/${encodeURIComponent(deviceId)}`, {
              method: 'PATCH',
              signal: pController.signal,
              headers: {
                Authorization: `Bearer ${token}`,
                'Content-Type': 'application/json; charset=UTF-8',
                'User-Agent': 'okhttp/3.12.1',
                'CF-Client-Version': 'a-6.11-2223',
              },
              body: JSON.stringify({ warp_enabled: true }),
            }).catch(() => null);
            clearTimeout(pTimer);
          }

          const cfg = root?.config ?? {};
          const iface = cfg?.interface?.addresses ?? {};
          const peer = Array.isArray(cfg?.peers) ? cfg.peers[0] : undefined;

          return res.json({
            privateKey: privB64,
            publicKey: pubB64,
            peerPublicKey:
              typeof peer?.public_key === 'string'
                ? peer.public_key
                : 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
            ipv4: typeof iface?.v4 === 'string' ? iface.v4 : '172.16.0.2',
            ipv6:
              typeof iface?.v6 === 'string'
                ? iface.v6
                : '2606:4700:110:8a36:df92:102a:9602:fa18',
            endpoint:
              typeof peer?.endpoint?.host === 'string'
                ? peer.endpoint.host
                : '162.159.192.1:2408',
            clientId: typeof cfg?.client_id === 'string' ? cfg.client_id : '',
            license: typeof root?.account?.license === 'string' ? root.account.license : '',
            deviceId,
          });
        } catch (err) {
          lastErr = err instanceof Error ? err.message : 'WARP API error';
        }
      }

      return res.status(502).json({ error: lastErr });
    } catch (err) {
      return res
        .status(500)
        .json({ error: err instanceof Error ? err.message : 'Failed to generate WARP key' });
    }
  });

  // 1c. Public IP trace for Connect view
  app.get('/api/trace-ip', async (_req, res) => {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const r = await fetch('https://www.cloudflare.com/cdn-cgi/trace', {
        signal: controller.signal,
      });
      clearTimeout(timer);
      const txt = await r.text();
      const ipLine = txt.split('\n').find((l) => l.startsWith('ip='));
      const ip = ipLine ? ipLine.slice(3).trim() : null;
      return res.json({ ip });
    } catch {
      return res.json({ ip: null });
    }
  });

  // 2. Fetch fixed Patterniha-F Public Subscription
  app.get('/api/public-sub', async (_req, res) => {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 12000);
      const response = await fetch(PUBLIC_PATTERNIHA_URL, {
        signal: controller.signal,
        headers: { 'User-Agent': 'WireSock-RS/0.6' },
        redirect: 'follow',
      });
      clearTimeout(timer);

      if (!response.ok) {
        return res.status(502).json({ error: `Upstream returned HTTP ${response.status}` });
      }
      const body = await response.text();
      const nodes = parseSubscriptionBody(body, 'public');
      return res.json({
        sourceUrl: `${PUBLIC_PATTERNIHA_URL}#Patterniha-F`,
        fetchedAt: new Date().toISOString(),
        total: nodes.length,
        nodes,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to fetch public subscription';
      return res.status(502).json({ error: message });
    }
  });

  // 3. Parse private config URIs or fetch validated public HTTPS subscription URL
  app.post('/api/parse-private', async (req, res) => {
    const input = typeof req.body?.input === 'string' ? req.body.input.trim() : '';
    if (!input) {
      return res.status(400).json({ error: 'ورودی کانفیگ یا لینک سابسکریپشن خالی است.' });
    }

    if (/^https?:\/\//i.test(input)) {
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(input.split('#')[0]);
      } catch {
        return res.status(400).json({ error: 'فرمت لینک سابسکریپشن معتبر نیست.' });
      }
      if (parsedUrl.protocol !== 'https:') {
        return res
          .status(400)
          .json({ error: 'برای امنیت، لینک سابسکریپشن اختصاصی باید با https:// شروع شود.' });
      }
      const safeIp = await resolvePublicHost(parsedUrl.hostname);
      if (!safeIp) {
        return res.status(400).json({ error: 'آدرس میزبان سابسکریپشن مجاز یا قابل دسترس نیست.' });
      }

      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 10000);
        const upstream = await fetch(parsedUrl.toString(), {
          signal: controller.signal,
          redirect: 'error',
          headers: { 'User-Agent': 'WireSock-RS/0.6' },
        });
        clearTimeout(timer);

        if (!upstream.ok) {
          return res.status(502).json({ error: `خطا در دریافت سابسکریپشن (HTTP ${upstream.status})` });
        }
        const text = await upstream.text();
        const nodes = parseSubscriptionBody(text, 'private');
        return res.json({ nodes, total: nodes.length });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'خطا در اتصال به لینک سابسکریپشن';
        return res.status(502).json({ error: msg });
      }
    }

    const nodes = parseSubscriptionBody(input, 'private');
    return res.json({ nodes, total: nodes.length });
  });

  // 4. Ping single Exit Node with resolved IP + GeoIP Location
  app.post('/api/ping-node', async (req, res) => {
    const host = typeof req.body?.host === 'string' ? req.body.host.trim() : '';
    const port = Number(req.body?.port);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      return res.status(400).json({ error: 'Invalid host or port' });
    }
    const publicIp = await resolvePublicHost(host);
    if (!publicIp) {
      return res.status(400).json({ error: 'Host is private, reserved, or unresolvable' });
    }
    const ms = await tcpProbeOnce(publicIp, port, 2200);
    const geoMap = await lookupGeoIpBatch([publicIp]);
    const geo = geoMap.get(publicIp);
    return res.json({
      reachable: ms !== null,
      latencyMs: ms,
      resolvedIp: publicIp,
      location: geo?.location ?? null,
      countryCode: geo?.countryCode ?? null,
    });
  });

  // 4b. Batch Ping Exit Nodes (Mode 1: Direct without WARP, Mode 2: Via WARP) + Real IP & Location
  app.post('/api/batch-ping-nodes', async (req, res) => {
    const mode = req.body?.mode === 'warp' ? 'warp' : 'direct';
    const warpEndpoint =
      typeof req.body?.warpEndpoint === 'string' ? req.body.warpEndpoint.trim() : '';
    const rawNodes = Array.isArray(req.body?.nodes) ? req.body.nodes.slice(0, 60) : [];
    if (!rawNodes.length) {
      return res.status(400).json({ error: 'لیست نودها برای پینگ دسته‌جمعی خالی است.' });
    }

    let warpHopMs = 0;
    if (mode === 'warp') {
      const epHost = warpEndpoint.split(':')[0] || '162.159.192.1';
      const safeWarpIp = await resolvePublicHost(epHost);
      if (safeWarpIp) {
        const probe = await tcpProbeOnce(safeWarpIp, 443, 1500);
        warpHopMs = probe ?? 32;
      } else {
        warpHopMs = 32;
      }
    }

    const tested = await Promise.all(
      rawNodes.map(async (item: unknown) => {
        const rec = item as Record<string, unknown>;
        const id = typeof rec?.id === 'string' ? rec.id : '';
        const host = typeof rec?.host === 'string' ? rec.host.trim() : '';
        const port = Number(rec?.port);
        if (!id || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
          return { id, reachable: false, latencyMs: null as number | null, resolvedIp: null as string | null };
        }
        const publicIp = await resolvePublicHost(host);
        if (!publicIp) {
          return { id, reachable: false, latencyMs: null as number | null, resolvedIp: null as string | null };
        }
        const rawMs = await tcpProbeOnce(publicIp, port, 1900);
        const finalMs = rawMs === null ? null : mode === 'warp' ? rawMs + warpHopMs : rawMs;
        return {
          id,
          reachable: finalMs !== null,
          latencyMs: finalMs,
          resolvedIp: publicIp,
        };
      }),
    );

    const resolvedIps = tested
      .map((t) => t.resolvedIp)
      .filter((x): x is string => Boolean(x));
    const geoMap = await lookupGeoIpBatch(resolvedIps);

    const enriched = tested.map((t) => {
      const geo = t.resolvedIp ? geoMap.get(t.resolvedIp) : undefined;
      return {
        ...t,
        location: geo?.location ?? null,
        countryCode: geo?.countryCode ?? null,
      };
    });

    return res.json({
      mode,
      tested: enriched.length,
      reachable: enriched.filter((r) => r.reachable).length,
      results: enriched,
    });
  });

  // 5. Built-in Deep SNI / Clean IP / Endpoint / Port Scanner
  app.post('/api/probe', async (req, res) => {
    const mode = req.body?.mode as 'sni_deep' | 'wg_endpoint' | 'tls_sni' | 'port_sweep';
    const rawVer = typeof req.body?.amneziaVersion === 'string' ? req.body.amneziaVersion : 'all';
    const amneziaVersion: 'all' | '1' | '1.5' | '2' | '3.1' =
      rawVer === '1' || rawVer === '1.5' || rawVer === '2' || rawVer === '3.1' ? rawVer : 'all';
    const rawCidrs = Array.isArray(req.body?.cidrs)
      ? req.body.cidrs.filter((x: unknown): x is string => typeof x === 'string').slice(0, 64)
      : [];
    const ports = Array.isArray(req.body?.ports)
      ? req.body.ports
          .map(Number)
          .filter((p: number) => Number.isInteger(p) && p >= 1 && p <= 65535)
          .slice(0, 32)
      : [2408, 500, 4500, 443];
    const sniHosts = Array.isArray(req.body?.sniHosts)
      ? req.body.sniHosts
          .filter(
            (x: unknown): x is string =>
              typeof x === 'string' && /^[a-zA-Z0-9.-]{3,120}$/.test(x.trim()),
          )
          .map((x: string) => x.trim())
          .slice(0, 48)
      : ['consumer-masque.cloudflareclient.com'];
    const sniTargetIpRaw =
      typeof req.body?.sniTargetIp === 'string' ? req.body.sniTargetIp.trim() : '';
    const maxSamples = Math.min(48, Math.max(4, Number(req.body?.maxSamples) || 16));
    const timeoutMs = Math.min(2600, Math.max(400, Number(req.body?.timeoutMs) || 1500));

    // Dedicated Deep SNI Scanner Mode
    if (mode === 'sni_deep') {
      const port = ports[0] || 443;
      let fixedIp: string | null = null;
      if (sniTargetIpRaw) {
        if (net.isIP(sniTargetIpRaw) !== 4 || isPrivateOrReservedIpv4(sniTargetIpRaw)) {
          return res.status(400).json({ error: 'آی‌پی هدف وارد شده برای تست SNI معتبر یا عمومی نیست.' });
        }
        fixedIp = sniTargetIpRaw;
      }

      const results = await Promise.all(
        sniHosts.map(async (sni: string) => {
          const targetIp = fixedIp ?? (await resolvePublicHost(sni));
          if (!targetIp) {
            return {
              ip: '—',
              port,
              endpoint: `—:${port}`,
              sni,
              avgLatencyMs: null,
              tcpLatencyMs: null,
              jitterMs: null,
              lossPercent: 100,
              tlsVerified: false,
              tlsVersion: null,
              alpn: null,
              healthScore: 0,
              reachable: false,
              udpOpen: false,
              protocolTag: 'DNS Fail',
            };
          }

          const probes = 2;
          const totalRtts: number[] = [];
          const tcpRtts: number[] = [];
          let verified = false;
          let tlsVersion: string | null = null;
          let alpn: string | null = null;
          const udpQuicMs = await udpAmneziaProbeOnce(targetIp, port, '2', sni, Math.min(timeoutMs, 950));
          const udpOpen = udpQuicMs !== null;

          for (let k = 0; k < probes; k++) {
            const out = await tlsSniDeepProbeOnce(targetIp, port, sni, timeoutMs);
            if (out) {
              totalRtts.push(out.totalMs);
              tcpRtts.push(out.tcpMs);
              if (out.verified) verified = true;
              if (out.tlsVersion) tlsVersion = out.tlsVersion;
              if (out.alpn) alpn = out.alpn;
            }
          }

          const avgLatencyMs = totalRtts.length
            ? Math.round(totalRtts.reduce((a, b) => a + b, 0) / totalRtts.length)
            : null;
          const tcpLatencyMs = tcpRtts.length
            ? Math.round(tcpRtts.reduce((a, b) => a + b, 0) / tcpRtts.length)
            : null;
          const jitterMs =
            totalRtts.length > 1
              ? Math.max(...totalRtts) - Math.min(...totalRtts)
              : totalRtts.length === 1
                ? 0
                : null;
          const lossPercent = Math.round(((probes - totalRtts.length) / probes) * 100);
          const healthScore = computeHealthScore({
            lossPercent,
            tlsVersion,
            tlsVerified: verified,
            alpn,
            avgLatencyMs,
            jitterMs,
          });

          return {
            ip: targetIp,
            port,
            endpoint: `${targetIp}:${port}`,
            sni,
            avgLatencyMs,
            tcpLatencyMs,
            jitterMs,
            lossPercent,
            tlsVerified: verified,
            tlsVersion,
            alpn,
            healthScore,
            reachable: totalRtts.length > 0,
            udpOpen,
            protocolTag: udpOpen ? 'SNI · TLS+QUIC' : 'SNI · TLS 1.3',
          };
        }),
      );

      results.sort((a, b) => {
        if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
        if (a.udpOpen !== b.udpOpen) return a.udpOpen ? -1 : 1;
        if (a.lossPercent !== b.lossPercent) return a.lossPercent - b.lossPercent;
        if ((a.avgLatencyMs ?? 9999) !== (b.avgLatencyMs ?? 9999)) {
          return (a.avgLatencyMs ?? 9999) - (b.avgLatencyMs ?? 9999);
        }
        return b.healthScore - a.healthScore;
      });

      return res.json({
        scanned: results.length,
        reachable: results.filter((r) => r.reachable).length,
        results,
      });
    }

    // Parse explicit IP:Port entries + CIDR ranges
    const explicitEndpoints: Array<{ ip: string; port: number }> = [];
    const cidrEntries: string[] = [];
    const seenKeys = new Set<string>();
    for (const raw of rawCidrs) {
      const m = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})$/.exec(raw.trim());
      if (m) {
        const ip = m[1];
        const port = Number(m[2]);
        if (net.isIP(ip) === 4 && !isPrivateOrReservedIpv4(ip) && port >= 1 && port <= 65535) {
          const k = `${ip}:${port}`;
          if (!seenKeys.has(k)) {
            seenKeys.add(k);
            explicitEndpoints.push({ ip, port });
          }
        }
      } else {
        cidrEntries.push(raw);
      }
    }

    const sampledIps = sampleIpsFromCidrs(cidrEntries, maxSamples);
    if (!explicitEndpoints.length && !sampledIps.length && mode !== 'wg_endpoint') {
      return res.status(400).json({ error: 'هیچ آی‌پی عمومی معتبری در رنج CIDR وارد شده یافت نشد.' });
    }

    const targets: Array<{ ip: string; port: number; sni: string | null }> = [];
    if (mode === 'port_sweep') {
      const targetIp = explicitEndpoints[0]?.ip || sampledIps[0];
      const sweepPorts = ports.length ? ports : [443, 8443, 2053, 2083, 2408, 500, 4500, 51820];
      for (const p of sweepPorts.slice(0, 20)) {
        targets.push({ ip: targetIp, port: p, sni: sniHosts[0] ?? null });
      }
    } else if (mode === 'tls_sni') {
      const tlsPorts = ports.length ? ports : [443, 8443, 2053, 2083];
      for (const ep of explicitEndpoints.slice(0, maxSamples)) {
        targets.push({
          ip: ep.ip,
          port: ep.port,
          sni: sniHosts[targets.length % sniHosts.length] || 'consumer-masque.cloudflareclient.com',
        });
      }
      for (let i = 0; i < sampledIps.length && targets.length < maxSamples; i++) {
        targets.push({
          ip: sampledIps[i],
          port: tlsPorts[i % tlsPorts.length],
          sni: sniHosts[i % sniHosts.length] || 'consumer-masque.cloudflareclient.com',
        });
      }
    } else {
      const wgPorts = ports.length ? ports : [2408, 500, 4500, 854, 890, 1701, 2371];
      for (const ep of explicitEndpoints.slice(0, maxSamples)) {
        targets.push({
          ip: ep.ip,
          port: ep.port,
          sni: sniHosts[targets.length % sniHosts.length] || 'consumer-masque.cloudflareclient.com',
        });
      }
      for (const seed of CURATED_WARP_ENDPOINTS) {
        if (targets.length >= Math.min(maxSamples, Math.ceil(maxSamples * 0.6))) break;
        const k = `${seed.ip}:${seed.port}`;
        if (!seenKeys.has(k)) {
          seenKeys.add(k);
          targets.push({
            ip: seed.ip,
            port: seed.port,
            sni: sniHosts[targets.length % sniHosts.length] || 'consumer-masque.cloudflareclient.com',
          });
        }
      }
      for (let i = 0; i < sampledIps.length && targets.length < maxSamples; i++) {
        const port = wgPorts[i % wgPorts.length];
        const k = `${sampledIps[i]}:${port}`;
        if (!seenKeys.has(k)) {
          seenKeys.add(k);
          targets.push({
            ip: sampledIps[i],
            port,
            sni: sniHosts[i % sniHosts.length] || 'consumer-masque.cloudflareclient.com',
          });
        }
      }
    }

    const awgLabel = amneziaVersion === 'all' ? 'AWG 1/1.5/2/3.1' : `AWG v${amneziaVersion}`;
    const results: Array<Record<string, any>> = [];
    const batchSize = 12;
    for (let offset = 0; offset < targets.length; offset += batchSize) {
      const batch = targets.slice(offset, offset + batchSize);
      const batchOut = await Promise.all(
        batch.map(async (t) => {
          const probes = 2;
          const rtts: number[] = [];
          let tlsVerified = false;
          let tlsVersion: string | null = null;
          let alpn: string | null = null;
          let udpOpen = false;
          let protocolTag = mode === 'wg_endpoint' ? awgLabel : 'TLS';

          for (let k = 0; k < probes; k++) {
            if (
              mode === 'tls_sni' ||
              (mode === 'port_sweep' && [443, 8443, 2053, 2083, 2087, 2096].includes(t.port))
            ) {
              const out = await tlsSniDeepProbeOnce(
                t.ip,
                t.port,
                t.sni || 'consumer-masque.cloudflareclient.com',
                timeoutMs,
              );
              if (out) {
                rtts.push(out.totalMs);
                if (out.verified) tlsVerified = true;
                if (out.tlsVersion) tlsVersion = out.tlsVersion;
                if (out.alpn) alpn = out.alpn;
              }
            } else {
              const sniHost = t.sni || 'consumer-masque.cloudflareclient.com';
              let udpMs = await udpAmneziaProbeOnce(
                t.ip,
                t.port,
                amneziaVersion,
                sniHost,
                Math.min(timeoutMs, 1100),
              );
              if (udpMs === null && t.port !== 443) {
                udpMs = await udpAmneziaProbeOnce(
                  t.ip,
                  443,
                  amneziaVersion,
                  sniHost,
                  Math.min(timeoutMs, 950),
                );
              }
              if (udpMs !== null) {
                udpOpen = true;
                alpn = 'quic';
                protocolTag = `${awgLabel} · UDP`;
                rtts.push(udpMs);
              } else {
                const tcpMs = await tcpProbeOnce(t.ip, 443, Math.min(timeoutMs, 1100));
                if (tcpMs !== null) {
                  protocolTag = `${awgLabel} · TCP-443`;
                  rtts.push(tcpMs);
                }
              }
            }
          }

          const avgLatencyMs = rtts.length
            ? Math.round(rtts.reduce((a, b) => a + b, 0) / rtts.length)
            : null;
          const jitterMs =
            rtts.length > 1 ? Math.max(...rtts) - Math.min(...rtts) : rtts.length === 1 ? 0 : null;
          const lossPercent = Math.round(((probes - rtts.length) / probes) * 100);
          let healthScore = computeHealthScore({
            lossPercent,
            tlsVersion: udpOpen ? 'QUIC' : tlsVersion,
            tlsVerified: tlsVerified || udpOpen,
            alpn,
            avgLatencyMs,
            jitterMs,
          });
          if (mode === 'wg_endpoint' && udpOpen) {
            healthScore = Math.min(100, healthScore + 12);
          }

          return {
            ip: t.ip,
            port: t.port,
            endpoint: `${t.ip}:${t.port}`,
            sni: t.sni,
            avgLatencyMs,
            tcpLatencyMs: udpOpen ? null : avgLatencyMs,
            jitterMs,
            lossPercent,
            tlsVerified: tlsVerified || udpOpen,
            tlsVersion: udpOpen ? 'QUIC-UDP' : tlsVersion,
            alpn,
            healthScore,
            reachable: rtts.length > 0,
            udpOpen,
            protocolTag,
            recommendedAmneziaVersion: amneziaVersion === 'all' ? '2' : amneziaVersion,
          };
        }),
      );
      results.push(...batchOut);
    }

    results.sort((a, b) => {
      if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
      if (a.udpOpen !== b.udpOpen) return a.udpOpen ? -1 : 1;
      if (a.lossPercent !== b.lossPercent) return a.lossPercent - b.lossPercent;
      if ((a.avgLatencyMs ?? 9999) !== (b.avgLatencyMs ?? 9999)) {
        return (a.avgLatencyMs ?? 9999) - (b.avgLatencyMs ?? 9999);
      }
      if ((a.jitterMs ?? 9999) !== (b.jitterMs ?? 9999)) {
        return (a.jitterMs ?? 9999) - (b.jitterMs ?? 9999);
      }
      return b.healthScore - a.healthScore;
    });

    return res.json({
      scanned: targets.length,
      reachable: results.filter((r) => r.reachable).length,
      results,
    });
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`WireSock-RS server listening on http://0.0.0.0:${port}`);
  });
}

startServer();
