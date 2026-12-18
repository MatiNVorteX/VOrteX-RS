import type { MasqueOpener, WireSockConfig } from '../types';

export const PUBLIC_PATTERNIHA_SUB_URL =
  'https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt#Patterniha-F';

export const DEFAULT_WARP_CIDRS = [
  '162.159.192.0/24',
  '162.159.193.0/24',
  '162.159.195.0/24',
  '188.114.96.0/24',
  '188.114.97.0/24',
  '188.114.98.0/24',
  '188.114.99.0/24',
];

export const DEFAULT_WG_PORTS = [
  500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955,
  968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506,
  3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559,
  8319, 8742, 8854, 8886, 51820,
];

export const DEFAULT_TLS_PORTS = [443, 8443, 2053, 2083, 2087, 2096];

export const CLOUDFLARE_MASQUE_SNIS = [
  'consumer-masque.cloudflareclient.com',
  'engage.cloudflareclient.com',
  'cloudflare.com',
  'speed.cloudflare.com',
  'workers.dev',
  'pages.dev',
  'one.one.one.one',
  'developers.cloudflare.com',
  'cdnjs.cloudflare.com',
  'dash.cloudflare.com',
  'cdn.cloudflare.net',
  'blog.cloudflare.com',
];

export const DEFAULT_SNI_HOSTS = [
  ...CLOUDFLARE_MASQUE_SNIS,
  'www.google.com',
  'dl.google.com',
  'fonts.googleapis.com',
  'www.microsoft.com',
  'ajax.microsoft.com',
  'www.apple.com',
  'swcdn.apple.com',
  'cdn.jsdelivr.net',
  'unpkg.com',
  'github.githubassets.com',
  'pypi.org',
  'registry.npmjs.org',
  'aws.amazon.com',
  'www.samsung.com',
  'www.nvidia.com',
  'www.amd.com',
  'www.intel.com',
  'www.adobe.com',
  'www.cisco.com',
  'www.oracle.com',
  'www.bing.com',
  'www.wikipedia.org',
  'zoom.us',
  'slack.com',
];

export const WINDOWS_APP_PRESETS = [
  'chrome',
  'firefox',
  'msedge',
  'Telegram',
  'Discord',
  'steam',
  'Code',
  'Cursor',
  'spotify',
  'IDMan',
];

export const WINDOWS_FOLDER_PRESETS = [
  'C:\\Program Files\\Google\\Chrome\\Application',
  'C:\\Program Files (x86)\\Steam',
  'C:\\Games',
  'D:\\WorkTools',
];

export const MASQUE_OPENERS: Array<{ id: MasqueOpener; label: string }> = [
  { id: 'auto', label: 'Auto (STUN + QUIC v2)' },
  { id: 'stun', label: 'STUN Binding' },
  { id: 'quic-v2', label: 'QUIC v2 Initial' },
  { id: 'dns', label: 'DNS Prime' },
  { id: 'tls-fragment', label: 'TLS Fragment (H2)' },
  { id: 'off', label: 'Off' },
];

export const DEFAULT_CONFIG: WireSockConfig = {
  profileName: 'WireSock-RS',
  protocol: 'WireGuard',
  privateKey: '',
  address: '172.16.0.2/32, 2606:4700:110:8a36:df92:102a:9602:fa18/128',
  dns: '1.1.1.1, 8.8.8.8',
  mtu: 1280,
  publicKey: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
  presharedKey: '',
  endpoint: '162.159.192.1:2408',
  persistentKeepalive: 25,
  warpLicense: '',
  warpClientId: '',
  masque: {
    sni: 'consumer-masque.cloudflareclient.com',
    opener: 'auto',
    stunServer: 'stun.cloudflare.com:3478',
    openerPackets: 3,
    alpn: 'h3,h2',
    tlsFragmentLen: 40,
    tlsFragmentDelayMs: 15,
  },
  amnezia: {
    jc: 4,
    jmin: 40,
    jmax: 70,
    s1: 0,
    s2: 0,
    h1: 1,
    h2: 2,
    h3: 3,
    h4: 4,
  },
  split: {
    appMode: 'DisallowedBypass',
    allowedApps: ['chrome', 'firefox', 'Telegram'],
    disallowedApps: ['steam', 'IDMan'],
    allowedFolders: [],
    disallowedFolders: [],
    allowedIps: ['0.0.0.0/0', '::/0'],
    disallowedIps: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
    allowedDomains: [],
    disallowedDomains: ['ir', 'local'],
  },
};

export function serializeWireSockConf(cfg: WireSockConfig): string {
  const lines: string[] = ['[Interface]'];
  if (cfg.privateKey.trim()) lines.push(`PrivateKey = ${cfg.privateKey.trim()}`);
  if (cfg.address.trim()) lines.push(`Address = ${cfg.address.trim()}`);
  if (cfg.dns.trim()) lines.push(`DNS = ${cfg.dns.trim()}`);
  lines.push(`MTU = ${cfg.mtu}`);

  if (cfg.protocol === 'AmneziaWG') {
    lines.push(`Jc = ${cfg.amnezia.jc}`);
    lines.push(`Jmin = ${cfg.amnezia.jmin}`);
    lines.push(`Jmax = ${cfg.amnezia.jmax}`);
    lines.push(`S1 = ${cfg.amnezia.s1}`);
    lines.push(`S2 = ${cfg.amnezia.s2}`);
    lines.push(`H1 = ${cfg.amnezia.h1}`);
    lines.push(`H2 = ${cfg.amnezia.h2}`);
    lines.push(`H3 = ${cfg.amnezia.h3}`);
    lines.push(`H4 = ${cfg.amnezia.h4}`);
  } else if (cfg.protocol === 'MasqueH2' || cfg.protocol === 'MasqueH3') {
    lines.push(`#@ws:Mode = ${cfg.protocol === 'MasqueH2' ? 'masque-h2' : 'masque-h3'}`);
    if (cfg.masque.sni.trim()) lines.push(`#@ws:SNI = ${cfg.masque.sni.trim()}`);
    lines.push(`#@ws:Opener = ${cfg.masque.opener}`);
    if (cfg.masque.stunServer.trim()) {
      lines.push(`#@ws:StunServer = ${cfg.masque.stunServer.trim()}`);
    }
  }

  lines.push('', '[Peer]');
  if (cfg.publicKey.trim()) lines.push(`PublicKey = ${cfg.publicKey.trim()}`);
  if (cfg.presharedKey.trim()) lines.push(`PresharedKey = ${cfg.presharedKey.trim()}`);
  lines.push(`Endpoint = ${cfg.endpoint.trim()}`);
  lines.push(
    `AllowedIPs = ${cfg.split.allowedIps.length ? cfg.split.allowedIps.join(', ') : '0.0.0.0/0, ::/0'}`,
  );
  if (cfg.persistentKeepalive > 0) {
    lines.push(`PersistentKeepalive = ${cfg.persistentKeepalive}`);
  }

  if (cfg.split.appMode === 'AllowedOnly') {
    const combined = [...cfg.split.allowedApps, ...cfg.split.allowedFolders];
    if (combined.length) lines.push(`#@ws:AllowedApps = ${combined.join(', ')}`);
  } else if (cfg.split.appMode === 'DisallowedBypass') {
    const combined = [...cfg.split.disallowedApps, ...cfg.split.disallowedFolders];
    if (combined.length) lines.push(`#@ws:DisallowedApps = ${combined.join(', ')}`);
  }

  if (cfg.split.disallowedIps.length) {
    lines.push(`#@ws:DisallowedIPs = ${cfg.split.disallowedIps.join(', ')}`);
  }
  if (cfg.split.allowedDomains.length) {
    lines.push(`#@ws:AllowedDomains = ${cfg.split.allowedDomains.join(', ')}`);
  }
  if (cfg.split.disallowedDomains.length) {
    lines.push(`#@ws:DisallowedDomains = ${cfg.split.disallowedDomains.join(', ')}`);
  }

  return lines.join('\n') + '\n';
}

function looksLikeFolder(entry: string): boolean {
  const lower = entry.trim().toLowerCase();
  return (lower.includes('\\') || lower.includes('/')) && !lower.endsWith('.exe');
}

export function parseWireSockConf(raw: string): WireSockConfig {
  const cfg: WireSockConfig = {
    ...DEFAULT_CONFIG,
    masque: { ...DEFAULT_CONFIG.masque },
    amnezia: { ...DEFAULT_CONFIG.amnezia },
    split: {
      appMode: 'AllApps',
      allowedApps: [],
      disallowedApps: [],
      allowedFolders: [],
      disallowedFolders: [],
      allowedIps: [],
      disallowedIps: [],
      allowedDomains: [],
      disallowedDomains: [],
    },
  };

  let section = '';
  let sawAmnezia = false;

  const splitCsv = (val: string) =>
    val
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    let effective = trimmed;
    if (trimmed.startsWith('#@ws:')) {
      effective = trimmed.slice(5).trim();
    } else if (trimmed.startsWith('#') || trimmed.startsWith(';')) {
      continue;
    }

    if (effective.startsWith('[') && effective.endsWith(']')) {
      section = effective.slice(1, -1).trim().toLowerCase();
      continue;
    }

    const eq = effective.indexOf('=');
    if (eq === -1) continue;
    const key = effective.slice(0, eq).trim().toLowerCase();
    const val = effective.slice(eq + 1).trim();

    if (section === 'interface') {
      if (key === 'privatekey') cfg.privateKey = val;
      else if (key === 'address') cfg.address = val;
      else if (key === 'dns') cfg.dns = val;
      else if (key === 'mtu' && !Number.isNaN(Number(val))) cfg.mtu = Number(val);
      else if (key === 'mode') {
        const m = val.toLowerCase();
        if (m === 'masque-h2' || m === 'h2') cfg.protocol = 'MasqueH2';
        else if (m === 'masque' || m === 'masque-h3' || m === 'h3') cfg.protocol = 'MasqueH3';
      } else if (key === 'sni') cfg.masque.sni = val;
      else if (key === 'opener') cfg.masque.opener = val as MasqueOpener;
      else if (key === 'stunserver') cfg.masque.stunServer = val;
      else if (['jc', 'jmin', 'jmax', 's1', 's2', 'h1', 'h2', 'h3', 'h4'].includes(key)) {
        const n = Number(val);
        if (!Number.isNaN(n)) {
          (cfg.amnezia as unknown as Record<string, number>)[key] = n;
          sawAmnezia = true;
        }
      }
    } else if (section === 'peer') {
      if (key === 'publickey') cfg.publicKey = val;
      else if (key === 'presharedkey') cfg.presharedKey = val;
      else if (key === 'endpoint') cfg.endpoint = val;
      else if (key === 'persistentkeepalive' && !Number.isNaN(Number(val))) {
        cfg.persistentKeepalive = Number(val);
      } else if (key === 'allowedips') cfg.split.allowedIps = splitCsv(val);
      else if (key === 'disallowedips') cfg.split.disallowedIps = splitCsv(val);
      else if (key === 'allowedapps') {
        for (const item of splitCsv(val)) {
          if (looksLikeFolder(item)) cfg.split.allowedFolders.push(item);
          else cfg.split.allowedApps.push(item);
        }
        cfg.split.appMode = 'AllowedOnly';
      } else if (key === 'disallowedapps') {
        for (const item of splitCsv(val)) {
          if (looksLikeFolder(item)) cfg.split.disallowedFolders.push(item);
          else cfg.split.disallowedApps.push(item);
        }
        cfg.split.appMode = 'DisallowedBypass';
      } else if (key === 'alloweddomains') cfg.split.allowedDomains = splitCsv(val);
      else if (key === 'disalloweddomains') cfg.split.disallowedDomains = splitCsv(val);
    }
  }

  if (sawAmnezia && cfg.protocol === 'WireGuard') {
    cfg.protocol = 'AmneziaWG';
  }
  if (!cfg.split.allowedIps.length) {
    cfg.split.allowedIps = ['0.0.0.0/0', '::/0'];
  }
  return cfg;
}
