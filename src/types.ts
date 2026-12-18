export type PrimaryProtocol = 'WireGuard' | 'AmneziaWG' | 'MasqueH2' | 'MasqueH3';

export type MasqueOpener = 'auto' | 'stun' | 'quic-v2' | 'dns' | 'tls-fragment' | 'off';

export type SplitAppMode = 'AllApps' | 'AllowedOnly' | 'DisallowedBypass';

export interface MasquePattNConfig {
  sni: string;
  opener: MasqueOpener;
  stunServer: string;
  openerPackets: number;
  alpn: string;
  tlsFragmentLen: number;
  tlsFragmentDelayMs: number;
}

export interface AmneziaParams {
  jc: number;
  jmin: number;
  jmax: number;
  s1: number;
  s2: number;
  h1: number;
  h2: number;
  h3: number;
  h4: number;
}

export interface SplitTunnelRules {
  appMode: SplitAppMode;
  allowedApps: string[];
  disallowedApps: string[];
  allowedFolders: string[];
  disallowedFolders: string[];
  allowedIps: string[];
  disallowedIps: string[];
  allowedDomains: string[];
  disallowedDomains: string[];
}

export interface WireSockConfig {
  profileName: string;
  protocol: PrimaryProtocol;
  privateKey: string;
  address: string;
  dns: string;
  mtu: number;
  publicKey: string;
  presharedKey: string;
  endpoint: string;
  persistentKeepalive: number;
  warpLicense: string;
  warpClientId: string;
  masque: MasquePattNConfig;
  amnezia: AmneziaParams;
  split: SplitTunnelRules;
}

export type ExitSource = 'private' | 'public';

export type ChainRelayMode = 'Socks5TunRelay' | 'MultiHopWireGuard';

export type ExitPingMode = 'direct' | 'warp';

export interface ExitNode {
  id: string;
  protocol: string;
  name: string;
  host: string;
  port: number;
  sni: string | null;
  rawUri: string;
  source: ExitSource;
  latencyMs: number | null;
  warpLatencyMs?: number | null;
  resolvedIp?: string | null;
  location?: string | null;
  countryCode?: string | null;
}

export interface ChainConfig {
  enabled: boolean;
  activeSource: ExitSource;
  relayMode: ChainRelayMode;
  localSocksPort: number;
  privateInput: string;
  selectedNode: ExitNode | null;
}

export type ScanTargetProtocol = 'WireGuard' | 'Masque' | 'AmneziaWG';

export type ScanMode = 'sni_deep' | 'wg_endpoint' | 'tls_sni' | 'port_sweep';

export type AmneziaScanVersion = 'all' | '1' | '1.5' | '2' | '3.1';

export interface ScanResult {
  ip: string;
  port: number;
  endpoint: string;
  sni: string | null;
  avgLatencyMs: number | null;
  tcpLatencyMs?: number | null;
  jitterMs: number | null;
  lossPercent: number;
  tlsVerified: boolean;
  tlsVersion?: string | null;
  alpn?: string | null;
  healthScore?: number;
  reachable: boolean;
  udpOpen?: boolean;
  protocolTag?: string;
  recommendedAmneziaVersion?: string;
  versionSummary?: string;
}

export interface RustProjectFile {
  path: string;
  content: string;
  lines: number;
  bytes: number;
}
