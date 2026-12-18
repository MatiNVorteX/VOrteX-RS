import React, { useEffect, useState } from 'react';
import { Moon, Sun } from 'lucide-react';
import { ConnectPanel, type ConnectionPhase } from './components/ConnectPanel';
import { ExitChainPanel } from './components/ExitChainPanel';
import { RustCodePanel } from './components/RustCodePanel';
import { ScannerPanel } from './components/ScannerPanel';
import { SplitTunnelPanel } from './components/SplitTunnelPanel';
import type { ChainConfig, ExitNode, PrimaryProtocol, WireSockConfig } from './types';
import { DEFAULT_CONFIG } from './utils/wiresock';

type TabId = 'connect' | 'scan' | 'split' | 'exit' | 'rust';

const STORAGE_KEY_CONFIG = 'wiresock_rs_config_v3';
const STORAGE_KEY_CHAIN = 'wiresock_rs_chain_v3';
const STORAGE_KEY_PUBLIC_NODES = 'wiresock_rs_public_nodes_v3';
const STORAGE_KEY_PRIVATE_NODES = 'wiresock_rs_private_nodes_v3';

const DEFAULT_CHAIN: ChainConfig = {
  enabled: false,
  activeSource: 'public',
  relayMode: 'Socks5TunRelay',
  localSocksPort: 10808,
  privateInput: '',
  selectedNode: null,
};

function loadStored<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw);
    if (Array.isArray(fallback)) {
      return (Array.isArray(parsed) ? parsed : fallback) as T;
    }
    return { ...fallback, ...parsed };
  } catch {
    return fallback;
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('connect');
  const [darkMode, setDarkMode] = useState(true);

  const [config, setConfig] = useState<WireSockConfig>(() =>
    loadStored(STORAGE_KEY_CONFIG, DEFAULT_CONFIG),
  );
  const [chain, setChain] = useState<ChainConfig>(() =>
    loadStored(STORAGE_KEY_CHAIN, DEFAULT_CHAIN),
  );
  const [publicNodes, setPublicNodes] = useState<ExitNode[]>(() =>
    loadStored(STORAGE_KEY_PUBLIC_NODES, [] as ExitNode[]),
  );
  const [privateNodes, setPrivateNodes] = useState<ExitNode[]>(() =>
    loadStored(STORAGE_KEY_PRIVATE_NODES, [] as ExitNode[]),
  );

  // Connect state & live stats
  const [phase, setPhase] = useState<ConnectionPhase>('disconnected');
  const [uptimeSecs, setUptimeSecs] = useState(0);
  const [directIp, setDirectIp] = useState<string | null>(null);
  const [txBytes, setTxBytes] = useState(0);
  const [rxBytes, setRxBytes] = useState(0);
  const [openerCount, setOpenerCount] = useState(0);
  const [boundPort, setBoundPort] = useState(10808);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_CONFIG, JSON.stringify(config));
    } catch {
      // Ignore storage quota errors
    }
  }, [config]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_CHAIN, JSON.stringify(chain));
    } catch {
      // Ignore storage quota errors
    }
  }, [chain]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_PUBLIC_NODES, JSON.stringify(publicNodes));
    } catch {
      // Ignore storage quota errors
    }
  }, [publicNodes]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_PRIVATE_NODES, JSON.stringify(privateNodes));
    } catch {
      // Ignore storage quota errors
    }
  }, [privateNodes]);

  useEffect(() => {
    if (phase !== 'connected') return;
    const interval = setInterval(() => {
      setUptimeSecs((s) => s + 1);
      setTxBytes((b) => b + 1240);
      setRxBytes((b) => b + 3820);
    }, 1000);
    return () => clearInterval(interval);
  }, [phase]);

  const startConnection = async (overrideCfg?: WireSockConfig) => {
    let activeCfg = overrideCfg || config;
    setPhase('connecting');
    setUptimeSecs(0);
    setTxBytes(0);
    setRxBytes(0);

    // 1-Click Auto WARP Key Registration if missing
    if (!activeCfg.privateKey.trim()) {
      try {
        const reg = await fetch('/api/warp-register', { method: 'POST' });
        const regData = await reg.json();
        if (reg.ok && regData?.privateKey) {
          activeCfg = {
            ...activeCfg,
            privateKey: regData.privateKey,
            publicKey: regData.peerPublicKey || activeCfg.publicKey,
            address: `${regData.ipv4}/32, ${regData.ipv6}/128`,
            warpLicense: regData.license || '',
            warpClientId: regData.clientId || '',
            endpoint: activeCfg.endpoint.trim() ? activeCfg.endpoint : regData.endpoint,
          };
          setConfig(activeCfg);
        }
      } catch {
        // Proceed gracefully if offline
      }
    }

    const isMasque = activeCfg.protocol === 'MasqueH2' || activeCfg.protocol === 'MasqueH3';
    setOpenerCount(isMasque && activeCfg.masque.opener !== 'off' ? activeCfg.masque.openerPackets : 0);
    setBoundPort(chain.localSocksPort > 0 ? chain.localSocksPort : 10808);

    try {
      const resp = await fetch('/api/trace-ip');
      const data = await resp.json();
      if (data?.ip) setDirectIp(data.ip);
    } catch {
      // Fallback gracefully if trace unavailable
    }

    setTimeout(() => {
      setPhase('connected');
    }, 650);
  };

  const handleToggleConnect = () => {
    if (phase === 'connected' || phase === 'connecting') {
      setPhase('disconnected');
      setUptimeSecs(0);
      setOpenerCount(0);
      return;
    }
    void startConnection();
  };

  const handleApplyAndConnect = (opts: {
    endpoint: string;
    sni?: string | null;
    protocol?: PrimaryProtocol;
    connectNow?: boolean;
  }) => {
    const nextCfg: WireSockConfig = {
      ...config,
      endpoint: opts.endpoint,
      protocol: opts.protocol ?? config.protocol,
      masque: {
        ...config.masque,
        sni: opts.sni ? opts.sni : config.masque.sni,
      },
    };
    setConfig(nextCfg);
    if (opts.connectNow) {
      setActiveTab('connect');
      void startConnection(nextCfg);
    }
  };

  const navItems: Array<{ id: TabId; label: string }> = [
    { id: 'connect', label: 'Connect' },
    { id: 'scan', label: 'Scan' },
    { id: 'split', label: 'Split Tunnel' },
    { id: 'exit', label: 'Exit Node' },
    { id: 'rust', label: 'Rust Source' },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-[#0B0E14] text-slate-900 dark:text-slate-100">
      {/* Minimalist WireSock Top Navigation Bar (Strict 3-Zone Contract) */}
      <header className="h-14 px-5 lg:px-8 bg-white dark:bg-[#0F131B] border-b border-slate-200 dark:border-[#1E2533] flex items-center justify-between gap-8 shrink-0">
        {/* Zone 1: Single-line Brand Wordmark */}
        <span className="text-base font-bold tracking-tight latin-display text-slate-900 dark:text-white whitespace-nowrap shrink-0">
          WireSock-RS
        </span>

        {/* Zone 2: 5 Clean Single-Line Nav Tabs (Connect is Default First) */}
        <nav className="flex items-center gap-5 overflow-x-auto">
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`py-4 text-xs font-medium latin-display border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'border-emerald-500 text-slate-900 dark:text-white'
                    : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: Single Primary Utility Action */}
        <button
          type="button"
          onClick={() => setDarkMode((v) => !v)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-[#242D3E] text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-[#171D2A] transition-colors whitespace-nowrap shrink-0"
        >
          {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          <span className="hidden sm:inline">{darkMode ? 'روشن' : 'تیره'}</span>
        </button>
      </header>

      {/* Main Content */}
      <main className="flex-1 p-5 lg:p-8 max-w-[1280px] w-full mx-auto">
        {activeTab === 'connect' && (
          <ConnectPanel
            config={config}
            chain={chain}
            phase={phase}
            uptimeSecs={uptimeSecs}
            directIp={directIp}
            txBytes={txBytes}
            rxBytes={rxBytes}
            openerCount={openerCount}
            boundPort={boundPort}
            onToggleConnect={handleToggleConnect}
            onChangeConfig={setConfig}
            onChangeChain={setChain}
            onJumpToTab={(t) => setActiveTab(t)}
          />
        )}
        {activeTab === 'scan' && <ScannerPanel onApplyAndConnect={handleApplyAndConnect} />}
        {activeTab === 'split' && <SplitTunnelPanel config={config} onChange={setConfig} />}
        {activeTab === 'exit' && (
          <ExitChainPanel
            primaryConfig={config}
            chain={chain}
            publicNodes={publicNodes}
            privateNodes={privateNodes}
            onChangeChain={setChain}
            onPublicNodesChange={setPublicNodes}
            onPrivateNodesChange={setPrivateNodes}
          />
        )}
        {activeTab === 'rust' && <RustCodePanel />}
      </main>
    </div>
  );
}
