import React, { useEffect, useState } from 'react';
import { KeyRound, Power, RefreshCw } from 'lucide-react';
import type { ChainConfig, MasqueOpener, PrimaryProtocol, WireSockConfig } from '../types';
import { MASQUE_OPENERS } from '../utils/wiresock';

export type ConnectionPhase = 'disconnected' | 'connecting' | 'connected';

interface ConnectPanelProps {
  config: WireSockConfig;
  chain: ChainConfig;
  phase: ConnectionPhase;
  uptimeSecs: number;
  directIp: string | null;
  txBytes: number;
  rxBytes: number;
  openerCount: number;
  boundPort: number;
  onToggleConnect: () => void;
  onChangeConfig: (next: WireSockConfig) => void;
  onChangeChain: (next: ChainConfig) => void;
  onJumpToTab: (tab: 'exit' | 'scan' | 'split') => void;
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function formatUptime(secs: number): string {
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  return h > 0
    ? `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
    : `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export function ConnectPanel({
  config,
  chain,
  phase,
  uptimeSecs,
  directIp,
  txBytes,
  rxBytes,
  openerCount,
  boundPort,
  onToggleConnect,
  onChangeConfig,
  onChangeChain,
  onJumpToTab,
}: ConnectPanelProps) {
  const [warpLoading, setWarpLoading] = useState(false);
  const [warpNotice, setWarpNotice] = useState<string | null>(null);
  const [warpError, setWarpError] = useState<string | null>(null);

  useEffect(() => {
    if (!warpNotice) return;
    const t = setTimeout(() => setWarpNotice(null), 4000);
    return () => clearTimeout(t);
  }, [warpNotice]);

  const handleGenerateWarpKey = async () => {
    setWarpLoading(true);
    setWarpError(null);
    setWarpNotice(null);
    try {
      const resp = await fetch('/api/warp-register', { method: 'POST' });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'خطا در ثبت کلید واقعی WARP');
      }
      onChangeConfig({
        ...config,
        privateKey: data.privateKey,
        publicKey: data.peerPublicKey || config.publicKey,
        address: `${data.ipv4}/32, ${data.ipv6}/128`,
        warpLicense: data.license || '',
        warpClientId: data.clientId || '',
        endpoint: config.endpoint.trim() ? config.endpoint : data.endpoint,
      });
      setWarpNotice(`کلید واقعی WARP با موفقیت ثبت شد (${data.ipv4})`);
    } catch (err) {
      setWarpError(err instanceof Error ? err.message : 'خطا در ارتباط با سرور کلادفلر');
    } finally {
      setWarpLoading(false);
    }
  };

  const isConnected = phase === 'connected';
  const isConnecting = phase === 'connecting';
  const isMasque = config.protocol === 'MasqueH2' || config.protocol === 'MasqueH3';

  const entryIp = config.endpoint.split(':')[0] || config.endpoint;
  const withoutExitIp = isConnected ? directIp || entryIp : '—';
  const exitOutboundIp = isConnected
    ? chain.enabled && chain.selectedNode
      ? chain.selectedNode.resolvedIp || chain.selectedNode.host
      : directIp || entryIp
    : chain.enabled && chain.selectedNode
      ? chain.selectedNode.resolvedIp || chain.selectedNode.host
      : '—';

  const protocols: Array<{ id: PrimaryProtocol; label: string }> = [
    { id: 'WireGuard', label: 'WireGuard' },
    { id: 'AmneziaWG', label: 'AmneziaWG' },
    { id: 'MasqueH2', label: 'MASQUE H2' },
    { id: 'MasqueH3', label: 'MASQUE H3' },
  ];

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Hero Connect Stage */}
      <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-xl px-6 py-9 flex flex-col items-center text-center">
        {/* Circular Animated Glowing Power Button */}
        <div className="relative flex items-center justify-center w-44 h-44">
          <span
            aria-hidden="true"
            className={`absolute inset-2 rounded-full blur-2xl transition-all duration-500 ${
              isConnected
                ? 'bg-emerald-500/35 scale-105'
                : isConnecting
                  ? 'bg-amber-500/35 scale-100'
                  : 'bg-blue-500/15 scale-90'
            }`}
          />
          {isConnecting && (
            <span
              aria-hidden="true"
              className="absolute inset-3 rounded-full border-2 border-transparent border-t-amber-400 border-r-amber-400/50 animate-spin"
            />
          )}
          {isConnected && (
            <span
              aria-hidden="true"
              className="absolute inset-3 rounded-full border border-emerald-400/40 animate-ping"
              style={{ animationDuration: '2.6s' }}
            />
          )}

          <button
            type="button"
            onClick={onToggleConnect}
            aria-label={isConnected ? 'قطع اتصال' : 'اتصال تونل'}
            className={`relative z-10 w-32 h-32 rounded-full flex flex-col items-center justify-center gap-1.5 border-2 transition-all duration-300 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-emerald-500 dark:focus-visible:ring-offset-[#11151E] ${
              isConnected
                ? 'bg-[#0F1E1A] border-emerald-400 text-emerald-400 shadow-[0_0_32px_rgba(16,185,129,0.45)] hover:bg-[#132923]'
                : isConnecting
                  ? 'bg-[#1F1A0F] border-amber-400 text-amber-400 shadow-[0_0_28px_rgba(245,158,11,0.35)]'
                  : 'bg-slate-50 dark:bg-[#151B27] border-slate-300 dark:border-[#2B364C] text-slate-700 dark:text-slate-200 hover:border-blue-500 hover:text-blue-500 hover:shadow-[0_0_24px_rgba(59,130,246,0.25)]'
            }`}
          >
            <Power className="w-9 h-9 stroke-[2.2]" />
            <span className="text-[11px] font-medium tracking-wide latin-display">
              {isConnected ? 'Disconnect' : isConnecting ? 'Connecting' : 'Connect'}
            </span>
          </button>
        </div>

        {/* Status Headline */}
        <div className="mt-4 space-y-1">
          <div
            className={`text-sm font-semibold ${
              isConnected
                ? 'text-emerald-600 dark:text-emerald-400'
                : isConnecting
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-slate-800 dark:text-slate-200'
            }`}
          >
            {isConnected
              ? `متصل · ${config.protocol}${chain.enabled && chain.selectedNode ? ' + Exit Chain' : ' · Wintun NIC'}`
              : isConnecting
                ? isMasque
                  ? `در حال اجرای Opener (${config.masque.opener}) و ایجاد آداپتور Wintun...`
                  : 'در حال بررسی هندشیک و یافتن سریع‌ترین سرور سالم...'
                : 'اتصال با یک کلیک (1-Click to Connect)'}
          </div>
          <div className="flex flex-wrap items-center justify-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono">
            <span>{config.endpoint}</span>
            <span aria-hidden="true">·</span>
            <span>{isConnected ? formatUptime(uptimeSecs) : '00:00'}</span>
            {isMasque && (
              <>
                <span aria-hidden="true">·</span>
                <span>Opener: {config.masque.opener}</span>
              </>
            )}
          </div>
        </div>
      </section>

      {/* Three Transparent IP Cards */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            آی‌پی ورودی (Entry / Inbound IP)
          </div>
          <div className="ltr font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
            {entryIp}
          </div>
          <div className="text-[11px] text-slate-400 dark:text-slate-500">
            سرور اولیه‌ی تونل ({config.protocol})
          </div>
        </div>

        <div className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            آی‌پی بدون Exit Node
          </div>
          <div className="ltr font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
            {withoutExitIp}
          </div>
          <div className="text-[11px] text-slate-400 dark:text-slate-500">
            خروجی مستقیم Wintun / WARP
          </div>
        </div>

        <div className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            آی‌پی خروجی (Exit / Outbound IP)
          </div>
          <div className="ltr font-mono text-sm font-semibold text-emerald-600 dark:text-emerald-400 truncate">
            {exitOutboundIp}
          </div>
          <div className="text-[11px] text-slate-400 dark:text-slate-500 truncate">
            {chain.enabled && chain.selectedNode
              ? `${chain.selectedNode.location || chain.selectedNode.protocol} · ${chain.selectedNode.name}`
              : 'بدون نود خروجی دوم'}
          </div>
        </div>
      </section>

      {/* Real-time Connection Stats */}
      <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg px-5 py-4">
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
          <div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">آپلود (TX)</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5 ltr">
              {formatBytes(txBytes)}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">دانلود (RX)</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5 ltr">
              {formatBytes(rxBytes)}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">زمان اتصال</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5 ltr">
              {formatUptime(uptimeSecs)}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">پکت Opener</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5 ltr">
              {openerCount}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">مسیر انتقال</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5 ltr">
              {isConnected
                ? chain.enabled && chain.selectedNode
                  ? `Wintun + :${boundPort}`
                  : 'Wintun NIC'
                : 'Idle'}
            </div>
          </div>
        </div>
      </section>

      {/* Protocol, PattN MASQUE H2/H3 Opener & Real WARP Key Controls */}
      <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-5 space-y-5">
        {/* Protocol Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              پروتکل هسته و متدهای PattN
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              انتخاب مستقیم بین WireGuard، AmneziaWG، MASQUE H2 و MASQUE H3
            </p>
          </div>
          <div className="inline-flex items-center p-1 bg-slate-100 dark:bg-[#0B0E14] rounded-md border border-slate-200 dark:border-[#1E2533]">
            {protocols.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => onChangeConfig({ ...config, protocol: p.id })}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap latin-display ${
                  config.protocol === p.id
                    ? 'bg-white dark:bg-[#1B2230] text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        {/* PattN Opener Controls for MASQUE H2 / H3 */}
        {isMasque && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5 pt-4 border-t border-slate-100 dark:border-[#1E2533]">
            <div>
              <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1.5">
                متد Opener (قابلیت PattN)
              </label>
              <select
                value={config.masque.opener}
                onChange={(e) =>
                  onChangeConfig({
                    ...config,
                    masque: { ...config.masque, opener: e.target.value as MasqueOpener },
                  })
                }
                className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-3 py-2 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
              >
                {MASQUE_OPENERS.map((op) => (
                  <option key={op.id} value={op.id}>
                    {op.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1.5">
                MASQUE SNI
              </label>
              <input
                type="text"
                value={config.masque.sni}
                onChange={(e) =>
                  onChangeConfig({
                    ...config,
                    masque: { ...config.masque, sni: e.target.value },
                  })
                }
                className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-3 py-2 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1.5">
                STUN Server (Opener)
              </label>
              <input
                type="text"
                value={config.masque.stunServer}
                onChange={(e) =>
                  onChangeConfig({
                    ...config,
                    masque: { ...config.masque, stunServer: e.target.value },
                  })
                }
                className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-3 py-2 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>
        )}

        {/* Real WARP Key Generation & Quick Exit Node Toggle */}
        <div className="flex flex-wrap items-center justify-between gap-4 pt-4 border-t border-slate-100 dark:border-[#1E2533]">
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleGenerateWarpKey}
              disabled={warpLoading}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50 transition-colors whitespace-nowrap"
            >
              {warpLoading ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <KeyRound className="w-3.5 h-3.5" />
              )}
              <span>
                {warpLoading
                  ? 'در حال ثبت کلید واقعی WARP...'
                  : config.privateKey
                    ? 'تولید مجدد کلید واقعی WARP (Regenerate)'
                    : 'ساخت کلید واقعی WARP'}
              </span>
            </button>

            <div className="text-xs font-mono text-slate-500 dark:text-slate-400 ltr">
              {config.privateKey
                ? `Key: ${config.privateKey.slice(0, 14)}...`
                : 'کلید ثبت نشده'}
              {config.warpLicense ? ` · ${config.warpLicense}` : ''}
            </div>
          </div>

          <div className="flex items-center gap-4 text-xs">
            <label className="inline-flex items-center gap-2 cursor-pointer select-none text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={chain.enabled}
                onChange={(e) => onChangeChain({ ...chain, enabled: e.target.checked })}
                className="w-4 h-4 accent-emerald-600 rounded"
              />
              <span>زنجیره Exit Node</span>
            </label>
            <button
              type="button"
              onClick={() => onJumpToTab('exit')}
              className="text-emerald-600 dark:text-emerald-400 hover:underline whitespace-nowrap"
            >
              انتخاب Exit
            </button>
            <button
              type="button"
              onClick={() => onJumpToTab('scan')}
              className="text-slate-600 dark:text-slate-300 hover:underline whitespace-nowrap"
            >
              اسکن Top 10
            </button>
          </div>
        </div>

        {warpNotice && (
          <div className="text-xs text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900/50 rounded-md px-3 py-2">
            {warpNotice}
          </div>
        )}
        {warpError && (
          <div className="text-xs text-rose-700 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-900/50 rounded-md px-3 py-2">
            {warpError}
          </div>
        )}
      </section>
    </div>
  );
}
