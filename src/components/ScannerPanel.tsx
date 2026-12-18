import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, ChevronDown, ChevronUp, Play, Power, Square, Zap } from 'lucide-react';
import type {
  AmneziaScanVersion,
  PrimaryProtocol,
  ScanMode,
  ScanResult,
  ScanTargetProtocol,
} from '../types';
import {
  CLOUDFLARE_MASQUE_SNIS,
  DEFAULT_SNI_HOSTS,
  DEFAULT_TLS_PORTS,
  DEFAULT_WARP_CIDRS,
  DEFAULT_WG_PORTS,
} from '../utils/wiresock';

interface ScannerPanelProps {
  onApplyAndConnect: (opts: {
    endpoint: string;
    sni?: string | null;
    protocol?: PrimaryProtocol;
    connectNow?: boolean;
  }) => void;
}

const STORAGE_KEY_SCAN_RESULTS = 'wiresock_rs_scan_results_v3';

const AMNEZIA_VERSIONS: Array<{ id: AmneziaScanVersion; label: string }> = [
  { id: 'all', label: 'همه (1/1.5/2/3.1)' },
  { id: '1', label: 'v1' },
  { id: '1.5', label: 'v1.5' },
  { id: '2', label: 'v2' },
  { id: '3.1', label: 'v3.1' },
];

export function ScannerPanel({ onApplyAndConnect }: ScannerPanelProps) {
  const [targetProto, setTargetProto] = useState<ScanTargetProtocol>('AmneziaWG');
  const [mode, setMode] = useState<ScanMode>('wg_endpoint');
  const [amneziaVersion, setAmneziaVersion] = useState<AmneziaScanVersion>('all');
  const [cidrText, setCidrText] = useState(DEFAULT_WARP_CIDRS.join('\n'));
  const [portText, setPortText] = useState('2408, 500, 1701, 4500, 854, 890, 939, 1074, 2371');
  const [sniText, setSniText] = useState(DEFAULT_SNI_HOSTS.join(', '));
  const [sniTargetIp, setSniTargetIp] = useState('');
  const [maxSamples, setMaxSamples] = useState(16);
  const [timeoutMs, setTimeoutMs] = useState(1500);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [scanning, setScanning] = useState(false);
  const abortRef = useRef<AbortController | null>(null);
  const scanSeqRef = useRef(0);
  const [results, setResults] = useState<ScanResult[]>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY_SCAN_RESULTS);
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });
  const [summary, setSummary] = useState<{ scanned: number; reachable: number } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [comboIp, setComboIp] = useState('');
  const [comboPort, setComboPort] = useState('');
  const [comboSni, setComboSni] = useState('');
  const [appliedTag, setAppliedTag] = useState<string | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_SCAN_RESULTS, JSON.stringify(results));
    } catch {
      // Ignore storage quota errors
    }
  }, [results]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const top10 = useMemo(() => {
    return results
      .filter((r) => r.reachable)
      .sort((a, b) => {
        const aUdp = a.udpOpen ? 0 : 1;
        const bUdp = b.udpOpen ? 0 : 1;
        if (aUdp !== bUdp) return aUdp - bUdp;
        if (a.lossPercent !== b.lossPercent) return a.lossPercent - b.lossPercent;
        if ((a.avgLatencyMs ?? 9999) !== (b.avgLatencyMs ?? 9999)) {
          return (a.avgLatencyMs ?? 9999) - (b.avgLatencyMs ?? 9999);
        }
        if ((a.jitterMs ?? 9999) !== (b.jitterMs ?? 9999)) {
          return (a.jitterMs ?? 9999) - (b.jitterMs ?? 9999);
        }
        return (b.healthScore ?? 0) - (a.healthScore ?? 0);
      })
      .slice(0, 10);
  }, [results]);

  const handleSelectMode = (nextMode: ScanMode) => {
    setMode(nextMode);
    if (nextMode === 'wg_endpoint') {
      setTargetProto('AmneziaWG');
      setPortText('2408, 500, 1701, 4500, 854, 890, 939, 1074, 2371');
    } else if (nextMode === 'sni_deep') {
      setTargetProto('Masque');
      setPortText('443');
    } else if (nextMode === 'tls_sni') {
      setTargetProto('Masque');
      setPortText(DEFAULT_TLS_PORTS.join(', '));
    }
  };

  const mapScanProtoToPrimary = (): PrimaryProtocol => {
    if (targetProto === 'AmneziaWG') return 'AmneziaWG';
    if (targetProto === 'Masque') return 'MasqueH3';
    return 'WireGuard';
  };

  const stopScan = () => {
    scanSeqRef.current += 1;
    abortRef.current?.abort();
    abortRef.current = null;
    setScanning(false);
  };

  const startScan = async (autoConnectBest: boolean) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const runId = ++scanSeqRef.current;

    setScanning(true);
    setErrorMsg(null);
    setAppliedTag(null);
    try {
      const cidrs = cidrText
        .split(/\r?\n|,/)
        .map((s) => s.trim())
        .filter(Boolean);
      const ports = portText
        .split(',')
        .map((s) => Number(s.trim()))
        .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
      const sniHosts = sniText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

      const resp = await fetch('/api/probe', {
        method: 'POST',
        signal: controller.signal,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          amneziaVersion,
          cidrs,
          ports,
          sniHosts,
          sniTargetIp: sniTargetIp.trim() || undefined,
          maxSamples,
          timeoutMs,
        }),
      });
      const data = await resp.json();
      if (scanSeqRef.current !== runId) return;
      if (!resp.ok) {
        throw new Error(data.error || 'خطا در اجرای اسکنر');
      }
      const list: ScanResult[] = data.results || [];
      setResults(list);
      setSummary({ scanned: data.scanned || 0, reachable: data.reachable || 0 });
      const best = list.find((r) => r.reachable);
      if (best) {
        setComboIp(best.ip);
        setComboPort(String(best.port));
        if (best.sni) setComboSni(best.sni);
        if (autoConnectBest) {
          onApplyAndConnect({
            endpoint: best.endpoint,
            sni: best.sni,
            protocol: mapScanProtoToPrimary(),
            connectNow: true,
          });
          setAppliedTag(best.endpoint);
        }
      }
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        return;
      }
      if (scanSeqRef.current === runId) {
        setErrorMsg(err instanceof Error ? err.message : 'خطا در اجرای اسکنر');
      }
    } finally {
      if (scanSeqRef.current === runId) {
        setScanning(false);
        abortRef.current = null;
      }
    }
  };

  const applyCustomCombination = () => {
    if (!comboIp.trim() || !comboPort.trim()) return;
    const ep = `${comboIp.trim()}:${comboPort.trim()}`;
    onApplyAndConnect({
      endpoint: ep,
      sni: comboSni.trim() || null,
      protocol: mapScanProtoToPrimary(),
      connectNow: true,
    });
    setAppliedTag(ep);
  };

  const simpleModes: Array<{ id: ScanMode; label: string }> = [
    { id: 'wg_endpoint', label: 'Amnezia / WARP' },
    { id: 'sni_deep', label: 'بهترین SNI' },
    { id: 'tls_sni', label: 'IP تمیز + SNI' },
  ];

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Simple 1-Click Scan Card */}
      <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              اسکن سریع و اتصال خودکار
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              بدون نیاز به تنظیمات دستی — سریع‌ترین سرور سالم را پیدا کرده و خودکار متصل می‌شود.
            </p>
          </div>

          <div className="inline-flex p-1 bg-slate-100 dark:bg-[#0B0E14] rounded-md border border-slate-200 dark:border-[#1E2533]">
            {simpleModes.map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => handleSelectMode(m.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
                  mode === m.id
                    ? 'bg-white dark:bg-[#1B2230] text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {m.label}
              </button>
            ))}
          </div>
        </div>

        {mode === 'wg_endpoint' && (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-slate-500 dark:text-slate-400">نسخه Amnezia:</span>
            <div className="inline-flex p-0.5 bg-slate-100 dark:bg-[#0B0E14] rounded-md border border-slate-200 dark:border-[#1E2533]">
              {AMNEZIA_VERSIONS.map((v) => (
                <button
                  key={v.id}
                  type="button"
                  onClick={() => setAmneziaVersion(v.id)}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors cursor-pointer ${
                    amneziaVersion === v.id
                      ? 'bg-white dark:bg-[#1B2230] text-slate-900 dark:text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {v.label}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Primary 1-Click Buttons */}
        <div className="flex flex-wrap items-center gap-3">
          {!scanning ? (
            <>
              <button
                type="button"
                onClick={() => void startScan(true)}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-lg bg-emerald-600 text-white hover:bg-emerald-500 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Zap className="w-4 h-4" />
                <span>اسکن سریع و اتصال خودکار (1-Click)</span>
              </button>

              <button
                type="button"
                onClick={() => void startScan(false)}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-[#2B364C] text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#171D2A] transition-colors cursor-pointer whitespace-nowrap"
              >
                <Play className="w-3.5 h-3.5" />
                <span>فقط اسکن</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={stopScan}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-lg bg-rose-600 text-white hover:bg-rose-500 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Square className="w-3.5 h-3.5" />
              <span>توقف اسکن</span>
            </button>
          )}

          {summary && (
            <span className="text-xs text-emerald-600 dark:text-emerald-400 font-mono">
              {summary.reachable} سرور سالم از {summary.scanned} تست
            </span>
          )}
        </div>

        {errorMsg && (
          <div className="text-xs text-rose-700 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-900/60 rounded-md px-3 py-2">
            {errorMsg}
          </div>
        )}

        {/* Collapsible Advanced Settings (Closed by default) */}
        <div className="border-t border-slate-100 dark:border-[#1E2533] pt-3">
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 cursor-pointer"
          >
            {showAdvanced ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            <span>تنظیمات پیشرفته (رنج CIDR، پورت‌ها، SNI، ترکیب دلخواه)</span>
          </button>

          {showAdvanced && (
            <div className="mt-4 space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setSniText(CLOUDFLARE_MASQUE_SNIS.join(', '))}
                  className="px-2.5 py-1 text-[11px] rounded border border-slate-200 dark:border-[#283142] text-slate-600 dark:text-slate-300"
                >
                  SNI کلادفلر
                </button>
                <button
                  type="button"
                  onClick={() => setSniText(DEFAULT_SNI_HOSTS.join(', '))}
                  className="px-2.5 py-1 text-[11px] rounded border border-slate-200 dark:border-[#283142] text-slate-600 dark:text-slate-300"
                >
                  همه SNIها
                </button>
                <button
                  type="button"
                  onClick={() => setPortText(DEFAULT_WG_PORTS.slice(0, 18).join(', '))}
                  className="px-2.5 py-1 text-[11px] rounded border border-slate-200 dark:border-[#283142] text-slate-600 dark:text-slate-300"
                >
                  پورت‌های WARP
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs text-slate-500 mb-1">CIDR / IP ها</label>
                  <textarea
                    value={cidrText}
                    onChange={(e) => setCidrText(e.target.value)}
                    rows={3}
                    className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md p-2.5 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="space-y-2.5">
                  <div>
                    <label className="block text-xs text-slate-500 mb-1">پورت‌ها</label>
                    <input
                      type="text"
                      value={portText}
                      onChange={(e) => setPortText(e.target.value)}
                      className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">IP هدف SNI</label>
                      <input
                        type="text"
                        value={sniTargetIp}
                        onChange={(e) => setSniTargetIp(e.target.value)}
                        placeholder="اختیاری"
                        className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-2 py-1.5 text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">تعداد نمونه</label>
                      <input
                        type="number"
                        min={4}
                        max={48}
                        value={maxSamples}
                        onChange={(e) => setMaxSamples(Number(e.target.value) || 16)}
                        className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-2 py-1.5 text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">تایم‌اوت (ms)</label>
                      <input
                        type="number"
                        min={400}
                        max={2600}
                        value={timeoutMs}
                        onChange={(e) => setTimeoutMs(Number(e.target.value) || 1500)}
                        className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-2 py-1.5 text-slate-900 dark:text-slate-100"
                      />
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-500 mb-1">لیست SNI</label>
                <input
                  type="text"
                  value={sniText}
                  onChange={(e) => setSniText(e.target.value)}
                  className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
                />
              </div>

              {/* Custom Combination Bar */}
              <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#1E2533] rounded-md p-3">
                <div className="md:col-span-3">
                  <label className="block text-[11px] text-slate-500 mb-1">IP</label>
                  <input
                    type="text"
                    value={comboIp}
                    onChange={(e) => setComboIp(e.target.value)}
                    placeholder="162.159.192.1"
                    className="w-full ltr font-mono text-xs bg-white dark:bg-[#12161F] border border-slate-200 dark:border-[#283142] rounded px-2 py-1.5 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="md:col-span-2">
                  <label className="block text-[11px] text-slate-500 mb-1">Port</label>
                  <input
                    type="text"
                    value={comboPort}
                    onChange={(e) => setComboPort(e.target.value)}
                    placeholder="2408"
                    className="w-full ltr font-mono text-xs bg-white dark:bg-[#12161F] border border-slate-200 dark:border-[#283142] rounded px-2 py-1.5 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="md:col-span-4">
                  <label className="block text-[11px] text-slate-500 mb-1">SNI</label>
                  <input
                    type="text"
                    value={comboSni}
                    onChange={(e) => setComboSni(e.target.value)}
                    placeholder="consumer-masque.cloudflareclient.com"
                    className="w-full ltr font-mono text-xs bg-white dark:bg-[#12161F] border border-slate-200 dark:border-[#283142] rounded px-2 py-1.5 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="md:col-span-3">
                  <button
                    type="button"
                    disabled={!comboIp.trim() || !comboPort.trim()}
                    onClick={applyCustomCombination}
                    className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-40 whitespace-nowrap"
                  >
                    <Power className="w-3.5 h-3.5" />
                    <span>اعمال و اتصال</span>
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Clean Top 10 Results */}
      <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-xl p-5 space-y-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          ۱۰ سرور برتر یافت‌شده
        </h3>

        {top10.length === 0 ? (
          <div className="text-center py-8 border border-dashed border-slate-200 dark:border-[#232B3A] rounded-md text-xs text-slate-500 dark:text-slate-400">
            {scanning
              ? 'در حال بررسی سرورهای سالم و محاسبه کمترین پینگ...'
              : 'برای پیدا کردن سریع‌ترین سرور، روی دکمه‌ی «اسکن سریع و اتصال خودکار» کلیک کنید.'}
          </div>
        ) : (
          <div className="overflow-x-auto border border-slate-200 dark:border-[#1E2533] rounded-md">
            <table className="w-full text-right border-collapse">
              <thead className="bg-slate-50 dark:bg-[#0E121A] border-b border-slate-200 dark:border-[#1E2533]">
                <tr className="text-[11px] text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-3 font-medium">رتبه</th>
                  <th className="py-2.5 px-3 font-medium">سرور (Endpoint)</th>
                  <th className="py-2.5 px-3 font-medium">پروتکل</th>
                  <th className="py-2.5 px-3 font-medium">SNI</th>
                  <th className="py-2.5 px-3 font-medium">پینگ / پایداری</th>
                  <th className="py-2.5 px-3 font-medium">کیفیت</th>
                  <th className="py-2.5 px-3 font-medium text-left">اتصال</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#1B2230] text-xs">
                {top10.map((row, idx) => {
                  const isApplied = appliedTag === row.endpoint;
                  const score = row.healthScore ?? 0;
                  return (
                    <tr
                      key={`${row.endpoint}-${row.sni ?? ''}-${idx}`}
                      className="hover:bg-slate-50 dark:hover:bg-[#171C27] transition-colors"
                    >
                      <td className="py-2.5 px-3 font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                        #{idx + 1}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-900 dark:text-slate-100 ltr text-right">
                        {row.endpoint}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-emerald-600 dark:text-emerald-400 ltr text-right">
                        {row.protocolTag || (row.udpOpen ? 'AWG/UDP' : row.tlsVersion || 'TCP')}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 dark:text-slate-400 ltr text-right">
                        {row.sni || '—'}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {row.avgLatencyMs} ms (±{row.jitterMs ?? 0}ms · {row.lossPercent}%)
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums font-semibold">
                        <span
                          className={
                            score >= 80
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : score >= 55
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-slate-500'
                          }
                        >
                          {score}/100
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-left whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => {
                            onApplyAndConnect({
                              endpoint: row.endpoint,
                              sni: row.sni,
                              protocol: mapScanProtoToPrimary(),
                              connectNow: true,
                            });
                            setAppliedTag(row.endpoint);
                          }}
                          className={`inline-flex items-center gap-1 px-3 py-1 text-[11px] font-medium rounded transition-colors cursor-pointer ${
                            isApplied
                              ? 'bg-emerald-600 text-white'
                              : 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90'
                          }`}
                        >
                          {isApplied && <Check className="w-3 h-3" />}
                          <span>اتصال</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
