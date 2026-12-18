import React, { useMemo, useState } from 'react';
import { Activity, ArrowLeft, Check, RefreshCw, Search, Zap } from 'lucide-react';
import type { ChainConfig, ExitNode, ExitPingMode, WireSockConfig } from '../types';
import { PUBLIC_PATTERNIHA_SUB_URL } from '../utils/wiresock';

interface ExitChainPanelProps {
  primaryConfig: WireSockConfig;
  chain: ChainConfig;
  publicNodes: ExitNode[];
  privateNodes: ExitNode[];
  onChangeChain: (next: ChainConfig) => void;
  onPublicNodesChange: (nodes: ExitNode[]) => void;
  onPrivateNodesChange: (nodes: ExitNode[]) => void;
}

export function ExitChainPanel({
  primaryConfig,
  chain,
  publicNodes,
  privateNodes,
  onChangeChain,
  onPublicNodesChange,
  onPrivateNodesChange,
}: ExitChainPanelProps) {
  const [loadingPublic, setLoadingPublic] = useState(false);
  const [loadingPrivate, setLoadingPrivate] = useState(false);
  const [batchMode, setBatchMode] = useState<ExitPingMode | null>(null);
  const [batchSummary, setBatchSummary] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [protoFilter, setProtoFilter] = useState('ALL');
  const [pingingIds, setPingingIds] = useState<Record<string, boolean>>({});

  const activeList = chain.activeSource === 'public' ? publicNodes : privateNodes;
  const setActiveList = chain.activeSource === 'public' ? onPublicNodesChange : onPrivateNodesChange;

  const fetchPublicPatterniha = async () => {
    setLoadingPublic(true);
    setErrorMsg(null);
    setBatchSummary(null);
    try {
      const resp = await fetch('/api/public-sub');
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'خطا در دریافت لیست عمومی Patterniha-F');
      }
      onPublicNodesChange(data.nodes || []);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'خطا در دریافت سابسکریپشن عمومی');
    } finally {
      setLoadingPublic(false);
    }
  };

  const loadPrivateNodes = async () => {
    if (!chain.privateInput.trim()) return;
    setLoadingPrivate(true);
    setErrorMsg(null);
    setBatchSummary(null);
    try {
      const resp = await fetch('/api/parse-private', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ input: chain.privateInput }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'خطا در تجزیه کانفیگ اختصاصی');
      }
      const parsed: ExitNode[] = data.nodes || [];
      onPrivateNodesChange(parsed);
      if (parsed.length === 1) {
        onChangeChain({ ...chain, selectedNode: parsed[0], enabled: true });
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'خطا در پردازش ورودی اختصاصی');
    } finally {
      setLoadingPrivate(false);
    }
  };

  const pingNode = async (node: ExitNode, isPublic: boolean) => {
    setPingingIds((prev) => ({ ...prev, [node.id]: true }));
    try {
      const resp = await fetch('/api/ping-node', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: node.host, port: node.port }),
      });
      const data = await resp.json();
      const latencyMs = typeof data.latencyMs === 'number' ? data.latencyMs : -1;
      const updater = (list: ExitNode[]) =>
        list.map((item) =>
          item.id === node.id
            ? {
                ...item,
                latencyMs,
                resolvedIp: data.resolvedIp ?? item.resolvedIp ?? null,
                location: data.location ?? item.location ?? null,
                countryCode: data.countryCode ?? item.countryCode ?? null,
              }
            : item,
        );
      if (isPublic) onPublicNodesChange(updater(publicNodes));
      else onPrivateNodesChange(updater(privateNodes));
    } finally {
      setPingingIds((prev) => ({ ...prev, [node.id]: false }));
    }
  };

  const runBatchPing = async (mode: ExitPingMode) => {
    if (!activeList.length) return;
    setBatchMode(mode);
    setErrorMsg(null);
    setBatchSummary(null);
    try {
      const slice = activeList.slice(0, 60);
      const resp = await fetch('/api/batch-ping-nodes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          warpEndpoint: primaryConfig.endpoint,
          nodes: slice.map((n) => ({ id: n.id, host: n.host, port: n.port })),
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'خطا در پینگ دسته‌جمعی');
      }

      const byId = new Map<
        string,
        {
          reachable: boolean;
          latencyMs: number | null;
          resolvedIp: string | null;
          location: string | null;
          countryCode: string | null;
        }
      >();
      for (const r of data.results || []) {
        byId.set(r.id, r);
      }

      const updated = activeList.map((n) => {
        const hit = byId.get(n.id);
        if (!hit) return n;
        const val = hit.reachable && typeof hit.latencyMs === 'number' ? hit.latencyMs : -1;
        return {
          ...n,
          latencyMs: mode === 'direct' ? val : n.latencyMs,
          warpLatencyMs: mode === 'warp' ? val : n.warpLatencyMs ?? null,
          resolvedIp: hit.resolvedIp ?? n.resolvedIp ?? null,
          location: hit.location ?? n.location ?? null,
          countryCode: hit.countryCode ?? n.countryCode ?? null,
        };
      });

      // Sort fastest reachable first for the tested mode
      updated.sort((a, b) => {
        const av = mode === 'direct' ? a.latencyMs : a.warpLatencyMs ?? null;
        const bv = mode === 'direct' ? b.latencyMs : b.warpLatencyMs ?? null;
        const aOk = typeof av === 'number' && av > 0;
        const bOk = typeof bv === 'number' && bv > 0;
        if (aOk !== bOk) return aOk ? -1 : 1;
        if (aOk && bOk) return (av as number) - (bv as number);
        return 0;
      });

      setActiveList(updated);
      setBatchSummary(
        `${mode === 'direct' ? 'تست مستقیم (بدون WARP)' : 'تست با WARP'} کامل شد · ${data.reachable} از ${data.tested} نود پاسخ‌گو (مرتب‌شده بر اساس کمترین پینگ)`,
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'خطا در اجرای پینگ دسته‌جمعی');
    } finally {
      setBatchMode(null);
    }
  };

  const protocols = useMemo(() => {
    const set = new Set<string>();
    activeList.forEach((n) => set.add(n.protocol));
    return ['ALL', ...Array.from(set)];
  }, [activeList]);

  const filteredList = useMemo(() => {
    const q = search.trim().toLowerCase();
    return activeList.filter((n) => {
      if (protoFilter !== 'ALL' && n.protocol !== protoFilter) return false;
      if (!q) return true;
      return (
        n.name.toLowerCase().includes(q) ||
        n.host.toLowerCase().includes(q) ||
        (n.resolvedIp || '').toLowerCase().includes(q) ||
        (n.location || '').toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q)
      );
    });
  }, [activeList, search, protoFilter]);

  return (
    <div className="space-y-6">
      {/* Chain Topology & Real Exit Control */}
      <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 dark:border-[#1E2533] pb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              زنجیره‌سازی واقعی Exit Node (Chaining)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              عبور ترافیک نهایی سیستم از پروتکل واقعی Exit Node (VLESS / Trojan / SOCKS5 / HTTP) پس از تونل Wintun
            </p>
          </div>

          <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={chain.enabled}
              onChange={(e) => onChangeChain({ ...chain, enabled: e.target.checked })}
              className="w-4 h-4 accent-emerald-600 rounded"
            />
            <span>فعال‌سازی زنجیره‌سازی (Chain Exit Node)</span>
          </label>
        </div>

        {/* Multi-Hop Path Summary */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-center bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#1E2533] rounded-md p-4">
          <div className="space-y-1">
            <div className="text-[11px] text-slate-500 dark:text-slate-400">۱. تونل ورودی (Wintun NIC)</div>
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 latin-display">
              {primaryConfig.protocol}
            </div>
            <div className="font-mono text-xs text-slate-500 dark:text-slate-400 truncate ltr">
              {primaryConfig.endpoint}
            </div>
          </div>

          <div className="flex flex-col items-center justify-center gap-1 py-2 md:py-0 border-y md:border-y-0 md:border-x border-slate-200 dark:border-[#1E2533] px-3">
            <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
              <span>Wintun + System Proxy Chain</span>
              <ArrowLeft className="w-3.5 h-3.5 text-emerald-500" />
            </div>
            <div className="font-mono text-[11px] text-slate-500 tabular-nums">
              127.0.0.1:{chain.localSocksPort || 'Auto'}
            </div>
          </div>

          <div className="space-y-1">
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              ۲. آی‌پی خروجی نهایی (Exit Node)
            </div>
            {chain.enabled && chain.selectedNode ? (
              <>
                <div className="text-sm font-semibold text-emerald-600 dark:text-emerald-400 truncate">
                  {chain.selectedNode.name}
                </div>
                <div className="font-mono text-xs text-slate-500 dark:text-slate-400 truncate ltr">
                  {chain.selectedNode.resolvedIp || chain.selectedNode.host}
                  {chain.selectedNode.location ? ` · ${chain.selectedNode.location}` : ''}
                </div>
              </>
            ) : (
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {chain.enabled
                  ? 'یک نود از لیست پایین انتخاب کنید'
                  : 'زنجیره خاموش (خروج مستقیم از تونل اصلی)'}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Exit Node List + Dual-Mode Batch Ping (No WARP vs With WARP) */}
      <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 dark:border-[#1E2533] pb-4">
          <div className="inline-flex p-1 bg-slate-100 dark:bg-[#0B0E14] rounded-md border border-slate-200 dark:border-[#1E2533]">
            <button
              type="button"
              onClick={() => {
                onChangeChain({ ...chain, activeSource: 'private' });
                setProtoFilter('ALL');
              }}
              className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                chain.activeSource === 'private'
                  ? 'bg-white dark:bg-[#1B2230] text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              الف) اختصاصی (Private Config / Sub)
            </button>
            <button
              type="button"
              onClick={() => {
                onChangeChain({ ...chain, activeSource: 'public' });
                setProtoFilter('ALL');
              }}
              className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                chain.activeSource === 'public'
                  ? 'bg-white dark:bg-[#1B2230] text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              ب) عمومی (Patterniha-F)
            </button>
          </div>

          {/* Dual-Mode Batch Ping Buttons */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!activeList.length || batchMode !== null}
              onClick={() => runBatchPing('direct')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-[#283142] text-slate-700 dark:text-slate-200 hover:border-emerald-500 hover:text-emerald-600 dark:hover:text-emerald-400 disabled:opacity-40 whitespace-nowrap"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>{batchMode === 'direct' ? 'در حال پینگ مستقیم...' : 'پینگ دسته‌جمعی (بدون WARP)'}</span>
            </button>
            <button
              type="button"
              disabled={!activeList.length || batchMode !== null}
              onClick={() => runBatchPing('warp')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-40 whitespace-nowrap"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>{batchMode === 'warp' ? 'در حال پینگ با WARP...' : 'پینگ دسته‌جمعی (با WARP)'}</span>
            </button>
          </div>
        </div>

        {errorMsg && (
          <div className="text-xs text-rose-700 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-900/60 rounded-md px-3 py-2">
            {errorMsg}
          </div>
        )}
        {batchSummary && (
          <div className="text-xs text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900/50 rounded-md px-3 py-2">
            {batchSummary}
          </div>
        )}

        {chain.activeSource === 'private' ? (
          <div className="space-y-3">
            <textarea
              value={chain.privateInput}
              onChange={(e) => onChangeChain({ ...chain, privateInput: e.target.value })}
              rows={3}
              placeholder="vless://... یا trojan://... یا socks5://... یا لینک https://..."
              className="w-full ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md p-3 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
            />
            <button
              type="button"
              onClick={loadPrivateNodes}
              disabled={loadingPrivate || !chain.privateInput.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingPrivate ? 'animate-spin' : ''}`} />
              <span>{loadingPrivate ? 'در حال دریافت...' : 'بارگذاری کانفیگ / ساب اختصاصی'}</span>
            </button>
          </div>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#1E2533] rounded-md p-3.5">
            <div className="space-y-0.5 min-w-0">
              <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                منبع عمومی Patterniha-F ({publicNodes.length} نود)
              </div>
              <div className="ltr font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {PUBLIC_PATTERNIHA_SUB_URL}
              </div>
            </div>
            <button
              type="button"
              onClick={fetchPublicPatterniha}
              disabled={loadingPublic}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingPublic ? 'animate-spin' : ''}`} />
              <span>{loadingPublic ? 'در حال دریافت...' : 'دریافت لیست عمومی'}</span>
            </button>
          </div>
        )}

        {/* Search & Protocol Filter */}
        {activeList.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute right-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="جستجو بر اساس نام، کشور، موقعیت یا آی‌پی..."
                className="w-full pr-9 pl-3 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-[#0B0E14] rounded-md border border-slate-200 dark:border-[#1E2533]">
              {protocols.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => setProtoFilter(p)}
                  className={`px-2.5 py-1 text-[11px] font-mono rounded transition-colors ${
                    protoFilter === p
                      ? 'bg-white dark:bg-[#1B2230] text-slate-900 dark:text-white'
                      : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  {p}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Nodes Table with Real IP, Location, Direct Ping & WARP Ping */}
        {filteredList.length === 0 ? (
          <div className="text-center py-10 border border-dashed border-slate-200 dark:border-[#232B3A] rounded-md space-y-1.5">
            <p className="text-sm text-slate-600 dark:text-slate-300">
              {chain.activeSource === 'public'
                ? 'لیست نودهای عمومی هنوز بارگذاری نشده است.'
                : 'هنوز کانفیگ یا سابسکریپشن اختصاصی وارد نشده است.'}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              پس از دریافت لیست، می‌توانید با «پینگ دسته‌جمعی (بدون WARP / با WARP)» آی‌پی واقعی، موقعیت و بهترین پینگ را ببینید.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto border border-slate-200 dark:border-[#1E2533] rounded-md max-h-[430px] overflow-y-auto">
            <table className="w-full text-right border-collapse">
              <thead className="bg-slate-50 dark:bg-[#0E121A] sticky top-0 z-10 border-b border-slate-200 dark:border-[#1E2533]">
                <tr className="text-[11px] text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-3 font-medium">پروتکل</th>
                  <th className="py-2.5 px-3 font-medium">نام نود</th>
                  <th className="py-2.5 px-3 font-medium">آی‌پی واقعی (IP)</th>
                  <th className="py-2.5 px-3 font-medium">موقعیت (Location)</th>
                  <th className="py-2.5 px-3 font-medium">پینگ بدون WARP</th>
                  <th className="py-2.5 px-3 font-medium">پینگ با WARP</th>
                  <th className="py-2.5 px-3 font-medium text-left">عملیات</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#1B2230] text-xs">
                {filteredList.slice(0, 120).map((node) => {
                  const isSelected = chain.selectedNode?.id === node.id;
                  const isPinging = Boolean(pingingIds[node.id]);
                  return (
                    <tr
                      key={node.id}
                      className={`transition-colors ${
                        isSelected
                          ? 'bg-emerald-50/70 dark:bg-emerald-950/25'
                          : 'hover:bg-slate-50 dark:hover:bg-[#171C27]'
                      }`}
                    >
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                        {node.protocol}
                      </td>
                      <td className="py-2.5 px-3 font-medium text-slate-900 dark:text-slate-100 max-w-[200px] truncate">
                        {node.name}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-700 dark:text-slate-300 ltr text-right">
                        {node.resolvedIp || node.host}
                      </td>
                      <td className="py-2.5 px-3 text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {node.location || '—'}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] tabular-nums">
                        {node.latencyMs === null ? (
                          <span className="text-slate-400">—</span>
                        ) : node.latencyMs < 0 ? (
                          <span className="text-rose-500">خطا</span>
                        ) : (
                          <span className="text-emerald-600 dark:text-emerald-400">
                            {node.latencyMs} ms
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] tabular-nums">
                        {node.warpLatencyMs === undefined || node.warpLatencyMs === null ? (
                          <span className="text-slate-400">—</span>
                        ) : node.warpLatencyMs < 0 ? (
                          <span className="text-rose-500">خطا</span>
                        ) : (
                          <span className="text-blue-600 dark:text-blue-400">
                            {node.warpLatencyMs} ms
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-left whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => pingNode(node, chain.activeSource === 'public')}
                            disabled={isPinging}
                            className="inline-flex items-center gap-1 px-2 py-1 text-[11px] rounded border border-slate-200 dark:border-[#283142] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#1E2636]"
                          >
                            <Activity className="w-3 h-3" />
                            <span>{isPinging ? '...' : 'تست'}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              onChangeChain({ ...chain, selectedNode: node, enabled: true })
                            }
                            className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded transition-colors ${
                              isSelected
                                ? 'bg-emerald-600 text-white'
                                : 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90'
                            }`}
                          >
                            {isSelected && <Check className="w-3 h-3" />}
                            <span>{isSelected ? 'فعال' : 'انتخاب Exit'}</span>
                          </button>
                        </div>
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
