import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileUp, FolderOpen, Plus, X } from 'lucide-react';
import type { SplitAppMode, WireSockConfig } from '../types';
import {
  parseWireSockConf,
  serializeWireSockConf,
  WINDOWS_APP_PRESETS,
  WINDOWS_FOLDER_PRESETS,
} from '../utils/wiresock';

interface SplitTunnelPanelProps {
  config: WireSockConfig;
  onChange: (next: WireSockConfig) => void;
}

export function SplitTunnelPanel({ config, onChange }: SplitTunnelPanelProps) {
  const [newApp, setNewApp] = useState('');
  const [newFolder, setNewFolder] = useState('');
  const [newIp, setNewIp] = useState('');
  const [newDomain, setNewDomain] = useState('');
  const [copied, setCopied] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const generatedConf = useMemo(() => serializeWireSockConf(config), [config]);

  const updateSplit = <K extends keyof WireSockConfig['split']>(
    key: K,
    value: WireSockConfig['split'][K],
  ) => {
    onChange({ ...config, split: { ...config.split, [key]: value } });
  };

  const activeAppKey = config.split.appMode === 'AllowedOnly' ? 'allowedApps' : 'disallowedApps';
  const activeFolderKey =
    config.split.appMode === 'AllowedOnly' ? 'allowedFolders' : 'disallowedFolders';

  const activeApps = config.split[activeAppKey];
  const activeFolders = config.split[activeFolderKey];

  const addApp = (val: string) => {
    const clean = val.trim();
    if (!clean) return;
    if (!activeApps.includes(clean)) {
      updateSplit(activeAppKey, [...activeApps, clean]);
    }
    setNewApp('');
  };

  const addFolder = (val: string) => {
    const clean = val.trim();
    if (!clean) return;
    if (!activeFolders.includes(clean)) {
      updateSplit(activeFolderKey, [...activeFolders, clean]);
    }
    setNewFolder('');
  };

  const addDisallowedIp = () => {
    const clean = newIp.trim();
    if (!clean) return;
    if (!config.split.disallowedIps.includes(clean)) {
      updateSplit('disallowedIps', [...config.split.disallowedIps, clean]);
    }
    setNewIp('');
  };

  const addDomain = (key: 'allowedDomains' | 'disallowedDomains') => {
    const clean = newDomain.trim().toLowerCase();
    if (!clean) return;
    if (!config.split[key].includes(clean)) {
      updateSplit(key, [...config.split[key], clean]);
    }
    setNewDomain('');
  };

  const handleImportConf = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const txt = String(reader.result || '');
      if (txt.trim()) {
        onChange(parseWireSockConf(txt));
        setNotice(`فایل ${file.name} اعمال شد.`);
        setTimeout(() => setNotice(null), 3000);
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleCopy = async () => {
    await navigator.clipboard.writeText(generatedConf);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = () => {
    const blob = new Blob([generatedConf], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${config.profileName.replace(/[^a-zA-Z0-9_-]/g, '_') || 'wiresock'}.conf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const appModes: Array<{ id: SplitAppMode; label: string }> = [
    { id: 'AllApps', label: 'همه برنامه‌ها' },
    { id: 'AllowedOnly', label: 'تونل کردن موارد انتخابی (Allowed)' },
    { id: 'DisallowedBypass', label: 'دور زدن موارد انتخابی (Bypass)' },
  ];

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
      <div className="xl:col-span-7 space-y-6">
        {/* Split Mode Selector */}
        <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                مدیریت مستقل Split Tunneling
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                انتخاب اپلیکیشن‌ها، تونل کردن پوشه‌ی دلخواه (Folder Tunneling)، آی‌پی‌ها و دامنه‌ها
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-[#283142] text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#1A202D] cursor-pointer whitespace-nowrap">
              <FileUp className="w-3.5 h-3.5" />
              <span>بارگذاری .conf</span>
              <input type="file" accept=".conf,.txt" onChange={handleImportConf} className="hidden" />
            </label>
          </div>

          {notice && (
            <div className="text-xs text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900/50 rounded-md px-3 py-2">
              {notice}
            </div>
          )}

          <div className="flex flex-wrap gap-1.5 p-1 bg-slate-100 dark:bg-[#0B0E14] rounded-md border border-slate-200 dark:border-[#1E2533]">
            {appModes.map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => updateSplit('appMode', m.id)}
                className={`flex-1 px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  config.split.appMode === m.id
                    ? 'bg-white dark:bg-[#1B2230] text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {m.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            <span>قوانین فعال Wintun:</span>
            <span>{activeApps.length} اپلیکیشن</span>
            <span aria-hidden="true">·</span>
            <span>{activeFolders.length} پوشه</span>
            <span aria-hidden="true">·</span>
            <span>{config.split.disallowedIps.length} رنج CIDR</span>
            <span aria-hidden="true">·</span>
            <span>{config.split.disallowedDomains.length + config.split.allowedDomains.length} دامنه</span>
          </div>
        </section>

        {/* Applications & Folder Tunneling */}
        {config.split.appMode !== 'AllApps' && (
          <>
            {/* Per-Application Section */}
            <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-5 space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  اپلیکیشن‌ها ({config.split.appMode === 'AllowedOnly' ? 'عبور از تونل' : 'دور زدن تونل'})
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  نام پروسه بدون .exe یا مسیر کامل فایل اجرایی ویندوز
                </p>
              </div>

              <div className="flex gap-2">
                <input
                  type="text"
                  value={newApp}
                  onChange={(e) => setNewApp(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && addApp(newApp)}
                  placeholder="مثلاً chrome یا Telegram یا C:\App\client.exe"
                  className="flex-1 text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-3 py-2 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
                />
                <button
                  type="button"
                  onClick={() => addApp(newApp)}
                  className="inline-flex items-center gap-1 px-3.5 py-2 text-xs font-medium rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 whitespace-nowrap"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>افزودن</span>
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="text-slate-500 ml-1">پیشنهادها:</span>
                {WINDOWS_APP_PRESETS.map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => addApp(p)}
                    className="px-2 py-1 font-mono text-[11px] rounded border border-slate-200 dark:border-[#263042] text-slate-600 dark:text-slate-300 hover:border-emerald-500 hover:text-emerald-600 dark:hover:text-emerald-400"
                  >
                    + {p}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap gap-2">
                {activeApps.length === 0 ? (
                  <span className="text-xs text-slate-500">هیچ اپلیکیشنی ثبت نشده است.</span>
                ) : (
                  activeApps.map((app) => (
                    <span
                      key={app}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono bg-slate-100 dark:bg-[#19202E] text-slate-800 dark:text-slate-200 rounded border border-slate-200 dark:border-[#2A3448]"
                    >
                      <span>{app}</span>
                      <button
                        type="button"
                        onClick={() =>
                          updateSplit(
                            activeAppKey,
                            activeApps.filter((x) => x !== app),
                          )
                        }
                        className="text-slate-400 hover:text-rose-500"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    </span>
                  ))
                )}
              </div>
            </section>

            {/* Folder Tunneling Section */}
            <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-5 space-y-4">
              <div className="flex items-center gap-2">
                <FolderOpen className="w-4 h-4 text-emerald-500" />
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    تونل کردن پوشه (Folder Tunneling)
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    تمام فایل‌های اجرایی (.exe) داخل پوشه‌ی انتخابی به‌صورت خودکار شامل قانون می‌شوند
                  </p>
                </div>
              </div>

              <div className="flex gap-2">
                <input
                  type="text"
                  value={newFolder}
                  onChange={(e) => setNewFolder(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && addFolder(newFolder)}
                  placeholder="C:\Games یا C:\Program Files\MyTools"
                  className="flex-1 ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-3 py-2 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
                />
                <button
                  type="button"
                  onClick={() => addFolder(newFolder)}
                  className="inline-flex items-center gap-1 px-3.5 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 whitespace-nowrap"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>افزودن پوشه</span>
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="text-slate-500 ml-1">مسیرهای متداول:</span>
                {WINDOWS_FOLDER_PRESETS.map((folder) => (
                  <button
                    key={folder}
                    type="button"
                    onClick={() => addFolder(folder)}
                    className="ltr px-2 py-1 font-mono text-[11px] rounded border border-slate-200 dark:border-[#263042] text-slate-600 dark:text-slate-300 hover:border-emerald-500 hover:text-emerald-600 dark:hover:text-emerald-400"
                  >
                    + {folder}
                  </button>
                ))}
              </div>

              <div className="space-y-1.5">
                {activeFolders.length === 0 ? (
                  <span className="text-xs text-slate-500">هیچ پوشه‌ای انتخاب نشده است.</span>
                ) : (
                  activeFolders.map((folder) => (
                    <div
                      key={folder}
                      className="flex items-center justify-between gap-3 px-3 py-2 bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#1E2533] rounded-md"
                    >
                      <span className="ltr font-mono text-xs text-slate-800 dark:text-slate-200 truncate">
                        {folder}
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          updateSplit(
                            activeFolderKey,
                            activeFolders.filter((x) => x !== folder),
                          )
                        }
                        className="text-xs text-slate-400 hover:text-rose-500 shrink-0"
                      >
                        حذف
                      </button>
                    </div>
                  ))
                )}
              </div>
            </section>
          </>
        )}

        {/* CIDR & Domain Rules */}
        <section className="bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-5 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2.5">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              آی‌پی‌های مستثنی (DisallowedIPs)
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                value={newIp}
                onChange={(e) => setNewIp(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && addDisallowedIp()}
                placeholder="192.168.1.0/24"
                className="flex-1 ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
              />
              <button
                type="button"
                onClick={addDisallowedIp}
                className="px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-[#283142] hover:bg-slate-50 dark:hover:bg-[#1A202D]"
              >
                افزودن
              </button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {config.split.disallowedIps.map((cidr) => (
                <span
                  key={cidr}
                  className="inline-flex items-center gap-1 px-2 py-0.5 ltr font-mono text-[11px] bg-slate-100 dark:bg-[#19202E] text-slate-700 dark:text-slate-300 rounded border border-slate-200 dark:border-[#2A3448]"
                >
                  {cidr}
                  <button
                    type="button"
                    onClick={() =>
                      updateSplit(
                        'disallowedIps',
                        config.split.disallowedIps.filter((x) => x !== cidr),
                      )
                    }
                    className="text-slate-400 hover:text-rose-500"
                  >
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))}
            </div>
          </div>

          <div className="space-y-2.5">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              قوانین دامنه (Allowed / Disallowed Domains)
            </label>
            <div className="flex gap-1.5">
              <input
                type="text"
                value={newDomain}
                onChange={(e) => setNewDomain(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && addDomain('disallowedDomains')}
                placeholder="ir یا example.com"
                className="flex-1 ltr font-mono text-xs bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#283142] rounded-md px-2.5 py-1.5 text-slate-900 dark:text-slate-100"
              />
              <button
                type="button"
                onClick={() => addDomain('disallowedDomains')}
                className="px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-[#283142] hover:bg-slate-50 dark:hover:bg-[#1A202D]"
              >
                بای‌پس
              </button>
              <button
                type="button"
                onClick={() => addDomain('allowedDomains')}
                className="px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-[#283142] hover:bg-slate-50 dark:hover:bg-[#1A202D]"
              >
                تونل
              </button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {config.split.disallowedDomains.map((d) => (
                <span
                  key={`dis-${d}`}
                  className="inline-flex items-center gap-1 px-2 py-0.5 ltr font-mono text-[11px] bg-slate-100 dark:bg-[#19202E] text-slate-700 dark:text-slate-300 rounded border border-slate-200 dark:border-[#2A3448]"
                >
                  {d}
                  <button
                    type="button"
                    onClick={() =>
                      updateSplit(
                        'disallowedDomains',
                        config.split.disallowedDomains.filter((x) => x !== d),
                      )
                    }
                    className="text-slate-400 hover:text-rose-500"
                  >
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))}
              {config.split.allowedDomains.map((d) => (
                <span
                  key={`allow-${d}`}
                  className="inline-flex items-center gap-1 px-2 py-0.5 ltr font-mono text-[11px] bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300 rounded border border-emerald-200 dark:border-emerald-900/60"
                >
                  {d}
                  <button
                    type="button"
                    onClick={() =>
                      updateSplit(
                        'allowedDomains',
                        config.split.allowedDomains.filter((x) => x !== d),
                      )
                    }
                    className="text-emerald-500 hover:text-rose-500"
                  >
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))}
            </div>
          </div>
        </section>
      </div>

      {/* WireSock .conf Live Output */}
      <aside className="xl:col-span-5 bg-white dark:bg-[#11151E] border border-slate-200 dark:border-[#1E2533] rounded-lg p-5 space-y-4 xl:sticky xl:top-6">
        <div className="flex items-center justify-between gap-2 border-b border-slate-100 dark:border-[#1E2533] pb-3.5">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              خروجی WireSock (.conf)
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              شامل قوانین اپلیکیشن، پوشه‌ها و Opener
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-[#283142] text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#1A202D]"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'کپی شد' : 'کپی'}</span>
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500"
            >
              <Download className="w-3.5 h-3.5" />
              <span>دانلود</span>
            </button>
          </div>
        </div>
        <pre className="ltr font-mono text-xs leading-relaxed bg-slate-50 dark:bg-[#0A0D13] border border-slate-200 dark:border-[#1E2533] rounded-md p-4 overflow-x-auto text-slate-800 dark:text-slate-200 min-h-[340px]">
          {generatedConf}
        </pre>
      </aside>
    </div>
  );
}
