import React, { useCallback, useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2, FolderTree, RefreshCw } from 'lucide-react';
import type { RustProjectFile } from '../types';
import { buildZipBlob } from '../utils/zip';

export function RustCodePanel() {
  const [files, setFiles] = useState<RustProjectFile[]>([]);
  const [activePath, setActivePath] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);
  const [copiedFile, setCopiedFile] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const loadFiles = useCallback(async (): Promise<RustProjectFile[]> => {
    setLoading(true);
    try {
      const r = await fetch(`/api/rust-project?t=${Date.now()}`, { cache: 'no-store' });
      const data = await r.json();
      const list: RustProjectFile[] = data.files || [];
      setFiles(list);
      setActivePath((prev) =>
        prev && list.some((f) => f.path === prev) ? prev : list[0]?.path || '',
      );
      return list;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadFiles();
  }, [loadFiles]);

  const activeFile = files.find((f) => f.path === activePath) || files[0] || null;
  const totalLines = files.reduce((acc, f) => acc + f.lines, 0);

  const handleCopyFile = async () => {
    if (!activeFile) return;
    await navigator.clipboard.writeText(activeFile.content);
    setCopiedFile(true);
    setTimeout(() => setCopiedFile(false), 1800);
  };

  const handleDownloadZip = async () => {
    setDownloading(true);
    try {
      const latest = await loadFiles().catch(() => files);
      const source = latest.length ? latest : files;
      if (!source.length) return;
      const blob = buildZipBlob(source.map((f) => ({ path: f.path, content: f.content })));
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'vortex-rs-windows.zip';
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setDownloading(false);
    }
  };

  const buildCommand = 'cargo build --release --target x86_64-pc-windows-msvc';

  const handleCopyCmd = async () => {
    await navigator.clipboard.writeText(buildCommand);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 1800);
  };

  return (
    <div className="space-y-6">
      {/* Header + ZIP Export + Build Command */}
      <section className="bg-white dark:bg-[#12161F] border border-slate-200 dark:border-[#1E2533] rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              سورس‌کد کامل اپلیکیشن ویندوزی Rust (Vortex-RS)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              تمامی فایل‌های Cargo.toml، build.rs و ماژول‌های src بدون خلاصه‌سازی یا حذف کد — آماده کامپایل روی ویندوز
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadFiles()}
              disabled={loading || downloading}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-[#283142] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1A202D] disabled:opacity-50 transition-colors whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>به‌روزرسانی</span>
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadZip()}
              disabled={!files.length || downloading}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50 transition-colors whitespace-nowrap"
            >
              <Download className="w-4 h-4" />
              <span>
                {downloading
                  ? 'در حال آماده‌سازی ZIP...'
                  : 'دانلود پروژه کامل (vortex-rs-windows.zip)'}
              </span>
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-[#1E2533] rounded-md px-3.5 py-2.5">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span>دستور بیلد ویندوز:</span>
            <code className="ltr font-mono text-xs text-slate-900 dark:text-emerald-400">
              {buildCommand}
            </code>
          </div>
          <button
            type="button"
            onClick={handleCopyCmd}
            className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] rounded border border-slate-200 dark:border-[#283142] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#1A202D]"
          >
            {copiedCmd ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
            <span>{copiedCmd ? 'کپی شد' : 'کپی دستور'}</span>
          </button>
        </div>
      </section>

      {/* Explorer Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Directory Tree */}
        <aside className="lg:col-span-3 bg-white dark:bg-[#12161F] border border-slate-200 dark:border-[#1E2533] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 pb-2 border-b border-slate-100 dark:border-[#1E2533]">
            <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
              <FolderTree className="w-3.5 h-3.5" />
              <span>ساختار پوشه‌بندی ({files.length} فایل)</span>
            </span>
            <span className="tabular-nums">{totalLines} خط</span>
          </div>

          {loading ? (
            <div className="space-y-2 py-2">
              {[1, 2, 3, 4, 5].map((i) => (
                <div
                  key={i}
                  className="h-7 rounded bg-slate-100 dark:bg-[#19202E] animate-pulse"
                />
              ))}
            </div>
          ) : (
            <nav className="space-y-1 ltr">
              {files.map((file) => {
                const isSelected = activeFile?.path === file.path;
                const displayName = file.path.replace(/^(vortex-rs|wiresock-rs)\//, '');
                return (
                  <button
                    key={file.path}
                    type="button"
                    onClick={() => setActivePath(file.path)}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-md text-xs font-mono transition-colors text-left ${
                      isSelected
                        ? 'bg-emerald-50 dark:bg-emerald-950/35 text-emerald-700 dark:text-emerald-300 font-medium'
                        : 'text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-[#181E2B]'
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5 truncate">
                      <FileCode2 className="w-3.5 h-3.5 shrink-0 opacity-75" />
                      <span className="truncate">{displayName}</span>
                    </span>
                    <span className="text-[10px] text-slate-400 tabular-nums shrink-0">
                      {file.lines}L
                    </span>
                  </button>
                );
              })}
            </nav>
          )}
        </aside>

        {/* Source Viewer */}
        <div className="lg:col-span-9 bg-white dark:bg-[#12161F] border border-slate-200 dark:border-[#1E2533] rounded-lg overflow-hidden">
          {activeFile ? (
            <>
              <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-slate-200 dark:border-[#1E2533] bg-slate-50 dark:bg-[#0E121A]">
                <div className="flex items-center gap-2 text-xs font-mono text-slate-800 dark:text-slate-200 ltr">
                  <span>{activeFile.path}</span>
                  <span className="text-slate-400">·</span>
                  <span className="text-slate-500 tabular-nums">{activeFile.lines} lines</span>
                  <span className="text-slate-400">·</span>
                  <span className="text-slate-500 tabular-nums">
                    {(activeFile.bytes / 1024).toFixed(1)} KB
                  </span>
                </div>
                <button
                  type="button"
                  onClick={handleCopyFile}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs rounded border border-slate-200 dark:border-[#283142] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1A202D]"
                >
                  {copiedFile ? (
                    <Check className="w-3.5 h-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                  <span>{copiedFile ? 'کپی شد' : 'کپی فایل'}</span>
                </button>
              </div>
              <div className="max-h-[620px] overflow-auto bg-slate-50/70 dark:bg-[#0A0D13] p-4 ltr">
                <pre className="font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200">
                  {activeFile.content}
                </pre>
              </div>
            </>
          ) : (
            <div className="p-10 text-center text-xs text-slate-500">
              در حال بارگذاری فایل‌های سورس Rust...
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
