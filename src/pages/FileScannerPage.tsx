import { useState, type DragEvent, type FormEvent } from 'react';
import { Check, Copy, Download, FileSearch, Upload } from 'lucide-react';
import { SeverityText, VerdictText, formatBytes } from '../components/SeverityText';
import { apiFetch, downloadProtectedFile } from '../lib/api';
import type { ClassificationMeta } from '../lib/types';

interface FileScanResult {
  scanId: number;
  filename: string;
  extension: string;
  detectedType: string;
  fileSize: number;
  sha256Hash: string;
  entropy: number;
  verdict: 'Safe' | 'Suspicious' | 'High Risk';
  riskScore: number;
  indicators: string[];
  metadata: Record<string, string | number>;
  explanation: string;
  analyzedAt: string;
  classification: ClassificationMeta;
}

export function FileScannerPage({ onScanComplete }: { onScanComplete: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<FileScanResult | null>(null);
  const [copied, setCopied] = useState(false);

  function handleDrop(e: DragEvent<HTMLLabelElement>) {
    e.preventDefault();
    setDragging(false);
    const f = e.dataTransfer.files?.[0];
    if (f) setFile(f);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!file) {
      setError('Select a file to inspect.');
      return;
    }
    setError('');
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append('file', file);
      const data = await apiFetch<FileScanResult>('/api/scan/file', { method: 'POST', body: fd });
      setResult(data);
      onScanComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'File analysis failed.');
    } finally {
      setLoading(false);
    }
  }

  function copyHash() {
    if (!result) return;
    navigator.clipboard?.writeText(result.sha256Hash).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-white">Suspicious File Analyzer</h1>
        <p className="text-sm text-slate-400 mt-1">
          Memory-only static inspection: magic byte type identification, SHA-256 hashing, entropy scoring, double-extension checks, and risky string analysis. Uploaded files are never executed.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="glass-panel rounded-xl p-6 space-y-4">
        <label
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          className={`block border border-dashed rounded-xl p-10 text-center cursor-pointer transition-colors ${
            dragging
              ? 'border-[#22D3EE] bg-[#22D3EE]/10'
              : 'border-[#2D4573] hover:border-[#22D3EE] bg-[#060D1F]/60'
          }`}
        >
          <Upload className="h-8 w-8 text-[#22D3EE] mx-auto mb-2.5" />
          <div className="text-sm font-medium text-white">
            {file ? `${file.name} (${formatBytes(file.size)})` : 'Drag & drop any file here, or click to browse'}
          </div>
          <div className="text-xs text-slate-400 mt-1">Maximum file size: 10 MB · Treated as untrusted binary input</div>
          <input
            type="file"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="hidden"
          />
        </label>

        {error && (
          <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-3.5 py-2.5 text-xs text-red-300">
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !file}
          className="inline-flex items-center gap-2 px-6 py-2.5 rounded-lg bg-[#2563EB] hover:bg-[#3B82F6] disabled:opacity-50 text-white text-sm font-semibold transition-colors"
        >
          <FileSearch className="h-4 w-4" />
          {loading ? 'Inspecting File...' : 'Run Static Analysis'}
        </button>
      </form>

      {result && (
        <div className="glass-panel rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1E3156]/60 pb-4">
            <div>
              <div className="text-xs text-slate-400 flex flex-wrap items-center gap-2">
                <span className="font-mono">{result.classification.reportId}</span>
                <span aria-hidden="true">·</span>
                <SeverityText severity={result.classification.severity} />
              </div>
              <h2 className="mt-1 font-display text-xl font-bold"><VerdictText verdict={result.verdict} /></h2>
              <p className="font-mono text-xs text-slate-300 mt-0.5">{result.filename}</p>
            </div>
            <button
              onClick={() => downloadProtectedFile(`/api/reports/scan/${result.classification.reportId}`, `${result.classification.reportId}.pdf`)}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#060D1F] border border-[#1E3156] hover:border-[#22D3EE] text-xs font-medium text-white whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5 text-[#22D3EE]" />
              Download PDF
            </button>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div>
              <div className="text-xs text-slate-400">Risk Score</div>
              <div className="font-mono text-2xl font-bold text-white tabular-nums mt-0.5">{result.riskScore} / 100</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Detected Type</div>
              <div className="text-sm font-semibold text-[#22D3EE] mt-1">{result.detectedType}</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">File Size</div>
              <div className="font-mono text-sm font-semibold text-white tabular-nums mt-1">{formatBytes(result.fileSize)}</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Shannon Entropy</div>
              <div className="font-mono text-sm font-semibold text-white tabular-nums mt-1">{result.entropy} bits/byte</div>
            </div>
          </div>

          <div className="bg-[#060D1F] border border-[#1E3156] rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-[11px] text-slate-400">SHA-256 Digest</div>
              <div className="font-mono text-xs text-slate-200 break-all mt-0.5">{result.sha256Hash}</div>
            </div>
            <button
              type="button"
              onClick={copyHash}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#142342] text-xs text-slate-200 hover:text-white whitespace-nowrap"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>

          <div>
            <h3 className="text-sm font-semibold text-white mb-2">Static Indicators ({result.indicators.length})</h3>
            {result.indicators.length === 0 ? (
              <p className="text-xs text-emerald-300">No suspicious file characteristics detected.</p>
            ) : (
              <ul className="space-y-1.5 text-xs text-slate-300 list-disc list-inside">
                {result.indicators.map((ind, i) => (
                  <li key={i}>{ind}</li>
                ))}
              </ul>
            )}
          </div>

          <div className="border-t border-[#1E3156]/60 pt-4 space-y-1.5">
            <p className="text-xs text-slate-300 leading-relaxed">{result.explanation}</p>
            <p className="text-xs text-[#22D3EE] leading-relaxed">Recommended Action: {result.classification.recommendedAction}</p>
          </div>
        </div>
      )}
    </div>
  );
}
