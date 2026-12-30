import { useState, type FormEvent } from 'react';
import { Download, Globe, ShieldAlert, ShieldCheck } from 'lucide-react';
import { SeverityText, VerdictText } from '../components/SeverityText';
import { apiFetch, downloadProtectedFile } from '../lib/api';
import type { ClassificationMeta } from '../lib/types';

interface UrlScanResult {
  scanId: number;
  url: string;
  verdict: 'Safe' | 'Suspicious' | 'Phishing';
  riskScore: number;
  confidence: number;
  modelScore: number;
  indicators: string[];
  features: Record<string, number>;
  explanation: string;
  analyzedAt: string;
  classification: ClassificationMeta;
}

const SAMPLE_URLS = [
  'https://www.nist.gov/cyberframework',
  'http://secure-login.paypal.account-verify.xyz/update/billing',
  'http://185.220.101.14/banking/confirm-identity?token=893123',
  'http://www.bankofamerica.com@evil-phish-site.ru/login',
];

export function UrlScannerPage({ onScanComplete }: { onScanComplete: () => void }) {
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<UrlScanResult | null>(null);

  async function runScan(e?: FormEvent) {
    if (e) e.preventDefault();
    if (!urlInput.trim()) return;
    setError('');
    setLoading(true);
    try {
      const data = await apiFetch<UrlScanResult>('/api/scan/url', {
        method: 'POST',
        body: JSON.stringify({ url: urlInput.trim() }),
      });
      setResult(data);
      onScanComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-white">Phishing URL Scanner</h1>
        <p className="text-sm text-slate-400 mt-1">
          Safe static lexical analysis and Random Forest classification. Suspicious URLs are never visited or fetched.
        </p>
      </div>

      <form onSubmit={runScan} className="glass-panel rounded-xl p-6 space-y-4">
        <label htmlFor="url-input" className="block text-xs font-medium text-slate-300">
          Target Website URL
        </label>
        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Globe className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <input
              id="url-input"
              type="text"
              required
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com/login"
              className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] pl-10 pr-4 py-2.5 text-sm font-mono text-white placeholder-slate-500 focus:outline-none focus:border-[#22D3EE]"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-6 py-2.5 rounded-lg bg-[#2563EB] hover:bg-[#3B82F6] disabled:opacity-60 text-white text-sm font-semibold transition-colors whitespace-nowrap"
          >
            {loading ? 'Analyzing...' : 'Analyze URL'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 pt-1">
          <span className="text-xs text-slate-500">Test samples:</span>
          {SAMPLE_URLS.map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => setUrlInput(s)}
              className="text-xs font-mono text-slate-300 hover:text-[#22D3EE] bg-[#060D1F] border border-[#1E3156] rounded-md px-2.5 py-1 transition-colors max-w-[260px] truncate"
            >
              {s}
            </button>
          ))}
        </div>

        {error && (
          <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-3.5 py-2.5 text-xs text-red-300">
            {error}
          </div>
        )}
      </form>

      {result && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <div className="xl:col-span-2 glass-panel rounded-xl p-6 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1E3156]/60 pb-4">
              <div>
                <div className="flex items-center gap-2 text-xs text-slate-400">
                  <span>{result.classification.reportId}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono">{new Date(result.analyzedAt).toLocaleString()}</span>
                </div>
                <div className="mt-1.5 flex items-center gap-2.5">
                  {result.verdict === 'Safe' ? (
                    <ShieldCheck className="h-6 w-6 text-emerald-400" />
                  ) : (
                    <ShieldAlert className={`h-6 w-6 ${result.verdict === 'Phishing' ? 'text-red-400' : 'text-amber-400'}`} />
                  )}
                  <h2 className="font-display text-xl font-bold"><VerdictText verdict={result.verdict} /></h2>
                </div>
                <p className="mt-1 font-mono text-xs text-slate-300 break-all">{result.url}</p>
              </div>
              <button
                onClick={() => downloadProtectedFile(`/api/reports/scan/${result.classification.reportId}`, `${result.classification.reportId}.pdf`)}
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#060D1F] border border-[#1E3156] hover:border-[#22D3EE] text-xs font-medium text-white whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5 text-[#22D3EE]" />
                Download PDF
              </button>
            </div>

            <div>
              <div className="flex items-center justify-between text-xs mb-1.5">
                <span className="text-slate-300 font-medium">Heuristic + ML Risk Score</span>
                <span className="font-mono font-semibold text-white tabular-nums">{result.riskScore} / 100</span>
              </div>
              <div className="h-2.5 w-full rounded-full bg-[#060D1F] overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    result.riskScore >= 62 ? 'bg-red-500' : result.riskScore >= 32 ? 'bg-amber-500' : 'bg-emerald-500'
                  }`}
                  style={{ width: `${result.riskScore}%` }}
                />
              </div>
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-400">
                <span>Severity: <SeverityText severity={result.classification.severity} /></span>
                <span>Forest Vote: <strong className="font-mono text-slate-200 tabular-nums">{result.modelScore}%</strong></span>
                <span>Model Confidence (demo): <strong className="font-mono text-slate-200 tabular-nums">{result.confidence}%</strong></span>
              </div>
            </div>

            <div>
              <h3 className="text-sm font-semibold text-white mb-2">Detected Indicators ({result.indicators.length})</h3>
              {result.indicators.length === 0 ? (
                <p className="text-xs text-emerald-300">No suspicious URL indicators triggered during static inspection.</p>
              ) : (
                <ul className="space-y-1.5 text-xs text-slate-300 list-disc list-inside">
                  {result.indicators.map((ind, i) => (
                    <li key={i}>{ind}</li>
                  ))}
                </ul>
              )}
            </div>

            <div className="border-t border-[#1E3156]/60 pt-4 space-y-2">
              <h3 className="text-sm font-semibold text-white">Analysis Explanation</h3>
              <p className="text-xs text-slate-300 leading-relaxed">{result.explanation}</p>
              <p className="text-xs text-[#22D3EE] leading-relaxed">
                Recommended Action: {result.classification.recommendedAction}
              </p>
            </div>
          </div>

          <div className="glass-panel rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">Extracted Static Features</h3>
            <dl className="divide-y divide-[#1E3156]/45 text-xs">
              {Object.entries(result.features).map(([k, v]) => (
                <div key={k} className="py-2 flex items-center justify-between gap-2">
                  <dt className="text-slate-400">{k.replace(/([A-Z])/g, ' $1').replace(/^./, (c) => c.toUpperCase())}</dt>
                  <dd className="font-mono text-white tabular-nums">{String(v)}</dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      )}
    </div>
  );
}
