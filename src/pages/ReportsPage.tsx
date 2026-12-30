import { useEffect, useState } from 'react';
import { Download, FileBarChart2, FileText, ShieldAlert } from 'lucide-react';
import { SeverityText, VerdictText, formatShortDate } from '../components/SeverityText';
import { apiFetch, downloadProtectedFile } from '../lib/api';
import type { HistoryItem } from '../lib/types';

export function ReportsPage() {
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [downloading, setDownloading] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    apiFetch<{ history: HistoryItem[] }>('/api/history')
      .then((res) => setItems(res.history))
      .catch(() => {});
  }, []);

  async function triggerDownload(url: string, fallback: string, key: string) {
    setError('');
    setDownloading(key);
    try {
      await downloadProtectedFile(url, fallback);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'PDF generation failed.');
    } finally {
      setDownloading('');
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-white">PDF Security Reports</h1>
        <p className="text-sm text-slate-400 mt-1">
          Generate styled executive cybersecurity PDF reports with BlueHost Scanner branding, risk indicators, and recommended defensive actions.
        </p>
      </div>

      {error && (
        <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-4 py-2.5 text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <div className="glass-panel rounded-xl p-6 flex flex-col justify-between gap-4">
          <div>
            <FileBarChart2 className="h-7 w-7 text-[#22D3EE] mb-3" />
            <h2 className="font-display text-lg font-semibold text-white">Executive Security Summary Report</h2>
            <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
              Full platform overview including scan counters, severity distribution chart bars, demonstration ML model metrics, and top recent security incidents.
            </p>
          </div>
          <button
            disabled={downloading === 'summary'}
            onClick={() => triggerDownload('/api/reports/summary', 'BLUEHOST_Security_Summary.pdf', 'summary')}
            className="w-fit inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-[#2563EB] hover:bg-[#3B82F6] disabled:opacity-60 text-xs font-semibold text-white"
          >
            <Download className="h-3.5 w-3.5" />
            {downloading === 'summary' ? 'Generating PDF...' : 'Download Summary PDF'}
          </button>
        </div>

        <div className="glass-panel rounded-xl p-6 flex flex-col justify-between gap-4">
          <div>
            <ShieldAlert className="h-7 w-7 text-orange-400 mb-3" />
            <h2 className="font-display text-lg font-semibold text-white">Threat History Audit Report</h2>
            <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
              Chronological listing of all classified threats across URL, email, file, and network detection engines with severity scores and mitigation guidance.
            </p>
          </div>
          <button
            disabled={downloading === 'threats'}
            onClick={() => triggerDownload('/api/reports/threats', 'BLUEHOST_Threat_History.pdf', 'threats')}
            className="w-fit inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-[#0F1C36] border border-[#1E3156] hover:border-[#22D3EE] disabled:opacity-60 text-xs font-semibold text-white"
          >
            <Download className="h-3.5 w-3.5 text-[#22D3EE]" />
            {downloading === 'threats' ? 'Generating PDF...' : 'Download Threat History PDF'}
          </button>
        </div>
      </div>

      <div className="glass-panel rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-[#1E3156]/60 flex items-center gap-2">
          <FileText className="h-4 w-4 text-[#22D3EE]" />
          <h3 className="font-display text-base font-semibold text-white">Individual Scan PDF Reports</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#060D1F]/70 text-slate-400 border-b border-[#1E3156]/60">
              <tr>
                <th className="py-2.5 px-4 font-medium">Report ID</th>
                <th className="py-2.5 px-4 font-medium">Type</th>
                <th className="py-2.5 px-4 font-medium">Target</th>
                <th className="py-2.5 px-4 font-medium">Verdict</th>
                <th className="py-2.5 px-4 font-medium">Severity</th>
                <th className="py-2.5 px-4 font-medium text-right">Date</th>
                <th className="py-2.5 px-4 font-medium text-right">Report</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E3156]/40">
              {items.map((item) => (
                <tr key={item.id} className="hover:bg-[#142342]/40">
                  <td className="py-3 px-4 font-mono text-[#22D3EE] whitespace-nowrap">{item.report_id}</td>
                  <td className="py-3 px-4 uppercase text-[11px] text-slate-300">{item.scan_type}</td>
                  <td className="py-3 px-4 font-mono text-slate-200 max-w-[230px] truncate">{item.target_label}</td>
                  <td className="py-3 px-4"><VerdictText verdict={item.verdict} /></td>
                  <td className="py-3 px-4"><SeverityText severity={item.severity} /></td>
                  <td className="py-3 px-4 font-mono text-right text-slate-400 whitespace-nowrap tabular-nums">
                    {formatShortDate(item.created_at)}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <button
                      disabled={downloading === item.report_id}
                      onClick={() => triggerDownload(`/api/reports/scan/${item.report_id}`, `${item.report_id}.pdf`, item.report_id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#060D1F] border border-[#1E3156] hover:border-[#22D3EE] text-[#22D3EE] disabled:opacity-50"
                    >
                      <Download className="h-3.5 w-3.5" />
                      {downloading === item.report_id ? '...' : 'PDF'}
                    </button>
                  </td>
                </tr>
              ))}
              {items.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">No scans available for report export.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
