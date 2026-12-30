import { useCallback, useEffect, useState } from 'react';
import { Download, Search, Trash2, X } from 'lucide-react';
import { SeverityText, VerdictText, formatShortDate } from '../components/SeverityText';
import { apiFetch, downloadProtectedFile } from '../lib/api';
import type { HistoryItem } from '../lib/types';

export function HistoryPage({ isAdmin, onDataChanged }: { isAdmin: boolean; onDataChanged: () => void }) {
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [typeFilter, setTypeFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<HistoryItem | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<HistoryItem | null>(null);
  const [loading, setLoading] = useState(true);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      if (typeFilter) qs.set('type', typeFilter);
      if (severityFilter) qs.set('severity', severityFilter);
      if (query.trim()) qs.set('q', query.trim());
      const res = await apiFetch<{ history: HistoryItem[] }>(`/api/history?${qs.toString()}`);
      setItems(res.history);
    } catch {
      // Handled gracefully
    } finally {
      setLoading(false);
    }
  }, [typeFilter, severityFilter, query]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  async function executeDelete() {
    if (!confirmDelete) return;
    await apiFetch(`/api/history/${confirmDelete.id}`, { method: 'DELETE' });
    setConfirmDelete(null);
    if (selected?.id === confirmDelete.id) setSelected(null);
    loadHistory();
    onDataChanged();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-white">Scan History</h1>
        <p className="text-sm text-slate-400 mt-1">
          Search, inspect, download PDF security reports, and manage persisted SQLite scan logs.
        </p>
      </div>

      <div className="glass-panel rounded-xl overflow-hidden">
        <div className="p-4 border-b border-[#1E3156]/60 flex flex-col md:flex-row gap-3 md:items-center justify-between">
          <div className="relative flex-1 max-w-md">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search report ID, target, verdict..."
              className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] pl-9 pr-3 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-[#22D3EE]"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              aria-label="Filter scan type"
              className="rounded-lg bg-[#060D1F] border border-[#1E3156] px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-[#22D3EE]"
            >
              <option value="">All Scan Types</option>
              <option value="url">URL Scanner</option>
              <option value="email">Email Scanner</option>
              <option value="file">File Analyzer</option>
              <option value="network">Network Analyzer</option>
            </select>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter severity"
              className="rounded-lg bg-[#060D1F] border border-[#1E3156] px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-[#22D3EE]"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>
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
                <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                <th className="py-2.5 px-4 font-medium text-right">Date</th>
                <th className="py-2.5 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E3156]/40">
              {loading && items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-400">Loading history...</td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-400">No scans recorded matching filters.</td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => setSelected(item)}
                    className="hover:bg-[#142342]/45 cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-4 font-mono text-[#22D3EE] whitespace-nowrap">{item.report_id}</td>
                    <td className="py-3 px-4 uppercase text-[11px] text-slate-300">{item.scan_type}</td>
                    <td className="py-3 px-4 font-mono text-slate-200 max-w-[220px] truncate">{item.target_label}</td>
                    <td className="py-3 px-4"><VerdictText verdict={item.verdict} /></td>
                    <td className="py-3 px-4"><SeverityText severity={item.severity} /></td>
                    <td className="py-3 px-4 font-mono text-right text-white tabular-nums">{item.risk_score}</td>
                    <td className="py-3 px-4 font-mono text-right text-slate-400 whitespace-nowrap tabular-nums">
                      {formatShortDate(item.created_at)}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => downloadProtectedFile(`/api/reports/scan/${item.report_id}`, `${item.report_id}.pdf`)}
                          aria-label="Download PDF"
                          className="p-1.5 rounded bg-[#060D1F] border border-[#1E3156] hover:border-[#22D3EE] text-[#22D3EE]"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </button>
                        {isAdmin && (
                          <button
                            onClick={() => setConfirmDelete(item)}
                            aria-label="Delete scan record"
                            className="p-1.5 rounded bg-[#060D1F] border border-[#1E3156] hover:border-red-400 text-slate-400 hover:text-red-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Selected Scan Details Drawer */}
      {selected && (
        <div className="glass-panel rounded-xl p-6 space-y-4">
          <div className="flex items-start justify-between gap-4 border-b border-[#1E3156]/60 pb-3">
            <div>
              <div className="text-xs font-mono text-[#22D3EE]">{selected.report_id}</div>
              <h2 className="font-display text-lg font-bold text-white mt-0.5">{selected.target_label}</h2>
              <div className="text-xs text-slate-400 mt-1 flex flex-wrap items-center gap-2">
                <VerdictText verdict={selected.verdict} />
                <span aria-hidden="true">·</span>
                <SeverityText severity={selected.severity} />
                <span aria-hidden="true">·</span>
                <span>Risk {selected.risk_score}/100</span>
                <span aria-hidden="true">·</span>
                <span>{selected.detection_source || selected.scan_type}</span>
              </div>
            </div>
            <button
              onClick={() => setSelected(null)}
              aria-label="Close details"
              className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-[#142342]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          {selected.indicators && selected.indicators.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold text-white mb-1.5">Detection Indicators</h3>
              <ul className="list-disc list-inside text-xs text-slate-300 space-y-1">
                {selected.indicators.map((ind, i) => (
                  <li key={i}>{ind}</li>
                ))}
              </ul>
            </div>
          )}
          <p className="text-xs text-slate-300 leading-relaxed">{selected.explanation}</p>
          <p className="text-xs text-[#22D3EE] leading-relaxed">Recommended Action: {selected.recommended_action}</p>
        </div>
      )}

      {/* Confirm Delete Modal */}
      {confirmDelete && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="glass-panel rounded-xl max-w-md w-full p-6 space-y-4">
            <h3 className="font-display text-lg font-bold text-white">Delete Scan Record?</h3>
            <p className="text-xs text-slate-300 leading-relaxed">
              This will permanently delete <span className="font-mono text-[#22D3EE]">{confirmDelete.report_id}</span> and its associated threat record and alerts from SQLite.
            </p>
            <div className="flex justify-end gap-2.5 pt-2">
              <button
                onClick={() => setConfirmDelete(null)}
                className="px-4 py-2 rounded-lg bg-[#060D1F] border border-[#1E3156] text-xs font-medium text-slate-200 hover:text-white"
              >
                Cancel
              </button>
              <button
                onClick={executeDelete}
                className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-semibold text-white"
              >
                Delete Permanently
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
