import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Search } from 'lucide-react';
import { SeverityText, VerdictText, formatShortDate } from '../components/SeverityText';
import { apiFetch } from '../lib/api';
import type { ModelMeta, SeverityLevel } from '../lib/types';

interface ThreatRow {
  id: number;
  scan_type: string;
  target_label: string;
  category: string;
  severity: SeverityLevel;
  risk_score: number;
  confidence: number;
  detection_source: string;
  verdict: string;
  indicators: string[];
  explanation: string;
  recommended_action: string;
  created_at: string;
}

export function ThreatIntelPage({ isAdmin }: { isAdmin: boolean }) {
  const [threats, setThreats] = useState<ThreatRow[]>([]);
  const [models, setModels] = useState<ModelMeta[]>([]);
  const [severityFilter, setSeverityFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [search, setSearch] = useState('');
  const [retraining, setRetraining] = useState(false);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      if (severityFilter) qs.set('severity', severityFilter);
      if (categoryFilter) qs.set('category', categoryFilter);
      if (search.trim()) qs.set('q', search.trim());
      const res = await apiFetch<{ threats: ThreatRow[]; models: ModelMeta[] }>(`/api/threats?${qs.toString()}`);
      setThreats(res.threats);
      setModels(res.models);
    } catch {
      // Handled gracefully
    } finally {
      setLoading(false);
    }
  }, [severityFilter, categoryFilter, search]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  async function retrain() {
    setRetraining(true);
    setMessage('');
    try {
      const res = await apiFetch<{ models: ModelMeta[] }>('/api/models/retrain', { method: 'POST' });
      setModels(res.models);
      setMessage('All demonstration ML models retrained and metrics refreshed in SQLite.');
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'Retrain failed.');
    } finally {
      setRetraining(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-white">AI Threat Intelligence</h1>
          <p className="text-sm text-slate-400 mt-1">
            Centralized classification engine and real evaluation metrics from the demonstration ML models.
          </p>
        </div>
        {isAdmin && (
          <button
            onClick={retrain}
            disabled={retraining}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#2563EB] hover:bg-[#3B82F6] disabled:opacity-60 text-xs font-semibold text-white whitespace-nowrap"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${retraining ? 'animate-spin' : ''}`} />
            {retraining ? 'Retraining...' : 'Retrain ML Models'}
          </button>
        )}
      </div>

      {message && (
        <div className="rounded-lg bg-[#06B6D4]/10 border border-[#06B6D4]/30 px-4 py-2.5 text-xs text-[#22D3EE]">
          {message}
        </div>
      )}

      {/* Honest Synthetic Dataset Disclosure */}
      <div className="rounded-xl bg-[#0B152B] border border-[#1E3156] px-5 py-3.5 text-xs text-slate-300 leading-relaxed">
        <strong className="text-white">Model Evaluation Disclosure:</strong> The metrics below are computed directly from train/test splits on the clearly documented synthetic sample datasets inside <code className="font-mono text-[#22D3EE]">/data/*.csv</code>. These demonstration models are designed for educational verification and are distinct from production-grade threat feeds trained on real-world telemetry.
      </div>

      {/* ML Models Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {models.map((m) => (
          <div key={m.model_key} className="glass-panel rounded-xl p-5 space-y-4">
            <div>
              <div className="text-xs text-[#22D3EE]">{m.algorithm}</div>
              <h2 className="font-display text-base font-semibold text-white mt-0.5">{m.model_name}</h2>
              <div className="text-[11px] text-slate-400 mt-1 font-mono truncate">{m.dataset_name}</div>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <div className="text-slate-400">Accuracy</div>
                <div className="font-mono text-lg font-semibold text-white tabular-nums">{(m.accuracy * 100).toFixed(1)}%</div>
              </div>
              <div>
                <div className="text-slate-400">F1-Score</div>
                <div className="font-mono text-lg font-semibold text-[#22D3EE] tabular-nums">{(m.f1_score * 100).toFixed(1)}%</div>
              </div>
              <div>
                <div className="text-slate-400">Precision</div>
                <div className="font-mono text-sm font-medium text-slate-200 tabular-nums">{(m.precision_score * 100).toFixed(1)}%</div>
              </div>
              <div>
                <div className="text-slate-400">Recall</div>
                <div className="font-mono text-sm font-medium text-slate-200 tabular-nums">{(m.recall_score * 100).toFixed(1)}%</div>
              </div>
            </div>

            <div className="border-t border-[#1E3156]/60 pt-3">
              <div className="text-[11px] text-slate-400 mb-2">
                Confusion Matrix (Test/Eval: {m.test_samples} samples)
              </div>
              <div className="grid grid-cols-2 gap-1.5 text-[11px] font-mono tabular-nums">
                <div className="rounded bg-[#060D1F] px-2.5 py-1.5 text-emerald-300">TN: {m.confusion_matrix?.tn ?? 0}</div>
                <div className="rounded bg-[#060D1F] px-2.5 py-1.5 text-amber-300">FP: {m.confusion_matrix?.fp ?? 0}</div>
                <div className="rounded bg-[#060D1F] px-2.5 py-1.5 text-orange-300">FN: {m.confusion_matrix?.fn ?? 0}</div>
                <div className="rounded bg-[#060D1F] px-2.5 py-1.5 text-[#22D3EE]">TP: {m.confusion_matrix?.tp ?? 0}</div>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Filters + Unified Threat Classification Table */}
      <div className="glass-panel rounded-xl overflow-hidden">
        <div className="p-4 border-b border-[#1E3156]/60 flex flex-col md:flex-row gap-3 md:items-center justify-between">
          <div className="relative flex-1 max-w-sm">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search threats, targets, explanations..."
              className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] pl-9 pr-3 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-[#22D3EE]"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              aria-label="Filter by category"
              className="rounded-lg bg-[#060D1F] border border-[#1E3156] px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-[#22D3EE]"
            >
              <option value="">All Categories</option>
              <option value="Phishing">Phishing</option>
              <option value="Malicious Email">Malicious Email</option>
              <option value="Suspicious File">Suspicious File</option>
              <option value="Network Anomaly">Network Anomaly</option>
            </select>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter by severity"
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
                <th className="py-2.5 px-4 font-medium">Category</th>
                <th className="py-2.5 px-4 font-medium">Target</th>
                <th className="py-2.5 px-4 font-medium">Verdict</th>
                <th className="py-2.5 px-4 font-medium">Severity</th>
                <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                <th className="py-2.5 px-4 font-medium">Recommended Action</th>
                <th className="py-2.5 px-4 font-medium text-right">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E3156]/40">
              {loading && threats.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">Loading threat records...</td>
                </tr>
              ) : threats.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">No threat records match your filters.</td>
                </tr>
              ) : (
                threats.map((t) => (
                  <tr key={t.id} className="hover:bg-[#142342]/40">
                    <td className="py-3 px-4 text-white font-medium whitespace-nowrap">{t.category}</td>
                    <td className="py-3 px-4 font-mono text-slate-300 max-w-[200px] truncate">{t.target_label}</td>
                    <td className="py-3 px-4"><VerdictText verdict={t.verdict} /></td>
                    <td className="py-3 px-4"><SeverityText severity={t.severity} /></td>
                    <td className="py-3 px-4 font-mono text-right text-white tabular-nums">{t.risk_score}</td>
                    <td className="py-3 px-4 text-slate-400 max-w-[260px] truncate">{t.recommended_action}</td>
                    <td className="py-3 px-4 font-mono text-right text-slate-400 whitespace-nowrap tabular-nums">
                      {formatShortDate(t.created_at)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
