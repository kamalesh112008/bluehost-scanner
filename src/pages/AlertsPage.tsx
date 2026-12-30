import { useCallback, useEffect, useState } from 'react';
import { CheckCheck, Trash2 } from 'lucide-react';
import { SeverityText, formatShortDate } from '../components/SeverityText';
import { apiFetch } from '../lib/api';
import type { AlertItem } from '../lib/types';

export function AlertsPage({
  isAdmin,
  onUnreadChange,
}: {
  isAdmin: boolean;
  onUnreadChange: (count: number) => void;
}) {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [counts, setCounts] = useState<Record<string, { total: number; unread: number }>>({
    CRITICAL: { total: 0, unread: 0 },
    HIGH: { total: 0, unread: 0 },
    MEDIUM: { total: 0, unread: 0 },
    LOW: { total: 0, unread: 0 },
  });
  const [severity, setSeverity] = useState('');
  const [dateFilter, setDateFilter] = useState('');
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      if (severity) qs.set('severity', severity);
      if (dateFilter) qs.set('date', dateFilter);
      if (unreadOnly) qs.set('unreadOnly', 'true');
      const res = await apiFetch<{
        alerts: AlertItem[];
        counts: Record<string, { total: number; unread: number }>;
        totalUnread: number;
      }>(`/api/alerts?${qs.toString()}`);
      setAlerts(res.alerts);
      setCounts(res.counts);
      onUnreadChange(res.totalUnread);
    } catch {
      // Handled gracefully
    } finally {
      setLoading(false);
    }
  }, [severity, dateFilter, unreadOnly, onUnreadChange]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  async function markRead(id: number) {
    await apiFetch(`/api/alerts/${id}/read`, { method: 'PATCH' });
    loadAlerts();
  }

  async function markAllRead() {
    await apiFetch('/api/alerts/read-all', { method: 'POST' });
    loadAlerts();
  }

  async function removeAlert(id: number) {
    await apiFetch(`/api/alerts/${id}`, { method: 'DELETE' });
    loadAlerts();
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-white">Security Alerts</h1>
          <p className="text-sm text-slate-400 mt-1">
            Automated alerts stored in SQLite and refreshed via periodic HTTP polling.
          </p>
        </div>
        <button
          onClick={markAllRead}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#0F1C36] border border-[#1E3156] hover:border-[#22D3EE]/60 text-xs font-medium text-white whitespace-nowrap"
        >
          <CheckCheck className="h-4 w-4 text-[#22D3EE]" />
          Mark All Read
        </button>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { key: 'CRITICAL', label: 'Critical Alerts', color: 'text-red-400' },
          { key: 'HIGH', label: 'High-Risk Alerts', color: 'text-orange-400' },
          { key: 'MEDIUM', label: 'Medium Alerts', color: 'text-amber-400' },
          { key: 'LOW', label: 'Low-Risk Alerts', color: 'text-emerald-400' },
        ].map((item) => (
          <button
            key={item.key}
            onClick={() => setSeverity((cur) => (cur === item.key ? '' : item.key))}
            className={`glass-panel rounded-xl p-4 text-left transition-colors ${
              severity === item.key ? 'border-[#22D3EE]' : ''
            }`}
          >
            <div className="text-xs text-slate-400">{item.label}</div>
            <div className={`font-mono text-2xl font-bold tabular-nums mt-1 ${item.color}`}>
              {counts[item.key]?.total ?? 0}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
              {counts[item.key]?.unread ?? 0} unread
            </div>
          </button>
        ))}
      </div>

      <div className="glass-panel rounded-xl overflow-hidden">
        <div className="p-4 border-b border-[#1E3156]/60 flex flex-wrap items-center gap-3">
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            aria-label="Filter severity"
            className="rounded-lg bg-[#060D1F] border border-[#1E3156] px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-[#22D3EE]"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <input
            type="date"
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value)}
            aria-label="Filter by date"
            className="rounded-lg bg-[#060D1F] border border-[#1E3156] px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-[#22D3EE]"
          />

          <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer ml-1">
            <input
              type="checkbox"
              checked={unreadOnly}
              onChange={(e) => setUnreadOnly(e.target.checked)}
              className="accent-[#22D3EE]"
            />
            Unread only
          </label>

          {(severity || dateFilter || unreadOnly) && (
            <button
              onClick={() => { setSeverity(''); setDateFilter(''); setUnreadOnly(false); }}
              className="text-xs text-[#22D3EE] hover:text-white ml-auto"
            >
              Reset filters
            </button>
          )}
        </div>

        <div className="divide-y divide-[#1E3156]/45">
          {loading && alerts.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-400">Loading alerts...</div>
          ) : alerts.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-400">No alerts match the selected filters.</div>
          ) : (
            alerts.map((a) => (
              <div
                key={a.id}
                className={`p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 transition-colors ${
                  a.is_read === 0 ? 'bg-[#142342]/35' : ''
                }`}
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <SeverityText severity={a.severity} />
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="text-slate-300">{a.category}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="font-mono text-slate-400 tabular-nums">{formatShortDate(a.created_at)}</span>
                    {a.is_read === 0 && (
                      <>
                        <span aria-hidden="true" className="text-slate-600">·</span>
                        <span className="text-[#22D3EE] font-medium">Unread</span>
                      </>
                    )}
                  </div>
                  <div className="text-sm font-semibold text-white">{a.title}</div>
                  <p className="text-xs text-slate-400 leading-relaxed">{a.message}</p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {a.is_read === 0 && (
                    <button
                      onClick={() => markRead(a.id)}
                      className="px-3 py-1.5 rounded-md bg-[#060D1F] border border-[#1E3156] hover:border-[#22D3EE] text-xs text-slate-200 whitespace-nowrap"
                    >
                      Mark Read
                    </button>
                  )}
                  {isAdmin && (
                    <button
                      onClick={() => removeAlert(a.id)}
                      aria-label="Delete alert"
                      className="p-2 rounded-md bg-[#060D1F] border border-[#1E3156] hover:border-red-400 text-slate-400 hover:text-red-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
