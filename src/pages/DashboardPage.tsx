import { useMemo } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  FileCheck2,
  Globe,
  MailWarning,
  Network,
  ShieldAlert,
} from 'lucide-react';
import type { ChartConfiguration } from 'chart.js/auto';
import { ChartCanvas } from '../components/ChartCanvas';
import { SeverityText, VerdictText, formatShortDate } from '../components/SeverityText';
import type { DashboardData, PageId } from '../lib/types';

export function DashboardPage({
  data,
  loading,
  onNavigate,
}: {
  data: DashboardData | null;
  loading: boolean;
  onNavigate: (page: PageId) => void;
}) {
  const activityConfig = useMemo<ChartConfiguration<'line'>>(() => {
    const labels = (data?.activitySeries ?? []).map((p) => p.day.slice(5));
    return {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Total Scans',
            data: (data?.activitySeries ?? []).map((p) => p.total),
            borderColor: '#22D3EE',
            backgroundColor: 'rgba(34, 211, 238, 0.14)',
            fill: true,
            tension: 0.35,
            pointRadius: 3.5,
            pointBackgroundColor: '#22D3EE',
            borderWidth: 2,
          },
          {
            label: 'High / Critical Threats',
            data: (data?.activitySeries ?? []).map((p) => p.threats),
            borderColor: '#F97316',
            backgroundColor: 'rgba(249, 115, 22, 0.10)',
            fill: true,
            tension: 0.35,
            pointRadius: 3.5,
            pointBackgroundColor: '#F97316',
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        plugins: {
          legend: {
            position: 'top',
            align: 'end',
            labels: { color: '#CBD5E1', boxWidth: 10, boxHeight: 10, font: { size: 11 } },
          },
        },
        scales: {
          x: {
            ticks: { color: '#94A3B8', font: { size: 11 } },
            grid: { color: 'rgba(30, 49, 86, 0.45)' },
          },
          y: {
            beginAtZero: true,
            ticks: { color: '#94A3B8', precision: 0, font: { size: 11 } },
            grid: { color: 'rgba(30, 49, 86, 0.45)' },
          },
        },
      },
    };
  }, [data]);

  const pieConfig = useMemo<ChartConfiguration<'doughnut'>>(() => {
    const cats = data?.categoryBreakdown ?? [];
    const palette = ['#22D3EE', '#3B82F6', '#F59E0B', '#F43F5E', '#A855F7'];
    return {
      type: 'doughnut',
      data: {
        labels: cats.length > 0 ? cats.map((c) => c.category) : ['No Data'],
        datasets: [
          {
            data: cats.length > 0 ? cats.map((c) => c.cnt) : [1],
            backgroundColor: cats.length > 0 ? cats.map((_, i) => palette[i % palette.length]) : ['#1E3156'],
            borderColor: '#0B152B',
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '64%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: { color: '#CBD5E1', boxWidth: 10, padding: 14, font: { size: 11 } },
          },
        },
      },
    };
  }, [data]);

  const severityConfig = useMemo<ChartConfiguration<'bar'>>(() => {
    const sb = data?.severityBreakdown ?? { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
    return {
      type: 'bar',
      data: {
        labels: ['Low', 'Medium', 'High', 'Critical'],
        datasets: [
          {
            label: 'Incidents',
            data: [sb.LOW, sb.MEDIUM, sb.HIGH, sb.CRITICAL],
            backgroundColor: ['#10B981', '#F59E0B', '#F97316', '#EF4444'],
            borderRadius: 6,
            maxBarThickness: 42,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: {
            ticks: { color: '#CBD5E1', font: { size: 11 } },
            grid: { display: false },
          },
          y: {
            beginAtZero: true,
            ticks: { color: '#94A3B8', precision: 0, font: { size: 11 } },
            grid: { color: 'rgba(30, 49, 86, 0.45)' },
          },
        },
      },
    };
  }, [data]);

  if (loading && !data) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="h-24 rounded-xl bg-[#0F1C36] border border-[#1E3156]/50" />
          ))}
        </div>
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <div className="xl:col-span-2 h-80 rounded-xl bg-[#0F1C36] border border-[#1E3156]/50" />
          <div className="h-80 rounded-xl bg-[#0F1C36] border border-[#1E3156]/50" />
        </div>
      </div>
    );
  }

  const stats = data?.stats ?? {
    totalScans: 0,
    threatsDetected: 0,
    safeFiles: 0,
    phishingUrls: 0,
    maliciousEmails: 0,
    networkAnomalies: 0,
  };

  const kpis = [
    { label: 'Total Scans', value: stats.totalScans, icon: Activity, accent: 'text-[#22D3EE]', page: 'history' as PageId },
    { label: 'Threats Detected', value: stats.threatsDetected, icon: ShieldAlert, accent: 'text-red-400', page: 'intelligence' as PageId },
    { label: 'Safe Files', value: stats.safeFiles, icon: FileCheck2, accent: 'text-emerald-400', page: 'file' as PageId },
    { label: 'Phishing URLs', value: stats.phishingUrls, icon: Globe, accent: 'text-orange-400', page: 'url' as PageId },
    { label: 'Malicious Emails', value: stats.maliciousEmails, icon: MailWarning, accent: 'text-amber-400', page: 'email' as PageId },
    { label: 'Network Anomalies', value: stats.networkAnomalies, icon: Network, accent: 'text-blue-400', page: 'network' as PageId },
  ];

  return (
    <div className="space-y-6">
      {/* Top Action Intro */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-white">Security Operations Overview</h1>
          <p className="text-sm text-slate-400 mt-1">
            Live SQLite metrics across URL, email, file, and network detection layers.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={() => onNavigate('url')}
            className="glass-option glass-btn-primary px-4 py-2 text-xs font-semibold rounded-[12px] text-white whitespace-nowrap"
          >
            Scan URL
          </button>
          <button
            onClick={() => onNavigate('email')}
            className="glass-option glass-btn px-4 py-2 text-xs font-medium rounded-[12px] text-white whitespace-nowrap"
          >
            Analyze Email
          </button>
          <button
            onClick={() => onNavigate('reports')}
            className="glass-option glass-btn px-4 py-2 text-xs font-medium rounded-[12px] text-white whitespace-nowrap"
          >
            PDF Reports
          </button>
        </div>
      </div>

      {/* 6 Top KPI Stats */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        {kpis.map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.label}
              onClick={() => onNavigate(item.page)}
              className="glass-panel glass-panel-hover rounded-[20px] p-4 text-left"
            >
              <div className="flex items-center justify-between relative z-10">
                <span className="text-xs text-white/75">{item.label}</span>
                <Icon className={`h-4 w-4 ${item.accent}`} />
              </div>
              <div className="relative z-10 mt-2.5 font-mono text-2xl font-semibold text-white tabular-nums">
                {item.value.toLocaleString()}
              </div>
            </button>
          );
        })}
      </div>

      {/* Primary Charts Row */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 glass-panel rounded-[22px] p-5">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="font-display text-base font-semibold text-white">Threat Activity (Last 7 Days)</h2>
              <p className="text-xs text-white/65 mt-0.5">Total scans vs. high and critical detections from SQLite</p>
            </div>
          </div>
          <ChartCanvas config={activityConfig} className="h-64 w-full" />
        </div>

        <div className="glass-panel rounded-[22px] p-5">
          <div className="mb-3">
            <h2 className="font-display text-base font-semibold text-white">Threat Detection Breakdown</h2>
            <p className="text-xs text-white/65 mt-0.5">Distribution by threat category</p>
          </div>
          <ChartCanvas config={pieConfig} className="h-64 w-full" />
        </div>
      </div>

      {/* Severity + Alerts + Monitoring Status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="glass-panel rounded-[22px] p-5">
          <div className="mb-3">
            <h2 className="font-display text-base font-semibold text-white">Threat Severity Distribution</h2>
            <p className="text-xs text-white/65 mt-0.5">Classified incidents across all modules</p>
          </div>
          <ChartCanvas config={severityConfig} className="h-52 w-full" />
        </div>

        <div className="glass-panel rounded-[22px] p-5 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-display text-base font-semibold text-white">Recent Security Alerts</h2>
            <button
              onClick={() => onNavigate('alerts')}
              className="text-xs font-medium text-[#22D3EE] hover:text-white flex items-center gap-1 whitespace-nowrap"
            >
              View All <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="space-y-2.5 flex-1">
            {(data?.recentAlerts ?? []).length === 0 ? (
              <p className="text-xs text-slate-400 py-8 text-center">No security alerts recorded yet.</p>
            ) : (
              (data?.recentAlerts ?? []).slice(0, 4).map((a) => (
                <div key={a.id} className="py-2.5 border-b border-[#1E3156]/55 last:border-b-0">
                  <div className="flex items-center justify-between gap-2">
                    <SeverityText severity={a.severity} />
                    <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                      {formatShortDate(a.created_at)}
                    </span>
                  </div>
                  <div className="text-xs font-medium text-slate-200 mt-1 truncate">{a.title}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5 line-clamp-1">{a.message}</div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="glass-panel rounded-[22px] p-5 flex flex-col justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-white mb-1">Security Monitoring Status</h2>
            <p className="text-xs text-white/65 mb-4">Active configuration and detection engines</p>
            <dl className="space-y-3 text-xs">
              <div className="flex items-center justify-between py-1.5 border-b border-white/12">
                <dt className="text-white/70">Detection Modules</dt>
                <dd className="font-mono text-white tabular-nums">{data?.monitoring.modulesActive ?? 4} Enabled</dd>
              </div>
              <div className="flex items-center justify-between py-1.5 border-b border-white/12">
                <dt className="text-white/70">Trained Demo Models</dt>
                <dd className="font-mono text-white tabular-nums">{data?.monitoring.modelsLoaded ?? 3} Loaded</dd>
              </div>
              <div className="flex items-center justify-between py-1.5 border-b border-white/12">
                <dt className="text-white/70">Alert Updates</dt>
                <dd className="font-mono text-sky-200">{data?.monitoring.alertMechanism ?? 'HTTP Polling (15s)'}</dd>
              </div>
              <div className="flex items-center justify-between py-1.5 border-b border-white/12">
                <dt className="text-white/70">Network Engine Mode</dt>
                <dd className="text-white/90 text-right">CSV Dataset Analysis</dd>
              </div>
              <div className="flex items-center justify-between py-1.5">
                <dt className="text-white/70">Unread Alerts</dt>
                <dd className="font-mono text-amber-300 tabular-nums">{data?.unreadAlerts ?? 0}</dd>
              </div>
            </dl>
          </div>
          <button
            onClick={() => onNavigate('intelligence')}
            className="glass-option glass-btn mt-4 w-full py-2.5 px-3 rounded-[12px] text-xs font-medium text-white flex items-center justify-center gap-1.5"
          >
            <AlertTriangle className="h-3.5 w-3.5 text-sky-200" />
            Inspect ML Model Metrics
          </button>
        </div>
      </div>

      {/* Recent Incidents & Latest Scan History */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <div className="glass-panel rounded-[22px] overflow-hidden">
          <div className="flex items-center justify-between px-5 py-4 border-b border-[#1E3156]/60">
            <h2 className="font-display text-base font-semibold text-white">Recent Security Incidents</h2>
            <button
              onClick={() => onNavigate('intelligence')}
              className="text-xs font-medium text-[#22D3EE] hover:text-white whitespace-nowrap"
            >
              Open Intelligence
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-white/6 text-white/70 border-b border-white/12">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Category</th>
                  <th className="py-2.5 px-4 font-medium">Target</th>
                  <th className="py-2.5 px-4 font-medium">Severity</th>
                  <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10">
                {(data?.recentIncidents ?? []).map((inc) => (
                  <tr key={inc.id} className="hover:bg-white/8 transition-colors">
                    <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">{inc.category}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-300 max-w-[200px] truncate">{inc.target_label}</td>
                    <td className="py-2.5 px-4"><SeverityText severity={inc.severity} /></td>
                    <td className="py-2.5 px-4 font-mono text-right text-white tabular-nums">{inc.risk_score}</td>
                  </tr>
                ))}
                {(data?.recentIncidents ?? []).length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-slate-400">No security incidents recorded.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="glass-panel rounded-[22px] overflow-hidden">
          <div className="flex items-center justify-between px-5 py-4 border-b border-white/12">
            <h2 className="font-display text-base font-semibold text-white">Latest Scan History</h2>
            <button
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-sky-200 hover:text-white whitespace-nowrap"
            >
              Full History
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-white/6 text-white/70 border-b border-white/12">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Report ID</th>
                  <th className="py-2.5 px-4 font-medium">Type</th>
                  <th className="py-2.5 px-4 font-medium">Verdict</th>
                  <th className="py-2.5 px-4 font-medium text-right">Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10">
                {(data?.latestScans ?? []).map((sc) => (
                  <tr key={sc.id} className="hover:bg-white/8 transition-colors">
                    <td className="py-2.5 px-4 font-mono text-[#22D3EE] whitespace-nowrap">{sc.report_id}</td>
                    <td className="py-2.5 px-4 text-slate-300 uppercase text-[11px]">{sc.scan_type}</td>
                    <td className="py-2.5 px-4"><VerdictText verdict={sc.verdict} /></td>
                    <td className="py-2.5 px-4 font-mono text-right text-slate-400 whitespace-nowrap tabular-nums">
                      {formatShortDate(sc.created_at)}
                    </td>
                  </tr>
                ))}
                {(data?.latestScans ?? []).length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-slate-400">Run your first scan to populate history.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
