import { useMemo, useState, type FormEvent } from 'react';
import { Download, Network, Upload } from 'lucide-react';
import type { ChartConfiguration } from 'chart.js/auto';
import { ChartCanvas } from '../components/ChartCanvas';
import { SeverityText, VerdictText, formatBytes } from '../components/SeverityText';
import { apiFetch, downloadProtectedFile } from '../lib/api';
import type { ClassificationMeta } from '../lib/types';

interface FlowRecord {
  timestamp: string;
  srcIp: string;
  dstIp: string;
  dstPort: number;
  protocol: string;
  packetCount: number;
  byteVolume: number;
  durationSec: number;
  errorRate: number;
  synFinRatio: number;
  uniqueDstPorts: number;
  anomalyScore: number;
  verdict: 'Normal Traffic' | 'Suspicious Traffic' | 'Anomaly Detected';
  reasons: string[];
}

interface NetworkScanResult {
  scanId: number;
  datasetName: string;
  totalRecords: number;
  normalCount: number;
  suspiciousCount: number;
  anomalyCount: number;
  verdict: 'Normal Traffic' | 'Suspicious Traffic' | 'Anomaly Detected';
  riskScore: number;
  records: FlowRecord[];
  suspiciousRecords: FlowRecord[];
  summary: {
    avgBytes: number;
    avgPackets: number;
    maxAnomalyScore: number;
    topAnomalousPorts: Array<{ port: number; count: number }>;
    analysisMode: string;
  };
  explanation: string;
  classification: ClassificationMeta;
}

export function NetworkScannerPage({ onScanComplete }: { onScanComplete: () => void }) {
  const [csvFile, setCsvFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<NetworkScanResult | null>(null);

  async function runCsvScan(useSample: boolean, e?: FormEvent) {
    if (e) e.preventDefault();
    setError('');
    setLoading(true);
    try {
      let data: NetworkScanResult;
      if (useSample) {
        data = await apiFetch<NetworkScanResult>('/api/scan/network', {
          method: 'POST',
          body: JSON.stringify({ useSample: true }),
        });
      } else {
        if (!csvFile) throw new Error('Select a network traffic CSV dataset first.');
        const fd = new FormData();
        fd.append('csvFile', csvFile);
        data = await apiFetch<NetworkScanResult>('/api/scan/network', { method: 'POST', body: fd });
      }
      setResult(data);
      onScanComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network analysis failed.');
    } finally {
      setLoading(false);
    }
  }

  const trafficChartConfig = useMemo<ChartConfiguration<'line'>>(() => {
    const records = (result?.records ?? []).slice(0, 80);
    return {
      type: 'line',
      data: {
        labels: records.map((_, i) => `#${i + 1}`),
        datasets: [
          {
            label: 'Isolation Anomaly Score',
            data: records.map((r) => r.anomalyScore),
            borderColor: '#22D3EE',
            backgroundColor: 'rgba(34, 211, 238, 0.14)',
            fill: true,
            tension: 0.28,
            pointRadius: records.map((r) => (r.verdict === 'Anomaly Detected' ? 4.5 : 2)),
            pointBackgroundColor: records.map((r) =>
              r.verdict === 'Anomaly Detected' ? '#EF4444' : r.verdict === 'Suspicious Traffic' ? '#F59E0B' : '#22D3EE'
            ),
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { ticks: { color: '#94A3B8', maxTicksLimit: 12 }, grid: { color: 'rgba(30, 49, 86, 0.4)' } },
          y: {
            min: 0,
            max: 1,
            ticks: { color: '#94A3B8' },
            grid: { color: 'rgba(30, 49, 86, 0.4)' },
          },
        },
        plugins: {
          legend: { labels: { color: '#CBD5E1', font: { size: 11 } } },
        },
      },
    };
  }, [result]);

  const distChartConfig = useMemo<ChartConfiguration<'doughnut'>>(() => {
    return {
      type: 'doughnut',
      data: {
        labels: ['Normal Traffic', 'Suspicious Traffic', 'Anomaly Detected'],
        datasets: [
          {
            data: [result?.normalCount ?? 0, result?.suspiciousCount ?? 0, result?.anomalyCount ?? 0],
            backgroundColor: ['#10B981', '#F59E0B', '#EF4444'],
            borderColor: '#0B152B',
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '62%',
        plugins: {
          legend: { position: 'bottom', labels: { color: '#CBD5E1', font: { size: 11 }, padding: 12 } },
        },
      },
    };
  }, [result]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-white">Network Anomaly Analyzer</h1>
          <p className="text-sm text-slate-400 mt-1">
            Isolation Forest anomaly detection on uploaded network traffic CSV datasets (offline dataset analysis, not live packet capture).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => downloadProtectedFile('/api/datasets/network-sample', 'network_traffic_sample.csv')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#0F1C36] border border-[#1E3156] hover:border-[#22D3EE]/60 text-xs text-slate-200 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5 text-[#22D3EE]" />
            Sample CSV
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => runCsvScan(true)}
            className="px-4 py-2 rounded-lg bg-[#142342] border border-[#2D4573] hover:border-[#22D3EE] text-xs font-medium text-white whitespace-nowrap"
          >
            Analyze Sample Dataset
          </button>
        </div>
      </div>

      <form onSubmit={(e) => runCsvScan(false, e)} className="glass-panel rounded-xl p-6 space-y-4">
        <label className="block border border-dashed border-[#2D4573] hover:border-[#22D3EE] rounded-xl p-9 text-center cursor-pointer bg-[#060D1F]/60 transition-colors">
          <Upload className="h-7 w-7 text-[#22D3EE] mx-auto mb-2" />
          <div className="text-sm font-medium text-white">
            {csvFile ? csvFile.name : 'Upload Network Traffic CSV Dataset'}
          </div>
          <div className="text-xs text-slate-400 mt-1">
            Expected columns: timestamp, src_ip, dst_ip, dst_port, protocol, packet_count, byte_volume, duration_sec, error_rate, syn_fin_ratio, unique_dst_ports
          </div>
          <input
            type="file"
            accept=".csv,.txt"
            onChange={(e) => setCsvFile(e.target.files?.[0] ?? null)}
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
          disabled={loading || !csvFile}
          className="inline-flex items-center gap-2 px-6 py-2.5 rounded-lg bg-[#2563EB] hover:bg-[#3B82F6] disabled:opacity-50 text-white text-sm font-semibold transition-colors"
        >
          <Network className="h-4 w-4" />
          {loading ? 'Running Isolation Forest...' : 'Analyze Uploaded CSV'}
        </button>
      </form>

      {result && (
        <div className="space-y-5">
          <div className="glass-panel rounded-xl p-6 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1E3156]/60 pb-4">
              <div>
                <div className="text-xs text-slate-400 flex flex-wrap items-center gap-2">
                  <span className="font-mono">{result.classification.reportId}</span>
                  <span aria-hidden="true">·</span>
                  <span>{result.datasetName}</span>
                  <span aria-hidden="true">·</span>
                  <SeverityText severity={result.classification.severity} />
                </div>
                <h2 className="mt-1 font-display text-xl font-bold"><VerdictText verdict={result.verdict} /></h2>
                <p className="text-xs text-slate-300 mt-1">{result.explanation}</p>
              </div>
              <button
                onClick={() => downloadProtectedFile(`/api/reports/scan/${result.classification.reportId}`, `${result.classification.reportId}.pdf`)}
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#060D1F] border border-[#1E3156] hover:border-[#22D3EE] text-xs font-medium text-white whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5 text-[#22D3EE]" />
                Download PDF
              </button>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div>
                <div className="text-xs text-slate-400">Records Analyzed</div>
                <div className="font-mono text-2xl font-bold text-white tabular-nums mt-0.5">{result.totalRecords}</div>
              </div>
              <div>
                <div className="text-xs text-slate-400">Normal Flows</div>
                <div className="font-mono text-2xl font-bold text-emerald-400 tabular-nums mt-0.5">{result.normalCount}</div>
              </div>
              <div>
                <div className="text-xs text-slate-400">Suspicious</div>
                <div className="font-mono text-2xl font-bold text-amber-400 tabular-nums mt-0.5">{result.suspiciousCount}</div>
              </div>
              <div>
                <div className="text-xs text-slate-400">Anomalies Detected</div>
                <div className="font-mono text-2xl font-bold text-red-400 tabular-nums mt-0.5">{result.anomalyCount}</div>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
            <div className="xl:col-span-2 glass-panel rounded-xl p-5">
              <h3 className="font-display text-sm font-semibold text-white mb-3">Anomaly Score Across Traffic Flows</h3>
              <ChartCanvas config={trafficChartConfig} className="h-64 w-full" />
            </div>
            <div className="glass-panel rounded-xl p-5">
              <h3 className="font-display text-sm font-semibold text-white mb-3">Traffic Distribution</h3>
              <ChartCanvas config={distChartConfig} className="h-64 w-full" />
            </div>
          </div>

          <div className="glass-panel rounded-xl overflow-hidden">
            <div className="px-5 py-4 border-b border-[#1E3156]/60 flex items-center justify-between">
              <h3 className="font-display text-base font-semibold text-white">
                Flagged Suspicious & Anomalous Records ({result.suspiciousRecords.length})
              </h3>
              <span className="text-xs text-slate-400">Sorted by anomaly score</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#060D1F]/70 text-slate-400 border-b border-[#1E3156]/60">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Source IP</th>
                    <th className="py-2.5 px-4 font-medium">Dest IP : Port</th>
                    <th className="py-2.5 px-4 font-medium text-right">Packets</th>
                    <th className="py-2.5 px-4 font-medium text-right">Volume</th>
                    <th className="py-2.5 px-4 font-medium text-right">Score</th>
                    <th className="py-2.5 px-4 font-medium">Classification</th>
                    <th className="py-2.5 px-4 font-medium">Reasons</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E3156]/40">
                  {result.suspiciousRecords.map((rec, i) => (
                    <tr key={i} className="hover:bg-[#142342]/40">
                      <td className="py-2.5 px-4 font-mono text-slate-200 whitespace-nowrap">{rec.srcIp}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-300 whitespace-nowrap">
                        {rec.dstIp}:{rec.dstPort}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-right text-slate-200 tabular-nums">{rec.packetCount}</td>
                      <td className="py-2.5 px-4 font-mono text-right text-slate-300 tabular-nums whitespace-nowrap">
                        {formatBytes(rec.byteVolume)}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-right text-white tabular-nums">{rec.anomalyScore.toFixed(3)}</td>
                      <td className="py-2.5 px-4"><VerdictText verdict={rec.verdict} /></td>
                      <td className="py-2.5 px-4 text-slate-400 max-w-[260px] truncate">{rec.reasons.join('; ')}</td>
                    </tr>
                  ))}
                  {result.suspiciousRecords.length === 0 && (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-emerald-300">
                        All records fell within normal baseline parameters.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
