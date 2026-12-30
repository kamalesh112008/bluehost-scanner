import { AlertOctagon, AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import type { SeverityLevel } from '../lib/types';

export function SeverityText({ severity }: { severity: SeverityLevel | string }) {
  const s = severity.toUpperCase();
  if (s === 'CRITICAL') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-400 whitespace-nowrap">
        <AlertOctagon className="h-3.5 w-3.5 shrink-0" />
        Critical
      </span>
    );
  }
  if (s === 'HIGH') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-orange-400 whitespace-nowrap">
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
        High
      </span>
    );
  }
  if (s === 'MEDIUM') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap">
        <Info className="h-3.5 w-3.5 shrink-0" />
        Medium
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 whitespace-nowrap">
      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
      Low
    </span>
  );
}

export function VerdictText({ verdict }: { verdict: string }) {
  const lower = verdict.toLowerCase();
  const isDanger = lower.includes('phishing') || lower.includes('malicious') || lower.includes('high risk') || lower.includes('anomaly detected');
  const isWarn = lower.includes('suspicious');
  if (isDanger) {
    return <span className="text-red-400 font-medium whitespace-nowrap">{verdict}</span>;
  }
  if (isWarn) {
    return <span className="text-amber-400 font-medium whitespace-nowrap">{verdict}</span>;
  }
  return <span className="text-emerald-400 font-medium whitespace-nowrap">{verdict}</span>;
}

export function formatShortDate(iso: string): string {
  if (!iso) return '—';
  const normalized = iso.includes('T') ? iso : iso.replace(' ', 'T') + 'Z';
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 16);
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
