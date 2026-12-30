import { db, generateReportId } from '../database.ts';

export type ThreatCategory =
  | 'Phishing'
  | 'Malicious Email'
  | 'Suspicious File'
  | 'Network Anomaly'
  | 'Unknown Threat';

export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export function severityFromRisk(riskScore: number): SeverityLevel {
  if (riskScore >= 82) return 'CRITICAL';
  if (riskScore >= 60) return 'HIGH';
  if (riskScore >= 30) return 'MEDIUM';
  return 'LOW';
}

export function recommendedActionFor(category: ThreatCategory, severity: SeverityLevel): string {
  if (severity === 'LOW') {
    return 'No immediate containment needed. Retain scan evidence for audit logging and continue routine monitoring.';
  }
  switch (category) {
    case 'Phishing':
      return severity === 'CRITICAL'
        ? 'Block the domain at the DNS/proxy gateway immediately, purge related links from mail logs, and reset credentials for any exposed accounts.'
        : 'Add the URL to the blocklist pending analyst review and warn users not to enter credentials on the destination site.';
    case 'Malicious Email':
      return severity === 'CRITICAL'
        ? 'Quarantine the message across all mailboxes, block sender domain/IP, revoke active sessions if links were clicked, and escalate to incident response.'
        : 'Move the email to quarantine, verify sender authenticity out-of-band, and inspect any embedded links or attachments.';
    case 'Suspicious File':
      return severity === 'CRITICAL'
        ? 'Isolate the host immediately, block the SHA-256 hash in endpoint protection, and avoid executing or redistributing the binary.'
        : 'Keep the file quarantined, run secondary sandbox detonation in an isolated lab, and verify vendor signature.';
    case 'Network Anomaly':
      return severity === 'CRITICAL'
        ? 'Rate-limit or block flagged external source IPs at the perimeter firewall, capture endpoint triage logs, and inspect targeted destination services.'
        : 'Review firewall rules for flagged destination ports and correlate source IP activity with authentication logs.';
    default:
      return 'Assign an analyst to inspect the raw indicators and correlate against internal asset telemetry.';
  }
}

export function classifyAndRecordScan(params: {
  userId: number | null;
  scanType: 'url' | 'email' | 'file' | 'network';
  sourceScanId: number;
  targetLabel: string;
  verdict: string;
  riskScore: number;
  confidence: number;
  detectionSource: string;
  indicators: string[];
  explanation: string;
  isDemo?: number;
}) {
  const categoryMap: Record<'url' | 'email' | 'file' | 'network', ThreatCategory> = {
    url: 'Phishing',
    email: 'Malicious Email',
    file: 'Suspicious File',
    network: 'Network Anomaly',
  };

  const category = categoryMap[params.scanType] ?? 'Unknown Threat';
  const severity = severityFromRisk(params.riskScore);
  const recommendedAction = recommendedActionFor(category, severity);
  const isDemo = params.isDemo ?? 0;

  const threatRes = db.prepare(`
    INSERT INTO threat_records (
      user_id, scan_type, source_scan_id, target_label, category, severity,
      risk_score, confidence, detection_source, verdict, indicators_json,
      explanation, recommended_action, is_demo
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    params.userId,
    params.scanType,
    params.sourceScanId,
    params.targetLabel.slice(0, 260),
    category,
    severity,
    params.riskScore,
    params.confidence,
    params.detectionSource,
    params.verdict,
    JSON.stringify(params.indicators),
    params.explanation,
    recommendedAction,
    isDemo
  );
  const threatRecordId = Number(threatRes.lastInsertRowid);

  const reportId = generateReportId(params.scanType);
  db.prepare(`
    INSERT INTO scan_history (
      user_id, report_id, scan_type, source_scan_id, threat_record_id,
      target_label, verdict, severity, risk_score, is_demo
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    params.userId,
    reportId,
    params.scanType,
    params.sourceScanId,
    threatRecordId,
    params.targetLabel.slice(0, 260),
    params.verdict,
    severity,
    params.riskScore,
    isDemo
  );

  // Auto-generate security alert based on configured threshold setting
  const thresholdRow = db.prepare(`SELECT value FROM app_settings WHERE key = 'auto_alert_threshold'`).get() as { value: string } | undefined;
  const rank: Record<SeverityLevel, number> = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const threshold = (thresholdRow?.value as SeverityLevel) || 'MEDIUM';
  let alertId: number | null = null;

  if (rank[severity] >= (rank[threshold] ?? 2) || params.riskScore >= 30) {
    const title = `${severity} ${category}: ${params.verdict}`;
    const message = `${params.targetLabel.slice(0, 140)} scored ${params.riskScore}/100 via ${params.detectionSource}. ${params.indicators[0] || ''}`.trim();
    const alertRes = db.prepare(`
      INSERT INTO security_alerts (threat_record_id, title, message, category, severity, is_read)
      VALUES (?, ?, ?, ?, ?, 0)
    `).run(threatRecordId, title, message, category, severity);
    alertId = Number(alertRes.lastInsertRowid);
  }

  return {
    reportId,
    threatRecordId,
    alertId,
    category,
    severity,
    recommendedAction,
  };
}
