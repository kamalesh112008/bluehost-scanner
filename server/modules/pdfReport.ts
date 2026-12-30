import PDFDocument from 'pdfkit';

const NAVY = '#060D1F';
const PANEL = '#0F1C36';
const ELECTRIC = '#2563EB';
const CYAN = '#06B6D4';
const TEXT_DARK = '#0F172A';
const TEXT_MUTED = '#475569';
const BORDER = '#CBD5E1';

function severityColor(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return '#DC2626';
    case 'HIGH':
      return '#EA580C';
    case 'MEDIUM':
      return '#D97706';
    default:
      return '#16A34A';
  }
}

function drawShieldLogo(doc: PDFKit.PDFDocument, x: number, y: number, size: number) {
  doc.save();
  const s = size / 32;
  doc
    .moveTo(x + 16 * s, y + 2 * s)
    .lineTo(x + 28 * s, y + 7 * s)
    .lineTo(x + 28 * s, y + 16 * s)
    .quadraticCurveTo(x + 28 * s, y + 25 * s, x + 16 * s, y + 30 * s)
    .quadraticCurveTo(x + 4 * s, y + 25 * s, x + 4 * s, y + 16 * s)
    .lineTo(x + 4 * s, y + 7 * s)
    .closePath()
    .lineWidth(2)
    .strokeColor(CYAN)
    .fillColor(PANEL)
    .fillAndStroke();

  // Inner keyhole / scanner line
  doc.circle(x + 16 * s, y + 14 * s, 3.2 * s).fillColor('#FFFFFF').fill();
  doc.rect(x + 14.6 * s, y + 16 * s, 2.8 * s, 5.5 * s).fillColor('#FFFFFF').fill();
  doc
    .moveTo(x + 7 * s, y + 12 * s)
    .lineTo(x + 25 * s, y + 12 * s)
    .lineWidth(1.2)
    .strokeColor(CYAN)
    .stroke();
  doc.restore();
}

function drawHeader(doc: PDFKit.PDFDocument, title: string, subtitle: string, reportId: string) {
  doc.rect(0, 0, doc.page.width, 108).fill(NAVY);
  doc.rect(0, 104, doc.page.width, 4).fill(CYAN);

  drawShieldLogo(doc, 42, 32, 42);

  doc.fillColor('#FFFFFF').font('Helvetica-Bold').fontSize(18).text('BLUEHOST SCANNER', 98, 34);
  doc.fillColor(CYAN).font('Helvetica').fontSize(9).text('AI-POWERED MULTI-LAYER CYBER THREAT DETECTION', 98, 56);
  doc.fillColor('#CBD5E1').font('Helvetica').fontSize(10).text(title, 98, 74);

  doc.fillColor('#94A3B8').font('Helvetica').fontSize(8).text('REPORT ID', doc.page.width - 210, 36, { width: 168, align: 'right' });
  doc.fillColor('#FFFFFF').font('Helvetica-Bold').fontSize(9.5).text(reportId, doc.page.width - 210, 49, { width: 168, align: 'right' });
  doc.fillColor('#94A3B8').font('Helvetica').fontSize(8).text(subtitle, doc.page.width - 210, 68, { width: 168, align: 'right' });

  doc.y = 128;
}

function drawFooter(doc: PDFKit.PDFDocument) {
  const y = doc.page.height - 42;
  doc.moveTo(42, y - 6).lineTo(doc.page.width - 42, y - 6).lineWidth(0.6).strokeColor(BORDER).stroke();
  doc.fillColor(TEXT_MUTED).font('Helvetica').fontSize(8).text(
    'BLUEHOST SCANNER · Generated Security Assessment Report · Demonstration ML models are trained on documented synthetic datasets.',
    42,
    y,
    { width: doc.page.width - 140 }
  );
  doc.text(`UTC ${new Date().toISOString().slice(0, 19).replace('T', ' ')}`, doc.page.width - 180, y, {
    width: 138,
    align: 'right',
  });
}

function drawSectionTitle(doc: PDFKit.PDFDocument, text: string) {
  if (doc.y > doc.page.height - 120) {
    doc.addPage();
    doc.y = 48;
  }
  doc.moveDown(0.5);
  doc.fillColor(NAVY).font('Helvetica-Bold').fontSize(11).text(text, 42);
  doc.moveTo(42, doc.y + 2).lineTo(doc.page.width - 42, doc.y + 2).lineWidth(1).strokeColor(ELECTRIC).stroke();
  doc.moveDown(0.6);
}

export interface IndividualPdfPayload {
  reportId: string;
  scanType: string;
  createdAt: string;
  targetLabel: string;
  verdict: string;
  category: string;
  severity: string;
  riskScore: number;
  confidence: number;
  detectionSource: string;
  indicators: string[];
  explanation: string;
  recommendedAction: string;
  extraDetails: Array<[string, string]>;
}

export function buildIndividualScanPdf(payload: IndividualPdfPayload): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: 'A4', margin: 42 });
    const chunks: Buffer[] = [];
    doc.on('data', (c: Buffer) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    drawHeader(doc, 'Individual Security Scan Report', `Scan Type: ${payload.scanType.toUpperCase()}`, payload.reportId);

    // Summary card
    const cardTop = doc.y;
    doc.roundedRect(42, cardTop, doc.page.width - 84, 92, 6).fillAndStroke('#F8FAFC', BORDER);

    const sevCol = severityColor(payload.severity);
    doc.fillColor(TEXT_MUTED).font('Helvetica-Bold').fontSize(8).text('VERDICT', 58, cardTop + 14);
    doc.fillColor(TEXT_DARK).font('Helvetica-Bold').fontSize(15).text(payload.verdict, 58, cardTop + 26, { width: 220 });

    doc.fillColor(TEXT_MUTED).font('Helvetica-Bold').fontSize(8).text('CATEGORY', 290, cardTop + 14);
    doc.fillColor(TEXT_DARK).font('Helvetica').fontSize(11).text(payload.category, 290, cardTop + 28, { width: 120 });

    doc.fillColor(TEXT_MUTED).font('Helvetica-Bold').fontSize(8).text('SEVERITY', 420, cardTop + 14);
    doc.fillColor(sevCol).font('Helvetica-Bold').fontSize(12).text(payload.severity, 420, cardTop + 27);

    // Risk score bar
    doc.fillColor(TEXT_MUTED).font('Helvetica-Bold').fontSize(8).text(`RISK SCORE: ${payload.riskScore} / 100`, 58, cardTop + 58);
    doc.roundedRect(58, cardTop + 70, 320, 8, 4).fill('#E2E8F0');
    const barWidth = Math.max(8, (Math.min(100, payload.riskScore) / 100) * 320);
    doc.roundedRect(58, cardTop + 70, barWidth, 8, 4).fill(sevCol);

    doc.fillColor(TEXT_MUTED).font('Helvetica').fontSize(8).text(`Model Confidence: ${payload.confidence.toFixed(1)}% (heuristic/demo)`, 400, cardTop + 66, {
      width: 140,
      align: 'right',
    });

    doc.y = cardTop + 108;

    drawSectionTitle(doc, 'Scan Metadata & Input Details');
    const rows: Array<[string, string]> = [
      ['Target / Input', payload.targetLabel],
      ['Scan Date (UTC)', payload.createdAt],
      ['Detection Source', payload.detectionSource],
      ['Classification Engine', 'BLUEHOST Centralized Threat Classifier'],
      ...payload.extraDetails,
    ];

    for (const [label, value] of rows) {
      if (doc.y > doc.page.height - 90) {
        doc.addPage();
        doc.y = 48;
      }
      const startY = doc.y;
      doc.fillColor(TEXT_MUTED).font('Helvetica-Bold').fontSize(8.5).text(label, 48, startY, { width: 145 });
      doc.fillColor(TEXT_DARK).font('Helvetica').fontSize(9).text(String(value || '—'), 200, startY, { width: doc.page.width - 248 });
      doc.moveDown(0.35);
      doc.moveTo(42, doc.y).lineTo(doc.page.width - 42, doc.y).lineWidth(0.4).strokeColor('#E2E8F0').stroke();
      doc.moveDown(0.3);
    }

    drawSectionTitle(doc, 'Detected Threat Indicators');
    if (payload.indicators.length === 0) {
      doc.fillColor(TEXT_MUTED).font('Helvetica-Oblique').fontSize(9.5).text('No suspicious indicators were triggered during static/ML inspection.', 48);
    } else {
      for (const ind of payload.indicators) {
        if (doc.y > doc.page.height - 76) {
          doc.addPage();
          doc.y = 48;
        }
        doc.fillColor(sevCol).font('Helvetica-Bold').fontSize(9.5).text('•', 48, doc.y, { continued: true });
        doc.fillColor(TEXT_DARK).font('Helvetica').fontSize(9.5).text(`  ${ind}`, { width: doc.page.width - 102 });
        doc.moveDown(0.25);
      }
    }

    drawSectionTitle(doc, 'AI Analysis Explanation');
    doc.fillColor(TEXT_DARK).font('Helvetica').fontSize(9.5).text(payload.explanation, 48, doc.y, {
      width: doc.page.width - 96,
      lineGap: 3,
    });

    drawSectionTitle(doc, 'Recommended Defensive Action');
    const actionTop = doc.y + 2;
    const actionHeight = Math.max(48, doc.heightOfString(payload.recommendedAction, { width: doc.page.width - 116 }) + 22);
    doc.roundedRect(42, actionTop, doc.page.width - 84, actionHeight, 5).fillAndStroke('#EFF6FF', '#BFDBFE');
    doc.fillColor('#1E3A8A').font('Helvetica-Bold').fontSize(9.5).text(payload.recommendedAction, 56, actionTop + 11, {
      width: doc.page.width - 112,
      lineGap: 3,
    });
    doc.y = actionTop + actionHeight + 16;

    doc.fillColor(TEXT_MUTED).font('Helvetica-Oblique').fontSize(8).text(
      'Note: Risk scores combine rule-based security indicators with demonstration ML model outputs trained on documented synthetic datasets and should not be interpreted as calibrated production probabilities.',
      42,
      doc.y,
      { width: doc.page.width - 84 }
    );

    drawFooter(doc);
    doc.end();
  });
}

export interface SummaryPdfPayload {
  reportId: string;
  organization: string;
  stats: {
    totalScans: number;
    threatsDetected: number;
    safeFiles: number;
    phishingUrls: number;
    maliciousEmails: number;
    networkAnomalies: number;
  };
  severityBreakdown: Record<string, number>;
  recentThreats: Array<{
    created_at: string;
    category: string;
    severity: string;
    risk_score: number;
    target_label: string;
    verdict: string;
  }>;
  models: Array<{
    model_name: string;
    algorithm: string;
    accuracy: number;
    precision_score: number;
    recall_score: number;
    f1_score: number;
  }>;
}

export function buildSummaryPdf(payload: SummaryPdfPayload): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: 'A4', margin: 42 });
    const chunks: Buffer[] = [];
    doc.on('data', (c: Buffer) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    drawHeader(doc, 'Executive Security Summary Report', payload.organization, payload.reportId);

    drawSectionTitle(doc, 'Platform Threat Overview');
    const metrics = [
      ['Total Scans', String(payload.stats.totalScans)],
      ['Threats Detected', String(payload.stats.threatsDetected)],
      ['Safe Files', String(payload.stats.safeFiles)],
      ['Phishing URLs', String(payload.stats.phishingUrls)],
      ['Malicious Emails', String(payload.stats.maliciousEmails)],
      ['Network Anomalies', String(payload.stats.networkAnomalies)],
    ];

    const colW = (doc.page.width - 104) / 3;
    metrics.forEach(([label, val], idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      const x = 42 + col * (colW + 10);
      const y = doc.y + row * 56;
      doc.roundedRect(x, y, colW, 46, 5).fillAndStroke('#F8FAFC', BORDER);
      doc.fillColor(TEXT_MUTED).font('Helvetica-Bold').fontSize(7.5).text(label.toUpperCase(), x + 12, y + 10);
      doc.fillColor(NAVY).font('Helvetica-Bold').fontSize(16).text(val, x + 12, y + 22);
    });
    doc.y += 120;

    drawSectionTitle(doc, 'Severity Distribution');
    const sevOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
    const total = Math.max(1, sevOrder.reduce((s, k) => s + (payload.severityBreakdown[k] ?? 0), 0));
    for (const s of sevOrder) {
      const count = payload.severityBreakdown[s] ?? 0;
      const y = doc.y;
      doc.fillColor(severityColor(s)).font('Helvetica-Bold').fontSize(8.5).text(s, 48, y, { width: 70 });
      doc.roundedRect(122, y + 2, 320, 8, 4).fill('#E2E8F0');
      doc.roundedRect(122, y + 2, Math.max(4, (count / total) * 320), 8, 4).fill(severityColor(s));
      doc.fillColor(TEXT_DARK).font('Helvetica').fontSize(8.5).text(`${count} (${((count / total) * 100).toFixed(0)}%)`, 454, y, { width: 90, align: 'right' });
      doc.moveDown(0.75);
    }

    drawSectionTitle(doc, 'Demonstration ML Model Performance');
    for (const m of payload.models) {
      if (doc.y > doc.page.height - 90) {
        doc.addPage();
        doc.y = 48;
      }
      doc.fillColor(TEXT_DARK).font('Helvetica-Bold').fontSize(9.5).text(m.model_name, 48);
      doc.fillColor(TEXT_MUTED).font('Helvetica').fontSize(8.2).text(
        `${m.algorithm}  ·  Accuracy: ${(m.accuracy * 100).toFixed(1)}%  ·  Precision: ${(m.precision_score * 100).toFixed(1)}%  ·  Recall: ${(m.recall_score * 100).toFixed(1)}%  ·  F1: ${(m.f1_score * 100).toFixed(1)}%`,
        48
      );
      doc.moveDown(0.5);
    }

    drawSectionTitle(doc, 'Recent High-Priority Incidents');
    if (payload.recentThreats.length === 0) {
      doc.fillColor(TEXT_MUTED).font('Helvetica-Oblique').fontSize(9).text('No incidents recorded yet.', 48);
    } else {
      for (const t of payload.recentThreats.slice(0, 12)) {
        if (doc.y > doc.page.height - 76) {
          doc.addPage();
          doc.y = 48;
        }
        const y = doc.y;
        doc.fillColor(severityColor(t.severity)).font('Helvetica-Bold').fontSize(8).text(t.severity, 48, y, { width: 58 });
        doc.fillColor(TEXT_DARK).font('Helvetica-Bold').fontSize(8.5).text(t.category, 108, y, { width: 98 });
        doc.fillColor(TEXT_DARK).font('Helvetica').fontSize(8.3).text(t.target_label.slice(0, 52), 208, y, { width: 245 });
        doc.fillColor(TEXT_MUTED).font('Helvetica-Bold').fontSize(8.3).text(`${t.risk_score}/100`, 462, y, { width: 82, align: 'right' });
        doc.moveDown(0.55);
      }
    }

    drawFooter(doc);
    doc.end();
  });
}

export function buildThreatHistoryPdf(
  reportId: string,
  threats: Array<{
    created_at: string;
    category: string;
    severity: string;
    risk_score: number;
    verdict: string;
    target_label: string;
    recommended_action: string;
  }>
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: 'A4', margin: 42 });
    const chunks: Buffer[] = [];
    doc.on('data', (c: Buffer) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    drawHeader(doc, 'Threat History Audit Report', `Records: ${threats.length}`, reportId);
    drawSectionTitle(doc, 'Chronological Threat Records');

    if (threats.length === 0) {
      doc.fillColor(TEXT_MUTED).font('Helvetica-Oblique').fontSize(9.5).text('No threat records exist in the database yet.', 48);
    } else {
      for (const t of threats.slice(0, 45)) {
        if (doc.y > doc.page.height - 96) {
          doc.addPage();
          doc.y = 48;
        }
        const sev = severityColor(t.severity);
        doc.fillColor(sev).font('Helvetica-Bold').fontSize(8.5).text(`[${t.severity}] `, 48, doc.y, { continued: true });
        doc.fillColor(NAVY).font('Helvetica-Bold').fontSize(9).text(`${t.category} — ${t.verdict} (Risk ${t.risk_score}/100)`);
        doc.fillColor(TEXT_DARK).font('Helvetica').fontSize(8.5).text(`Target: ${t.target_label}  ·  ${t.created_at}`, 56, doc.y, {
          width: doc.page.width - 104,
        });
        doc.fillColor(TEXT_MUTED).font('Helvetica-Oblique').fontSize(8).text(`Action: ${t.recommended_action}`, 56, doc.y, {
          width: doc.page.width - 104,
        });
        doc.moveDown(0.5);
        doc.moveTo(42, doc.y).lineTo(doc.page.width - 42, doc.y).lineWidth(0.35).strokeColor('#E2E8F0').stroke();
        doc.moveDown(0.35);
      }
    }

    drawFooter(doc);
    doc.end();
  });
}
