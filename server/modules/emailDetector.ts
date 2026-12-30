import fs from 'node:fs';
import path from 'node:path';
import { computeMetrics, db } from '../database.ts';
import { parseCsvObjects } from '../utils/csv.ts';
import { analyzeUrl } from './urlDetector.ts';

interface LogisticModel {
  vocab: Map<string, number>;
  idf: number[];
  weights: number[];
  bias: number;
}

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'that', 'this', 'with', 'you', 'your', 'from', 'have', 'will', 'are',
  'was', 'were', 'not', 'but', 'our', 'can', 'has', 'been', 'all', 'any', 'into', 'out',
  'please', 'about', 'more', 'there', 'their', 'they', 'them', 'who', 'what', 'when',
]);

function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/https?:\/\/\S+/g, ' urltoken ')
    .replace(/[^a-z0-9$]+/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length >= 2 && !STOP_WORDS.has(w));
}

function sigmoid(z: number): number {
  if (z > 35) return 1;
  if (z < -35) return 0;
  return 1 / (1 + Math.exp(-z));
}

function buildTfidfVector(tokens: string[], model: { vocab: Map<string, number>; idf: number[] }): Map<number, number> {
  const counts = new Map<number, number>();
  for (const t of tokens) {
    const idx = model.vocab.get(t);
    if (idx !== undefined) counts.set(idx, (counts.get(idx) ?? 0) + 1);
  }
  const vec = new Map<number, number>();
  let normSq = 0;
  for (const [idx, count] of counts.entries()) {
    const val = (1 + Math.log(count)) * model.idf[idx];
    vec.set(idx, val);
    normSq += val * val;
  }
  const norm = Math.sqrt(normSq);
  if (norm > 0) {
    for (const [idx, val] of vec.entries()) vec.set(idx, val / norm);
  }
  return vec;
}

function createRng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

let emailModel: LogisticModel | null = null;

export function trainEmailModel() {
  const csvPath = path.resolve(process.cwd(), 'data', 'emails_sample.csv');
  const rows = parseCsvObjects(fs.readFileSync(csvPath, 'utf-8'));

  const docs = rows.map((r) => ({
    tokens: tokenize(`${r.subject ?? ''} ${r.subject ?? ''} ${r.sender ?? ''} ${r.body ?? ''}`),
    label: Number(r.label) === 1 ? 1 : 0,
  }));

  const rng = createRng(99123);
  for (let i = docs.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [docs[i], docs[j]] = [docs[j], docs[i]];
  }

  const splitIdx = Math.floor(docs.length * 0.75);
  const train = docs.slice(0, splitIdx);
  const test = docs.slice(splitIdx);

  // Build vocabulary from training split only (prevents data leakage)
  const df = new Map<string, number>();
  for (const d of train) {
    const seen = new Set(d.tokens);
    for (const tok of seen) {
      df.set(tok, (df.get(tok) ?? 0) + 1);
    }
  }

  const vocab = new Map<string, number>();
  const idf: number[] = [];
  for (const [tok, count] of df.entries()) {
    if (count >= 1) {
      vocab.set(tok, idf.length);
      idf.push(Math.log((train.length + 1) / (count + 1)) + 1);
    }
  }

  const weights = new Array<number>(vocab.size).fill(0);
  let bias = 0;
  const trainVecs = train.map((d) => ({
    x: buildTfidfVector(d.tokens, { vocab, idf }),
    y: d.label,
  }));

  const epochs = 180;
  const lr = 0.85;
  const l2 = 0.002;
  for (let e = 0; e < epochs; e++) {
    const grads = new Array<number>(vocab.size).fill(0);
    let gradB = 0;
    for (const sample of trainVecs) {
      let z = bias;
      for (const [idx, val] of sample.x.entries()) z += weights[idx] * val;
      const err = sigmoid(z) - sample.y;
      gradB += err;
      for (const [idx, val] of sample.x.entries()) grads[idx] += err * val;
    }
    const n = trainVecs.length;
    bias -= lr * (gradB / n);
    for (let i = 0; i < weights.length; i++) {
      weights[i] -= lr * (grads[i] / n + l2 * weights[i]);
    }
  }

  emailModel = { vocab, idf, weights, bias };

  const yTrue = test.map((d) => d.label);
  const yPred = test.map((d) => {
    const vec = buildTfidfVector(d.tokens, { vocab, idf });
    let z = bias;
    for (const [idx, val] of vec.entries()) z += weights[idx] * val;
    return sigmoid(z) >= 0.5 ? 1 : 0;
  });

  const metrics = computeMetrics(yTrue, yPred);

  db.prepare(`
    INSERT INTO ml_models_meta (
      model_key, model_name, algorithm, dataset_name, is_synthetic_demo,
      train_samples, test_samples, accuracy, precision_score, recall_score, f1_score,
      confusion_matrix_json, trained_at
    ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
    ON CONFLICT(model_key) DO UPDATE SET
      train_samples=excluded.train_samples,
      test_samples=excluded.test_samples,
      accuracy=excluded.accuracy,
      precision_score=excluded.precision_score,
      recall_score=excluded.recall_score,
      f1_score=excluded.f1_score,
      confusion_matrix_json=excluded.confusion_matrix_json,
      trained_at=excluded.trained_at
  `).run(
    'email_tfidf_lr',
    'Malicious Email Classifier',
    'TF-IDF Vectorizer + Logistic Regression (L2)',
    'data/emails_sample.csv (synthetic demo)',
    train.length,
    test.length,
    metrics.accuracy,
    metrics.precision,
    metrics.recall,
    metrics.f1,
    JSON.stringify(metrics.confusionMatrix)
  );

  return metrics;
}

export function parseEmlContent(raw: string): {
  subject: string;
  sender: string;
  replyTo: string;
  body: string;
} {
  const splitIdx = raw.search(/\r?\n\r?\n/);
  const headerBlock = splitIdx >= 0 ? raw.slice(0, splitIdx) : raw;
  const bodyBlock = splitIdx >= 0 ? raw.slice(splitIdx).trim() : '';

  const unfolded = headerBlock.replace(/\r?\n[ \t]+/g, ' ');
  const headers = new Map<string, string>();
  for (const line of unfolded.split(/\r?\n/)) {
    const colon = line.indexOf(':');
    if (colon > 0) {
      const k = line.slice(0, colon).trim().toLowerCase();
      const v = line.slice(colon + 1).trim();
      if (!headers.has(k)) headers.set(k, v);
    }
  }

  // Strip basic HTML tags safely as plain text for inspection
  const cleanedBody = bodyBlock
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  return {
    subject: headers.get('subject') ?? '(No Subject)',
    sender: headers.get('from') ?? '(Unknown Sender)',
    replyTo: headers.get('reply-to') ?? '',
    body: cleanedBody.slice(0, 15000),
  };
}

const URGENCY_PATTERNS: Array<{ re: RegExp; label: string }> = [
  { re: /\b(urgent|immediately|right now|within \d+ hours|final notice|expires? today|action required)\b/i, label: 'Urgency or countdown pressure language' },
  { re: /\b(suspended|locked|disabled|terminated|forfeited|frozen|compromised|unauthorized access)\b/i, label: 'Account suspension or threat framing' },
  { re: /\b(password|seed phrase|recovery phrase|cvv|ssn|social security|routing number|pin|2fa backup|credit card|debit card)\b/i, label: 'Requests sensitive credentials or financial data' },
  { re: /\b(wire transfer|gift cards?|bitcoin|crypto|wallet drain|redemption codes?|keep this confidential|do not call)\b/i, label: 'High-risk payment or BEC coercion pattern' },
  { re: /\b(verify your account|confirm your identity|click here|download and run|re-authenticate|update your billing)\b/i, label: 'Direct phishing call-to-action' },
  { re: /\b(congratulations|grand prize|winner|randomly selected|free gift|tax refund|claim your)\b/i, label: 'Reward lure or refund scam pattern' },
  { re: /\.(exe|bat|cmd|ps1|scr|js|vbs|zip)\b/i, label: 'References potentially executable attachment type' },
];

function extractDomain(address: string): string {
  const m = address.match(/@([a-zA-Z0-9.-]+)/);
  return m ? m[1].toLowerCase() : '';
}

export function analyzeEmail(input: {
  subject: string;
  sender: string;
  replyTo?: string;
  body: string;
  sourceType?: 'paste' | 'eml';
}) {
  if (!emailModel) trainEmailModel();

  const subject = (input.subject ?? '').trim().slice(0, 500);
  const sender = (input.sender ?? '').trim().slice(0, 320);
  const replyTo = (input.replyTo ?? '').trim().slice(0, 320);
  const body = (input.body ?? '').trim().slice(0, 15000);
  const combined = `${subject} ${subject} ${sender} ${body}`;

  const tokens = tokenize(combined);
  const vec = buildTfidfVector(tokens, emailModel!);
  let z = emailModel!.bias;
  for (const [idx, val] of vec.entries()) z += emailModel!.weights[idx] * val;
  const mlProb = sigmoid(z);

  const indicators: string[] = [];
  let heuristicBoost = 0;

  for (const rule of URGENCY_PATTERNS) {
    if (rule.re.test(combined)) {
      indicators.push(rule.label);
      heuristicBoost += 14;
    }
  }

  const senderDomain = extractDomain(sender);
  const replyDomain = extractDomain(replyTo);
  if (senderDomain && replyDomain && senderDomain !== replyDomain) {
    indicators.push(`Reply-To domain (${replyDomain}) differs from sender domain (${senderDomain})`);
    heuristicBoost += 18;
  }
  if (senderDomain && /\.(xyz|top|tk|cf|ml|ga|gq|click|zip|ru|club|info)$/i.test(senderDomain)) {
    indicators.push(`Sender uses high-risk domain TLD (${senderDomain})`);
    heuristicBoost += 16;
  }
  if (/ceo|director|exec|payroll|helpdesk|admin|security|support/i.test(sender) && /(gmail\.com|yahoo\.com|hotmail\.com|outlook\.com)$/i.test(senderDomain)) {
    indicators.push('Role impersonation using free consumer email provider');
    heuristicBoost += 20;
  }

  const urlRegex = /https?:\/\/[^\s"'<>)]+/gi;
  const foundUrls = [...new Set((body.match(urlRegex) ?? []).slice(0, 6))];
  const urlFindings: Array<{ url: string; verdict: string; riskScore: number }> = [];
  let maxUrlRisk = 0;
  for (const u of foundUrls) {
    try {
      const res = analyzeUrl(u);
      urlFindings.push({ url: res.url, verdict: res.verdict, riskScore: res.riskScore });
      if (res.riskScore > maxUrlRisk) maxUrlRisk = res.riskScore;
    } catch {
      // Skip unparseable URL fragments
    }
  }
  if (maxUrlRisk >= 60) {
    indicators.push(`Embedded high-risk phishing link detected (URL risk ${maxUrlRisk}/100)`);
    heuristicBoost += 22;
  } else if (maxUrlRisk >= 35) {
    indicators.push(`Embedded suspicious link detected (URL risk ${maxUrlRisk}/100)`);
    heuristicBoost += 10;
  }

  const riskScore = Math.min(100, Math.round(mlProb * 68 + Math.min(heuristicBoost, 100) * 0.4));
  let verdict: 'Safe Email' | 'Suspicious Email' | 'Malicious Email' = 'Safe Email';
  if (riskScore >= 60) verdict = 'Malicious Email';
  else if (riskScore >= 32) verdict = 'Suspicious Email';

  const confidence = Number((Math.max(mlProb, 1 - mlProb) * 100).toFixed(1));
  const explanation =
    verdict === 'Malicious Email'
      ? `TF-IDF + Logistic Regression scored this message ${(mlProb * 100).toFixed(0)}% malicious, reinforced by ${indicators.length} phishing/impersonation indicator(s). Do not click links, open attachments, or respond with credentials.`
      : verdict === 'Suspicious Email'
      ? `Message contains ${indicators.length} warning indicator(s) (risk score ${riskScore}/100). Independently verify the sender before taking any requested action.`
      : `Text classification and header checks found minimal threat signals (risk score ${riskScore}/100).`;

  return {
    subject: subject || '(No Subject)',
    sender: sender || '(Unknown Sender)',
    replyTo,
    bodyExcerpt: body.slice(0, 420),
    sourceType: input.sourceType ?? 'paste',
    verdict,
    riskScore,
    confidence,
    modelScore: Number((mlProb * 100).toFixed(1)),
    indicators,
    extractedUrls: urlFindings,
    explanation,
    analyzedAt: new Date().toISOString(),
  };
}
