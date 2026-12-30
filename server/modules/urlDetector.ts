import fs from 'node:fs';
import path from 'node:path';
import { computeMetrics, db } from '../database.ts';
import { parseCsvObjects } from '../utils/csv.ts';

export interface UrlFeatures {
  urlLength: number;
  hostLength: number;
  dotCount: number;
  hyphenCount: number;
  digitCount: number;
  slashCount: number;
  queryParamCount: number;
  subdomainDepth: number;
  hasIpHost: number;
  hasAtSymbol: number;
  usesHttps: number;
  suspiciousTld: number;
  suspiciousKeywordCount: number;
  isShortener: number;
  hasPunycode: number;
  hostEntropy: number;
  hasDoubleExtensionPath: number;
  hasBrandSpoofPattern: number;
}

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'tk', 'cf', 'ml', 'ga', 'gq', 'click', 'zip', 'club', 'info', 'biz', 'ru', 'cc', 'pw', 'work', 'support',
]);

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly',
]);

const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'verify', 'update', 'secure', 'account', 'bank', 'paypal', 'password',
  'confirm', 'wallet', 'seed', 'billing', 'suspended', 'urgent', 'refund', 'invoice',
  'token', 'oauth', 'reset', 'unlock', 'kyc', 'bonus', 'airdrop', 'claim', 'alert',
  'checkpoint', 'auth', 'reauth', 'webmail', 'credential', 'payroll', 'tax', 'parcel',
];

const BRAND_NAMES = [
  'paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix', 'chase', 'wellsfargo',
  'bankofamerica', 'dhl', 'fedex', 'usps', 'irs', 'coinbase', 'binance', 'github',
  'dropbox', 'onedrive', 'docusign', 'stripe', 'linkedin', 'instagram', 'facebook',
  'discord', 'steam', 'okta', 'salesforce', 'slack', 'zoom', 'paypa1', 'rnicrosoft', 'g00gle', 'amaz0n',
];

function shannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(3));
}

function isIpLiteral(hostname: string): boolean {
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  if (ipv4.test(hostname)) {
    return hostname.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255);
  }
  return hostname.startsWith('[') && hostname.endsWith(']');
}

export function extractUrlFeatures(rawUrl: string): {
  normalizedUrl: string;
  parsed: URL;
  features: UrlFeatures;
  vector: number[];
  indicators: string[];
} {
  let candidate = rawUrl.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
    candidate = `http://${candidate}`;
  }
  const parsed = new URL(candidate);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are supported for static inspection.');
  }

  const lower = parsed.href.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  const pathAndQuery = (parsed.pathname + parsed.search).toLowerCase();
  const hostParts = host.split('.').filter(Boolean);
  const tld = hostParts.length > 0 ? hostParts[hostParts.length - 1] : '';
  const subdomainDepth = isIpLiteral(host) ? 0 : Math.max(0, hostParts.length - 2);

  let keywordHits = 0;
  const matchedKeywords: string[] = [];
  for (const kw of SUSPICIOUS_KEYWORDS) {
    if (lower.includes(kw)) {
      keywordHits++;
      if (matchedKeywords.length < 6) matchedKeywords.push(kw);
    }
  }

  const hasIp = isIpLiteral(host) ? 1 : 0;
  const hasAt = rawUrl.includes('@') ? 1 : 0;
  const usesHttps = parsed.protocol === 'https:' ? 1 : 0;
  const suspiciousTld = SUSPICIOUS_TLDS.has(tld) ? 1 : 0;
  const isShortener = SHORTENERS.has(host) ? 1 : 0;
  const hasPunycode = host.includes('xn--') ? 1 : 0;
  const hasDoubleExt = /\.(pdf|docx?|xlsx?|jpg|png)\.(exe|bat|cmd|ps1|scr|zip|js)$/i.test(parsed.pathname) ? 1 : 0;
  const entropy = shannonEntropy(host);

  let hasBrandSpoof = 0;
  const matchedBrands: string[] = [];
  for (const b of BRAND_NAMES) {
    if (host.includes(b)) {
      const canonical = host === `${b}.com` || host.endsWith(`.${b}.com`) || host === `${b}.org` || host.endsWith(`.${b}.org`);
      if (!canonical || /\d/.test(b) || b.includes('rn')) {
        hasBrandSpoof = 1;
        matchedBrands.push(b);
      }
    }
  }

  const features: UrlFeatures = {
    urlLength: parsed.href.length,
    hostLength: host.length,
    dotCount: (parsed.href.match(/\./g) ?? []).length,
    hyphenCount: (host.match(/-/g) ?? []).length,
    digitCount: (host.match(/\d/g) ?? []).length,
    slashCount: (parsed.pathname.match(/\//g) ?? []).length,
    queryParamCount: [...parsed.searchParams.keys()].length,
    subdomainDepth,
    hasIpHost: hasIp,
    hasAtSymbol: hasAt,
    usesHttps,
    suspiciousTld,
    suspiciousKeywordCount: keywordHits,
    isShortener,
    hasPunycode,
    hostEntropy: entropy,
    hasDoubleExtensionPath: hasDoubleExt,
    hasBrandSpoofPattern: hasBrandSpoof,
  };

  const indicators: string[] = [];
  if (hasIp) indicators.push(`IP-based hostname detected (${host})`);
  if (hasAt) indicators.push('Contains "@" authority-confusion symbol');
  if (!usesHttps) indicators.push('Uses unencrypted HTTP protocol instead of HTTPS');
  if (suspiciousTld) indicators.push(`Uses high-risk or frequently abused TLD (.${tld})`);
  if (isShortener) indicators.push(`URL shortener conceals final destination (${host})`);
  if (hasPunycode) indicators.push('Contains punycode/IDN homograph prefix (xn--)');
  if (subdomainDepth >= 2) indicators.push(`Deep subdomain nesting (${subdomainDepth} subdomains)`);
  if (features.hyphenCount >= 2) indicators.push(`Multiple hyphens in hostname (${features.hyphenCount})`);
  if (features.urlLength > 68) indicators.push(`Unusually long URL (${features.urlLength} characters)`);
  if (features.hostLength > 30) indicators.push(`Extended hostname length (${features.hostLength} characters)`);
  if (keywordHits > 0) indicators.push(`Suspicious credential/action keywords: ${matchedKeywords.join(', ')}`);
  if (hasBrandSpoof) indicators.push(`Possible brand impersonation or lookalike domain: ${matchedBrands.join(', ')}`);
  if (hasDoubleExt) indicators.push('Double-extension executable filename pattern in URL path');
  if (pathAndQuery.includes('seed') || pathAndQuery.includes('ssn') || pathAndQuery.includes('cvv')) {
    indicators.push('Path/query references sensitive financial or identity fields');
  }
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    indicators.push(`Non-standard TCP port specified (:${parsed.port})`);
  }

  const vector = [
    features.urlLength,
    features.hostLength,
    features.dotCount,
    features.hyphenCount,
    features.digitCount,
    features.slashCount,
    features.queryParamCount,
    features.subdomainDepth,
    features.hasIpHost,
    features.hasAtSymbol,
    features.usesHttps,
    features.suspiciousTld,
    features.suspiciousKeywordCount,
    features.isShortener,
    features.hasPunycode,
    features.hostEntropy,
    features.hasDoubleExtensionPath,
    features.hasBrandSpoofPattern,
  ];

  return { normalizedUrl: parsed.href, parsed, features, vector, indicators };
}

// Simple deterministic PRNG (Mulberry32) so model metrics are reproducible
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

interface TreeNode {
  leaf: boolean;
  prob?: number;
  featureIdx?: number;
  threshold?: number;
  left?: TreeNode;
  right?: TreeNode;
}

function gini(labels: number[]): number {
  if (labels.length === 0) return 0;
  const p = labels.reduce((s, v) => s + v, 0) / labels.length;
  return 1 - (p * p + (1 - p) * (1 - p));
}

function buildTree(
  X: number[][],
  y: number[],
  depth: number,
  maxDepth: number,
  rng: () => number
): TreeNode {
  const sumY = y.reduce((s, v) => s + v, 0);
  const prob = y.length > 0 ? sumY / y.length : 0;
  if (depth >= maxDepth || y.length < 4 || sumY === 0 || sumY === y.length) {
    return { leaf: true, prob };
  }

  const numFeatures = X[0].length;
  const featSubsetSize = Math.max(2, Math.floor(Math.sqrt(numFeatures)));
  const selectedFeatures = new Set<number>();
  while (selectedFeatures.size < featSubsetSize) {
    selectedFeatures.add(Math.floor(rng() * numFeatures));
  }

  const parentGini = gini(y);
  let bestGain = 0;
  let bestFeat = -1;
  let bestThreshold = 0;

  for (const fi of selectedFeatures) {
    const vals = [...new Set(X.map((row) => row[fi]))].sort((a, b) => a - b);
    if (vals.length < 2) continue;
    const step = Math.max(1, Math.floor(vals.length / 8));
    for (let i = 0; i < vals.length - 1; i += step) {
      const thresh = (vals[i] + vals[i + 1]) / 2;
      const leftY: number[] = [];
      const rightY: number[] = [];
      for (let r = 0; r < X.length; r++) {
        if (X[r][fi] <= thresh) leftY.push(y[r]);
        else rightY.push(y[r]);
      }
      if (leftY.length === 0 || rightY.length === 0) continue;
      const weighted = (leftY.length * gini(leftY) + rightY.length * gini(rightY)) / y.length;
      const gain = parentGini - weighted;
      if (gain > bestGain) {
        bestGain = gain;
        bestFeat = fi;
        bestThreshold = thresh;
      }
    }
  }

  if (bestFeat === -1 || bestGain <= 0.001) {
    return { leaf: true, prob };
  }

  const leftX: number[][] = [];
  const leftY: number[] = [];
  const rightX: number[][] = [];
  const rightY: number[] = [];
  for (let i = 0; i < X.length; i++) {
    if (X[i][bestFeat] <= bestThreshold) {
      leftX.push(X[i]);
      leftY.push(y[i]);
    } else {
      rightX.push(X[i]);
      rightY.push(y[i]);
    }
  }

  return {
    leaf: false,
    featureIdx: bestFeat,
    threshold: bestThreshold,
    left: buildTree(leftX, leftY, depth + 1, maxDepth, rng),
    right: buildTree(rightX, rightY, depth + 1, maxDepth, rng),
  };
}

function predictTree(node: TreeNode, x: number[]): number {
  if (node.leaf) return node.prob ?? 0;
  if (x[node.featureIdx!] <= node.threshold!) {
    return predictTree(node.left!, x);
  }
  return predictTree(node.right!, x);
}

let forest: TreeNode[] = [];

export function trainUrlModel() {
  const csvPath = path.resolve(process.cwd(), 'data', 'phishing_urls_sample.csv');
  const rows = parseCsvObjects(fs.readFileSync(csvPath, 'utf-8'));

  const samples: { x: number[]; y: number }[] = [];
  for (const r of rows) {
    try {
      const { vector } = extractUrlFeatures(r.url);
      samples.push({ x: vector, y: Number(r.label) === 1 ? 1 : 0 });
    } catch {
      // Skip malformed rows
    }
  }

  const rng = createRng(20260401);
  // Deterministic stratified shuffle
  for (let i = samples.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [samples[i], samples[j]] = [samples[j], samples[i]];
  }

  const splitIdx = Math.floor(samples.length * 0.75);
  const train = samples.slice(0, splitIdx);
  const test = samples.slice(splitIdx);

  const trees: TreeNode[] = [];
  const numTrees = 25;
  for (let t = 0; t < numTrees; t++) {
    const bootX: number[][] = [];
    const bootY: number[] = [];
    for (let i = 0; i < train.length; i++) {
      const pick = train[Math.floor(rng() * train.length)];
      bootX.push(pick.x);
      bootY.push(pick.y);
    }
    trees.push(buildTree(bootX, bootY, 0, 6, rng));
  }
  forest = trees;

  const yTrue = test.map((s) => s.y);
  const yPred = test.map((s) => {
    const avg = forest.reduce((acc, tr) => acc + predictTree(tr, s.x), 0) / forest.length;
    return avg >= 0.5 ? 1 : 0;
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
    'url_rf',
    'Phishing URL Classifier',
    'Random Forest (25 Trees, Feature Subsampling)',
    'data/phishing_urls_sample.csv (synthetic demo)',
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

export function analyzeUrl(rawUrl: string) {
  if (forest.length === 0) trainUrlModel();
  const { normalizedUrl, features, vector, indicators } = extractUrlFeatures(rawUrl);

  const forestScore = forest.reduce((acc, tr) => acc + predictTree(tr, vector), 0) / forest.length;
  // Combine ML ensemble score with transparent heuristic indicator adjustment
  let heuristicPoints = 0;
  if (features.hasIpHost) heuristicPoints += 22;
  if (features.hasAtSymbol) heuristicPoints += 20;
  if (!features.usesHttps) heuristicPoints += 12;
  if (features.suspiciousTld) heuristicPoints += 18;
  if (features.hasPunycode) heuristicPoints += 22;
  if (features.isShortener) heuristicPoints += 16;
  if (features.hasDoubleExtensionPath) heuristicPoints += 28;
  if (features.hasBrandSpoofPattern) heuristicPoints += 22;
  heuristicPoints += Math.min(20, features.suspiciousKeywordCount * 6);
  if (features.subdomainDepth >= 2) heuristicPoints += 10;

  const combinedRisk = Math.min(100, Math.round(forestScore * 70 + Math.min(heuristicPoints, 100) * 0.35));

  let verdict: 'Safe' | 'Suspicious' | 'Phishing' = 'Safe';
  if (combinedRisk >= 62) verdict = 'Phishing';
  else if (combinedRisk >= 32) verdict = 'Suspicious';

  const confidence = Number((Math.max(forestScore, 1 - forestScore) * 100).toFixed(1));

  const explanation =
    verdict === 'Phishing'
      ? `Static inspection flagged high phishing risk (risk score ${combinedRisk}/100). The Random Forest ensemble voted ${(forestScore * 100).toFixed(0)}% malicious based on URL structure, combined with ${indicators.length} concrete lexical indicator(s). The URL was not visited or fetched.`
      : verdict === 'Suspicious'
      ? `Static inspection detected ${indicators.length} notable warning indicator(s) (risk score ${combinedRisk}/100). Verify the domain owner through an independent channel before opening or submitting credentials.`
      : `Static lexical features and the Random Forest ensemble indicate low phishing risk (risk score ${combinedRisk}/100). No network request was sent to the target host.`;

  return {
    url: normalizedUrl,
    verdict,
    riskScore: combinedRisk,
    confidence,
    modelScore: Number((forestScore * 100).toFixed(1)),
    indicators,
    features,
    explanation,
    analyzedAt: new Date().toISOString(),
  };
}
