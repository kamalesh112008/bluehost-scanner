import fs from 'node:fs';
import path from 'node:path';
import { computeMetrics, db } from '../database.ts';
import { parseCsvObjects } from '../utils/csv.ts';

export interface NetworkFlowRecord {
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

const RISKY_PORTS = new Set([21, 22, 23, 445, 1433, 3306, 3389, 4444, 5900, 6667, 9001, 31337]);

interface IsoNode {
  leaf: boolean;
  size: number;
  featureIdx?: number;
  splitValue?: number;
  left?: IsoNode;
  right?: IsoNode;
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

function harmonicC(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n;
}

function buildIsoTree(data: number[][], depth: number, maxDepth: number, rng: () => number): IsoNode {
  if (depth >= maxDepth || data.length <= 1) {
    return { leaf: true, size: data.length };
  }
  const numFeats = data[0].length;
  const fi = Math.floor(rng() * numFeats);
  let minV = Infinity;
  let maxV = -Infinity;
  for (const row of data) {
    if (row[fi] < minV) minV = row[fi];
    if (row[fi] > maxV) maxV = row[fi];
  }
  if (minV === maxV) {
    return { leaf: true, size: data.length };
  }
  const split = minV + rng() * (maxV - minV);
  const left: number[][] = [];
  const right: number[][] = [];
  for (const row of data) {
    if (row[fi] < split) left.push(row);
    else right.push(row);
  }
  if (left.length === 0 || right.length === 0) {
    return { leaf: true, size: data.length };
  }
  return {
    leaf: false,
    size: data.length,
    featureIdx: fi,
    splitValue: split,
    left: buildIsoTree(left, depth + 1, maxDepth, rng),
    right: buildIsoTree(right, depth + 1, maxDepth, rng),
  };
}

function pathLength(node: IsoNode, x: number[], currentDepth: number): number {
  if (node.leaf) return currentDepth + harmonicC(node.size);
  if (x[node.featureIdx!] < node.splitValue!) {
    return pathLength(node.left!, x, currentDepth + 1);
  }
  return pathLength(node.right!, x, currentDepth + 1);
}

interface IsolationForestState {
  trees: IsoNode[];
  subsampleSize: number;
  means: number[];
  stds: number[];
}

let isoForest: IsolationForestState | null = null;

function rowToVector(row: Record<string, string>): number[] {
  const packets = Number(row.packet_count) || 0;
  const bytes = Number(row.byte_volume) || 0;
  const duration = Number(row.duration_sec) || 0;
  const errRate = Number(row.error_rate) || 0;
  const synFin = Number(row.syn_fin_ratio) || 0;
  const uniquePorts = Number(row.unique_dst_ports) || 1;
  const port = Number(row.dst_port) || 0;
  return [
    Math.log1p(Math.max(0, packets)),
    Math.log1p(Math.max(0, bytes)),
    Math.log1p(Math.max(0, duration)),
    errRate,
    synFin,
    Math.log1p(Math.max(0, uniquePorts)),
    RISKY_PORTS.has(port) ? 1 : 0,
  ];
}

function normalize(vec: number[], means: number[], stds: number[]): number[] {
  return vec.map((v, i) => (v - means[i]) / (stds[i] || 1));
}

function scoreVector(rawVec: number[], state: IsolationForestState): number {
  const x = normalize(rawVec, state.means, state.stds);
  const avgPath = state.trees.reduce((s, tr) => s + pathLength(tr, x, 0), 0) / state.trees.length;
  const c = harmonicC(state.subsampleSize);
  const score = Math.pow(2, -avgPath / Math.max(1e-6, c));
  return Number(Math.max(0, Math.min(1, score)).toFixed(4));
}

export function trainNetworkModel() {
  const csvPath = path.resolve(process.cwd(), 'data', 'network_traffic_sample.csv');
  const rows = parseCsvObjects(fs.readFileSync(csvPath, 'utf-8'));
  const vecs = rows.map(rowToVector);
  const labels = rows.map((r) => (Number(r.label) === 1 ? 1 : 0));

  // Standardize features
  const dims = vecs[0].length;
  const means = new Array<number>(dims).fill(0);
  const stds = new Array<number>(dims).fill(0);
  for (const v of vecs) for (let i = 0; i < dims; i++) means[i] += v[i];
  for (let i = 0; i < dims; i++) means[i] /= vecs.length;
  for (const v of vecs) for (let i = 0; i < dims; i++) stds[i] += Math.pow(v[i] - means[i], 2);
  for (let i = 0; i < dims; i++) stds[i] = Math.sqrt(stds[i] / vecs.length) || 1;

  const normVecs = vecs.map((v) => normalize(v, means, stds));

  const rng = createRng(445566);
  const numTrees = 60;
  const subsampleSize = Math.min(64, normVecs.length);
  const maxDepth = Math.ceil(Math.log2(subsampleSize));

  const trees: IsoNode[] = [];
  for (let t = 0; t < numTrees; t++) {
    const sample: number[][] = [];
    for (let i = 0; i < subsampleSize; i++) {
      sample.push(normVecs[Math.floor(rng() * normVecs.length)]);
    }
    trees.push(buildIsoTree(sample, 0, maxDepth, rng));
  }

  isoForest = { trees, subsampleSize, means, stds };

  const scores = vecs.map((v) => scoreVector(v, isoForest!));
  const yPred = scores.map((s) => (s >= 0.56 ? 1 : 0));
  const metrics = computeMetrics(labels, yPred);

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
    'network_iforest',
    'Network Anomaly Detector',
    'Isolation Forest (60 Trees, Harmonic Path Normalization)',
    'data/network_traffic_sample.csv (synthetic demo)',
    vecs.length,
    vecs.length,
    metrics.accuracy,
    metrics.precision,
    metrics.recall,
    metrics.f1,
    JSON.stringify(metrics.confusionMatrix)
  );

  return metrics;
}

export function analyzeNetworkCsv(csvText: string, datasetName: string) {
  if (!isoForest) trainNetworkModel();
  const rawRows = parseCsvObjects(csvText);
  if (rawRows.length === 0) {
    throw new Error('Uploaded CSV contains no valid traffic records.');
  }

  const maxRows = 500;
  const rows = rawRows.slice(0, maxRows);

  const records: NetworkFlowRecord[] = [];
  let normalCount = 0;
  let suspiciousCount = 0;
  let anomalyCount = 0;
  let maxScore = 0;

  for (const r of rows) {
    const packetCount = Number(r.packet_count ?? r.packets ?? 0) || 0;
    const byteVolume = Number(r.byte_volume ?? r.bytes ?? 0) || 0;
    const durationSec = Number(r.duration_sec ?? r.duration ?? 0) || 0;
    const errorRate = Number(r.error_rate ?? 0) || 0;
    const synFinRatio = Number(r.syn_fin_ratio ?? 0) || 0;
    const uniqueDstPorts = Number(r.unique_dst_ports ?? 1) || 1;
    const dstPort = Number(r.dst_port ?? r.port ?? 0) || 0;

    const vec = [
      Math.log1p(Math.max(0, packetCount)),
      Math.log1p(Math.max(0, byteVolume)),
      Math.log1p(Math.max(0, durationSec)),
      errorRate,
      synFinRatio,
      Math.log1p(Math.max(0, uniqueDstPorts)),
      RISKY_PORTS.has(dstPort) ? 1 : 0,
    ];

    const anomalyScore = scoreVector(vec, isoForest!);
    const reasons: string[] = [];
    if (packetCount > 1000) reasons.push(`High packet volume (${packetCount} pkts)`);
    if (byteVolume > 1_000_000) reasons.push(`Elevated byte transfer (${(byteVolume / 1_000_000).toFixed(2)} MB)`);
    if (durationSec > 60) reasons.push(`Long-lived connection (${durationSec.toFixed(1)}s)`);
    if (errorRate >= 0.3) reasons.push(`High error rate (${(errorRate * 100).toFixed(0)}%)`);
    if (synFinRatio >= 0.5) reasons.push(`Abnormal SYN/FIN ratio (${synFinRatio.toFixed(2)})`);
    if (uniqueDstPorts >= 10) reasons.push(`Port-scanning fan-out (${uniqueDstPorts} unique ports)`);
    if (RISKY_PORTS.has(dstPort)) reasons.push(`Targets sensitive/common exploit port (${dstPort})`);

    let verdict: NetworkFlowRecord['verdict'] = 'Normal Traffic';
    if (anomalyScore >= 0.58 || reasons.length >= 3) {
      verdict = 'Anomaly Detected';
      anomalyCount++;
    } else if (anomalyScore >= 0.48 || reasons.length >= 2) {
      verdict = 'Suspicious Traffic';
      suspiciousCount++;
    } else {
      normalCount++;
    }

    if (anomalyScore > maxScore) maxScore = anomalyScore;

    records.push({
      timestamp: r.timestamp || new Date().toISOString(),
      srcIp: r.src_ip || 'unknown',
      dstIp: r.dst_ip || 'unknown',
      dstPort,
      protocol: (r.protocol || 'TCP').toUpperCase(),
      packetCount,
      byteVolume,
      durationSec,
      errorRate,
      synFinRatio,
      uniqueDstPorts,
      anomalyScore,
      verdict,
      reasons,
    });
  }

  let overallVerdict: 'Normal Traffic' | 'Suspicious Traffic' | 'Anomaly Detected' = 'Normal Traffic';
  if (anomalyCount > 0) overallVerdict = 'Anomaly Detected';
  else if (suspiciousCount > 0) overallVerdict = 'Suspicious Traffic';

  const anomalyRatio = anomalyCount / records.length;
  const riskScore = Math.min(100, Math.round(maxScore * 75 + anomalyRatio * 55));

  const suspiciousRecords = records
    .filter((rec) => rec.verdict !== 'Normal Traffic')
    .sort((a, b) => b.anomalyScore - a.anomalyScore)
    .slice(0, 50);

  const avgBytes = Math.round(records.reduce((s, r) => s + r.byteVolume, 0) / records.length);
  const avgPackets = Math.round(records.reduce((s, r) => s + r.packetCount, 0) / records.length);
  const topPortsMap = new Map<number, number>();
  for (const r of records) {
    if (r.verdict !== 'Normal Traffic') {
      topPortsMap.set(r.dstPort, (topPortsMap.get(r.dstPort) ?? 0) + 1);
    }
  }
  const topAnomalousPorts = [...topPortsMap.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([port, count]) => ({ port, count }));

  const explanation =
    overallVerdict === 'Anomaly Detected'
      ? `Isolation Forest analyzed ${records.length} uploaded flow records (offline dataset analysis, no live packet capture) and flagged ${anomalyCount} anomalous and ${suspiciousCount} suspicious flow(s). Investigate flagged source IPs and destination ports.`
      : overallVerdict === 'Suspicious Traffic'
      ? `Analyzed ${records.length} uploaded records and detected ${suspiciousCount} moderately unusual flow(s) requiring review.`
      : `Analyzed ${records.length} uploaded traffic records. All flows fell within expected baseline isolation path lengths.`;

  return {
    datasetName,
    totalRecords: records.length,
    normalCount,
    suspiciousCount,
    anomalyCount,
    verdict: overallVerdict,
    riskScore,
    summary: {
      avgBytes,
      avgPackets,
      maxAnomalyScore: maxScore,
      topAnomalousPorts,
      analysisMode: 'Uploaded CSV dataset analysis (not live packet capture)',
    },
    records: records.slice(0, 120),
    suspiciousRecords,
    explanation,
    analyzedAt: new Date().toISOString(),
  };
}
