import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const INSTANCE_DIR = path.resolve(process.cwd(), 'instance');
if (!fs.existsSync(INSTANCE_DIR)) {
  fs.mkdirSync(INSTANCE_DIR, { recursive: true });
}

export const DB_PATH = path.join(INSTANCE_DIR, 'scanner.db');
export const db = new DatabaseSync(DB_PATH);

db.exec('PRAGMA foreign_keys = ON;');
db.exec('PRAGMA journal_mode = WAL;');

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  try {
    const keyBuf = Buffer.from(keyHex, 'hex');
    const derived = crypto.scryptSync(password, salt, 64);
    if (keyBuf.length !== derived.length) return false;
    return crypto.timingSafeEqual(keyBuf, derived);
  } catch {
    return false;
  }
}

export function initializeDatabase(): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'analyst' CHECK(role IN ('admin', 'analyst')),
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      last_login_at TEXT
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      expires_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    DROP TABLE IF EXISTS email_otp_verifications;

    CREATE TABLE IF NOT EXISTS url_scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      url TEXT NOT NULL,
      verdict TEXT NOT NULL CHECK(verdict IN ('Safe', 'Suspicious', 'Phishing')),
      risk_score INTEGER NOT NULL,
      confidence REAL NOT NULL,
      indicators_json TEXT NOT NULL,
      features_json TEXT NOT NULL,
      explanation TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS email_scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      subject TEXT NOT NULL,
      sender TEXT NOT NULL,
      reply_to TEXT DEFAULT '',
      body_excerpt TEXT NOT NULL,
      source_type TEXT NOT NULL DEFAULT 'paste' CHECK(source_type IN ('paste', 'eml')),
      verdict TEXT NOT NULL CHECK(verdict IN ('Safe Email', 'Suspicious Email', 'Malicious Email')),
      risk_score INTEGER NOT NULL,
      confidence REAL NOT NULL,
      indicators_json TEXT NOT NULL,
      extracted_urls_json TEXT NOT NULL,
      explanation TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS file_scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      filename TEXT NOT NULL,
      extension TEXT NOT NULL,
      detected_type TEXT NOT NULL,
      file_size INTEGER NOT NULL,
      sha256_hash TEXT NOT NULL,
      entropy REAL NOT NULL,
      verdict TEXT NOT NULL CHECK(verdict IN ('Safe', 'Suspicious', 'High Risk')),
      risk_score INTEGER NOT NULL,
      indicators_json TEXT NOT NULL,
      metadata_json TEXT NOT NULL,
      explanation TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS network_scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      dataset_name TEXT NOT NULL,
      total_records INTEGER NOT NULL,
      normal_count INTEGER NOT NULL,
      suspicious_count INTEGER NOT NULL,
      anomaly_count INTEGER NOT NULL,
      verdict TEXT NOT NULL CHECK(verdict IN ('Normal Traffic', 'Suspicious Traffic', 'Anomaly Detected')),
      risk_score INTEGER NOT NULL,
      records_json TEXT NOT NULL,
      summary_json TEXT NOT NULL,
      explanation TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS threat_records (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      scan_type TEXT NOT NULL CHECK(scan_type IN ('url', 'email', 'file', 'network')),
      source_scan_id INTEGER NOT NULL,
      target_label TEXT NOT NULL,
      category TEXT NOT NULL CHECK(category IN ('Phishing', 'Malicious Email', 'Suspicious File', 'Network Anomaly', 'Unknown Threat')),
      severity TEXT NOT NULL CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
      risk_score INTEGER NOT NULL,
      confidence REAL NOT NULL,
      detection_source TEXT NOT NULL,
      verdict TEXT NOT NULL,
      indicators_json TEXT NOT NULL,
      explanation TEXT NOT NULL,
      recommended_action TEXT NOT NULL,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS security_alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      threat_record_id INTEGER,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (threat_record_id) REFERENCES threat_records(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS scan_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      report_id TEXT NOT NULL UNIQUE,
      scan_type TEXT NOT NULL CHECK(scan_type IN ('url', 'email', 'file', 'network')),
      source_scan_id INTEGER NOT NULL,
      threat_record_id INTEGER,
      target_label TEXT NOT NULL,
      verdict TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
      risk_score INTEGER NOT NULL,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
      FOREIGN KEY (threat_record_id) REFERENCES threat_records(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS ml_models_meta (
      model_key TEXT PRIMARY KEY,
      model_name TEXT NOT NULL,
      algorithm TEXT NOT NULL,
      dataset_name TEXT NOT NULL,
      is_synthetic_demo INTEGER NOT NULL DEFAULT 1,
      train_samples INTEGER NOT NULL,
      test_samples INTEGER NOT NULL,
      accuracy REAL NOT NULL,
      precision_score REAL NOT NULL,
      recall_score REAL NOT NULL,
      f1_score REAL NOT NULL,
      confusion_matrix_json TEXT NOT NULL,
      trained_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_url_scans_created ON url_scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_email_scans_created ON email_scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_file_scans_created ON file_scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_network_scans_created ON network_scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_threat_records_severity ON threat_records(severity);
    CREATE INDEX IF NOT EXISTS idx_threat_records_created ON threat_records(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_security_alerts_read ON security_alerts(is_read, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scan_history_created ON scan_history(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scan_history_type ON scan_history(scan_type);
  `);

  const setDefault = db.prepare(`INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)`);
  setDefault.run('alert_polling_seconds', '15');
  setDefault.run('max_file_size_mb', '10');
  setDefault.run('auto_alert_threshold', 'MEDIUM');
  setDefault.run('organization_name', 'BLUEHOST SCANNER Security Lab');
}

export function generateReportId(scanType: string): string {
  const prefix = scanType.slice(0, 3).toUpperCase();
  const stamp = new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 12);
  const rand = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `BHS-${prefix}-${stamp}-${rand}`;
}

export function computeMetrics(yTrue: number[], yPred: number[]) {
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  for (let i = 0; i < yTrue.length; i++) {
    const t = yTrue[i];
    const p = yPred[i];
    if (t === 1 && p === 1) tp++;
    else if (t === 0 && p === 0) tn++;
    else if (t === 0 && p === 1) fp++;
    else fn++;
  }
  const total = Math.max(1, tp + tn + fp + fn);
  const accuracy = (tp + tn) / total;
  const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  return {
    accuracy: Number(accuracy.toFixed(4)),
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1: Number(f1.toFixed(4)),
    confusionMatrix: { tn, fp, fn, tp },
  };
}
