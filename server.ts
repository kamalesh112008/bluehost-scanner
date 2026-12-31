import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import { db, hashPassword, initializeDatabase, verifyPassword } from './server/database.ts';
import { analyzeEmail, parseEmlContent } from './server/modules/emailDetector.ts';
import { analyzeFileBuffer } from './server/modules/fileAnalyzer.ts';
import { analyzeNetworkCsv } from './server/modules/networkDetector.ts';
import { buildIndividualScanPdf, buildSummaryPdf, buildThreatHistoryPdf } from './server/modules/pdfReport.ts';
import { classifyAndRecordScan } from './server/modules/threatClassifier.ts';
import { analyzeUrl } from './server/modules/urlDetector.ts';
import { purgeDemoBaselineScans, trainAllModels } from './server/seed.ts';
import { escapeCsvCell } from './server/utils/csv.ts';

initializeDatabase();
trainAllModels();
purgeDemoBaselineScans();

interface AuthUser {
  id: number;
  full_name: string;
  email: string;
  role: 'admin' | 'analyst';
}

interface AuthedRequest extends Request {
  user?: AuthUser;
  tokenHash?: string;
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '2mb' }));

// Security headers (iframe-compatible)
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

// Optional strict-origin CORS for separately hosted static frontends (e.g. GitHub Pages)
const allowedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((origin) => origin.trim().replace(/\/+$/, ''))
    .filter(Boolean),
);
if (allowedOrigins.size > 0) {
  app.use((req, res, next) => {
    const requestOrigin = String(req.headers.origin || '').replace(/\/+$/, '');
    if (requestOrigin && allowedOrigins.has(requestOrigin)) {
      res.setHeader('Access-Control-Allow-Origin', requestOrigin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
      res.setHeader('Access-Control-Expose-Headers', 'Content-Disposition');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 },
});

function sha256(val: string): string {
  return crypto.createHash('sha256').update(val).digest('hex');
}

function createSessionToken(userId: number): string {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = sha256(rawToken);
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  db.prepare(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)`).run(tokenHash, userId, expiresAt);
  return rawToken;
}

function safeEqualString(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function getEnvAdminPasscode(): string {
  return (process.env.ADMIN_PASSCODE || '').trim();
}

function getEnvAdminEmail(): string {
  return (process.env.ADMIN_EMAIL || 'admin@bluehostscanner.local').trim().toLowerCase();
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const rawToken = authHeader.slice(7).trim();
  if (!rawToken) {
    res.status(401).json({ error: 'Missing bearer token.' });
    return;
  }
  const tokenHash = sha256(rawToken);
  const row = db.prepare(`
    SELECT s.token_hash, s.expires_at, u.id, u.full_name, u.email, u.role, u.is_active
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(tokenHash) as (AuthUser & { expires_at: string; is_active: number }) | undefined;

  if (!row || row.is_active !== 1 || new Date(row.expires_at).getTime() < Date.now()) {
    res.status(401).json({ error: 'Session expired or invalid.' });
    return;
  }
  req.user = { id: row.id, full_name: row.full_name, email: row.email, role: row.role };
  req.tokenHash = tokenHash;
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.user || req.user.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  next();
}

// ------------------------------------------------------------------
// AUTH ROUTES
// ------------------------------------------------------------------

function loadFirebaseConfig(): { projectId: string; apiKey: string } | null {
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) return null;
    const raw = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as { projectId?: string; apiKey?: string };
    if (!raw.projectId || !raw.apiKey) return null;
    return { projectId: raw.projectId, apiKey: raw.apiKey };
  } catch {
    return null;
  }
}

app.get('/api/auth/status', (_req, res) => {
  const adminCount = (db.prepare(`SELECT COUNT(*) as cnt FROM users WHERE role = 'admin'`).get() as { cnt: number }).cnt;
  const envPasscodeSet = getEnvAdminPasscode().length > 0;
  res.json({
    needsSetup: adminCount === 0 && !envPasscodeSet,
    envAdminConfigured: envPasscodeSet,
    googleAuthConfigured: Boolean(loadFirebaseConfig()),
  });
});

app.post('/api/auth/setup', (req, res) => {
  const adminCount = (db.prepare(`SELECT COUNT(*) as cnt FROM users WHERE role = 'admin'`).get() as { cnt: number }).cnt;
  if (adminCount > 0 || getEnvAdminPasscode().length > 0) {
    res.status(409).json({ error: 'Administrator setup has already been completed.' });
    return;
  }
  const fullName = String(req.body?.fullName || '').trim();
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (fullName.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8) {
    res.status(400).json({ error: 'Provide a valid name, email address, and password (minimum 8 characters).' });
    return;
  }

  try {
    const hash = hashPassword(password);
    const result = db.prepare(`
      INSERT INTO users (full_name, email, password_hash, role, is_active, last_login_at)
      VALUES (?, ?, ?, 'admin', 1, datetime('now'))
    `).run(fullName.slice(0, 80), email, hash);
    const userId = Number(result.lastInsertRowid);
    const token = createSessionToken(userId);
    res.status(201).json({
      token,
      user: { id: userId, full_name: fullName, email, role: 'admin' },
    });
  } catch {
    res.status(409).json({ error: 'An account with this email already exists.' });
  }
});

app.post('/api/auth/register', (req, res) => {
  const fullName = String(req.body?.fullName || '').trim();
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (fullName.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8) {
    res.status(400).json({ error: 'Provide a valid name, email address, and password (minimum 8 characters).' });
    return;
  }

  try {
    const hash = hashPassword(password);
    const result = db.prepare(`
      INSERT INTO users (full_name, email, password_hash, role, is_active, last_login_at)
      VALUES (?, ?, ?, 'analyst', 1, datetime('now'))
    `).run(fullName.slice(0, 80), email, hash);
    const userId = Number(result.lastInsertRowid);
    const token = createSessionToken(userId);
    res.status(201).json({
      token,
      user: { id: userId, full_name: fullName.slice(0, 80), email, role: 'analyst' },
    });
  } catch {
    res.status(409).json({ error: 'An account with this email already exists.' });
  }
});

app.post('/api/auth/google', async (req, res) => {
  const idToken = String(req.body?.idToken || '').trim();
  if (!idToken || idToken.length > 4096) {
    res.status(400).json({ error: 'Missing Google sign-in token.' });
    return;
  }

  const fbConfig = loadFirebaseConfig();
  if (!fbConfig) {
    res.status(503).json({ error: 'Google sign-in is not configured on the server.' });
    return;
  }

  try {
    const lookupRes = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(fbConfig.apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken }),
      },
    );

    if (!lookupRes.ok) {
      res.status(401).json({ error: 'Invalid or expired Google sign-in session. Please sign in again.' });
      return;
    }

    const payload = (await lookupRes.json()) as {
      users?: Array<{
        email?: string;
        emailVerified?: boolean;
        displayName?: string;
        providerUserInfo?: Array<{ providerId?: string }>;
      }>;
    };

    const googleAccount = payload.users?.[0];
    const email = String(googleAccount?.email || '').trim().toLowerCase();
    const isVerified = googleAccount?.emailVerified === true;
    const hasGoogleProvider =
      Array.isArray(googleAccount?.providerUserInfo) &&
      googleAccount.providerUserInfo.some((p) => p.providerId === 'google.com');

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !isVerified || !hasGoogleProvider) {
      res.status(401).json({ error: 'A verified Google account is required to sign in.' });
      return;
    }

    const fallbackName = email.split('@')[0].replace(/[._-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
    const fullName = String(googleAccount?.displayName || fallbackName).trim().slice(0, 80) || 'Google Analyst';

    let user = db.prepare(`
      SELECT id, full_name, email, role, is_active
      FROM users WHERE email = ?
    `).get(email) as (AuthUser & { is_active: number }) | undefined;

    if (!user) {
      const randomPassword = crypto.randomBytes(32).toString('hex');
      const result = db.prepare(`
        INSERT INTO users (full_name, email, password_hash, role, is_active, last_login_at)
        VALUES (?, ?, ?, 'analyst', 1, datetime('now'))
      `).run(fullName, email, hashPassword(randomPassword));
      user = {
        id: Number(result.lastInsertRowid),
        full_name: fullName,
        email,
        role: 'analyst',
        is_active: 1,
      };
    } else {
      if (user.is_active !== 1) {
        res.status(403).json({ error: 'This account has been deactivated by an administrator.' });
        return;
      }
      db.prepare(`UPDATE users SET last_login_at = datetime('now') WHERE id = ?`).run(user.id);
    }

    const token = createSessionToken(user.id);
    res.json({
      token,
      user: {
        id: user.id,
        full_name: user.full_name,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    console.error('Google sign-in verification failed:', err instanceof Error ? err.message : 'Unknown error');
    res.status(502).json({ error: 'Unable to verify Google sign-in right now. Please try again.' });
  }
});

app.post('/api/auth/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  if (!email || !password) {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }

  // Optional env-configured admin passcode override
  const envPass = getEnvAdminPasscode();
  const envEmail = getEnvAdminEmail();
  if (envPass && email === envEmail && safeEqualString(password, envPass)) {
    let admin = db.prepare(`SELECT id, full_name, email, role, is_active FROM users WHERE email = ?`).get(envEmail) as (AuthUser & { is_active: number }) | undefined;
    if (!admin) {
      const ins = db.prepare(`
        INSERT INTO users (full_name, email, password_hash, role, is_active, last_login_at)
        VALUES ('System Administrator', ?, ?, 'admin', 1, datetime('now'))
      `).run(envEmail, hashPassword(envPass));
      admin = { id: Number(ins.lastInsertRowid), full_name: 'System Administrator', email: envEmail, role: 'admin', is_active: 1 };
    } else {
      db.prepare(`UPDATE users SET role = 'admin', is_active = 1, last_login_at = datetime('now') WHERE id = ?`).run(admin.id);
    }
    const token = createSessionToken(admin.id);
    res.json({ token, user: { id: admin.id, full_name: admin.full_name, email: admin.email, role: 'admin' } });
    return;
  }

  const user = db.prepare(`
    SELECT id, full_name, email, password_hash, role, is_active
    FROM users WHERE email = ?
  `).get(email) as (AuthUser & { password_hash: string; is_active: number }) | undefined;

  if (!user || !verifyPassword(password, user.password_hash)) {
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }
  if (user.is_active !== 1) {
    res.status(403).json({ error: 'This account has been deactivated by an administrator.' });
    return;
  }

  db.prepare(`UPDATE users SET last_login_at = datetime('now') WHERE id = ?`).run(user.id);
  const token = createSessionToken(user.id);
  res.json({
    token,
    user: { id: user.id, full_name: user.full_name, email: user.email, role: user.role },
  });
});

app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});

app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
  if (req.tokenHash) {
    db.prepare(`DELETE FROM sessions WHERE token_hash = ?`).run(req.tokenHash);
  }
  res.json({ ok: true });
});

app.post('/api/auth/change-password', requireAuth, (req: AuthedRequest, res) => {
  const currentPassword = String(req.body?.currentPassword || '');
  const newPassword = String(req.body?.newPassword || '');
  if (newPassword.length < 8) {
    res.status(400).json({ error: 'New password must be at least 8 characters long.' });
    return;
  }
  const user = db.prepare(`SELECT password_hash FROM users WHERE id = ?`).get(req.user!.id) as { password_hash: string } | undefined;
  if (!user || !verifyPassword(currentPassword, user.password_hash)) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }
  db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`).run(hashPassword(newPassword), req.user!.id);
  res.json({ ok: true });
});

// ------------------------------------------------------------------
// DASHBOARD OVERVIEW
// ------------------------------------------------------------------

function getDashboardStats(userId: number) {
  const totalScans = (db.prepare(`SELECT COUNT(*) as c FROM scan_history WHERE user_id = ?`).get(userId) as { c: number }).c;
  const threatsDetected = (db.prepare(`SELECT COUNT(*) as c FROM threat_records WHERE user_id = ? AND severity IN ('MEDIUM','HIGH','CRITICAL')`).get(userId) as { c: number }).c;
  const safeFiles = (db.prepare(`SELECT COUNT(*) as c FROM file_scans WHERE user_id = ? AND verdict = 'Safe'`).get(userId) as { c: number }).c;
  const phishingUrls = (db.prepare(`SELECT COUNT(*) as c FROM url_scans WHERE user_id = ? AND verdict IN ('Phishing','Suspicious')`).get(userId) as { c: number }).c;
  const maliciousEmails = (db.prepare(`SELECT COUNT(*) as c FROM email_scans WHERE user_id = ? AND verdict IN ('Malicious Email','Suspicious Email')`).get(userId) as { c: number }).c;
  const networkAnomalies = (db.prepare(`SELECT COALESCE(SUM(anomaly_count), 0) as c FROM network_scans WHERE user_id = ?`).get(userId) as { c: number }).c;
  return { totalScans, threatsDetected, safeFiles, phishingUrls, maliciousEmails, networkAnomalies };
}

app.get('/api/dashboard', requireAuth, (req: AuthedRequest, res) => {
  const userId = req.user!.id;
  const stats = getDashboardStats(userId);

  const severityRows = db.prepare(`SELECT severity, COUNT(*) as cnt FROM threat_records WHERE user_id = ? GROUP BY severity`).all(userId) as Array<{ severity: string; cnt: number }>;
  const severityBreakdown: Record<string, number> = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  for (const r of severityRows) severityBreakdown[r.severity] = r.cnt;

  const categoryRows = db.prepare(`SELECT category, COUNT(*) as cnt FROM threat_records WHERE user_id = ? GROUP BY category`).all(userId) as Array<{ category: string; cnt: number }>;

  // Build 7-day activity series from real SQLite timestamps
  const days: string[] = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
    days.push(d);
  }
  const activityRows = db.prepare(`
    SELECT substr(created_at, 1, 10) as day,
           COUNT(*) as total,
           SUM(CASE WHEN severity IN ('HIGH','CRITICAL') THEN 1 ELSE 0 END) as high_sev
    FROM scan_history
    WHERE user_id = ? AND created_at >= datetime('now', '-7 days')
    GROUP BY substr(created_at, 1, 10)
  `).all(userId) as Array<{ day: string; total: number; high_sev: number }>;

  const activityMap = new Map(activityRows.map((r) => [r.day, r]));
  const activitySeries = days.map((day) => ({
    day,
    total: activityMap.get(day)?.total ?? 0,
    threats: activityMap.get(day)?.high_sev ?? 0,
  }));

  const recentIncidents = db.prepare(`
    SELECT id, scan_type, target_label, category, severity, risk_score, verdict, detection_source, is_demo, created_at
    FROM threat_records
    WHERE user_id = ?
    ORDER BY created_at DESC, id DESC
    LIMIT 8
  `).all(userId);

  const latestScans = db.prepare(`
    SELECT id, report_id, scan_type, target_label, verdict, severity, risk_score, is_demo, created_at
    FROM scan_history
    WHERE user_id = ?
    ORDER BY created_at DESC, id DESC
    LIMIT 8
  `).all(userId);

  const recentAlerts = db.prepare(`
    SELECT a.id, a.title, a.message, a.category, a.severity, a.is_read, a.created_at
    FROM security_alerts a
    JOIN threat_records t ON t.id = a.threat_record_id
    WHERE t.user_id = ?
    ORDER BY a.is_read ASC, a.created_at DESC, a.id DESC
    LIMIT 6
  `).all(userId);

  const unreadAlerts = (db.prepare(`
    SELECT COUNT(*) as c
    FROM security_alerts a
    JOIN threat_records t ON t.id = a.threat_record_id
    WHERE t.user_id = ? AND a.is_read = 0
  `).get(userId) as { c: number }).c;

  const pollingSetting = (db.prepare(`SELECT value FROM app_settings WHERE key = 'alert_polling_seconds'`).get() as { value: string } | undefined)?.value ?? '15';
  const modelCount = (db.prepare(`SELECT COUNT(*) as c FROM ml_models_meta`).get() as { c: number }).c;

  res.json({
    stats,
    severityBreakdown,
    categoryBreakdown: categoryRows,
    activitySeries,
    recentIncidents,
    latestScans,
    recentAlerts,
    unreadAlerts,
    monitoring: {
      modulesActive: 4,
      modelsLoaded: modelCount,
      alertMechanism: `HTTP Polling (${pollingSetting}s)`,
      networkMode: 'CSV Dataset Analysis (No Live Capture)',
    },
  });
});

// ------------------------------------------------------------------
// MODULE 1: PHISHING URL SCANNER
// ------------------------------------------------------------------

app.post('/api/scan/url', requireAuth, (req: AuthedRequest, res) => {
  const url = String(req.body?.url || '').trim();
  if (!url || url.length > 2048) {
    res.status(400).json({ error: 'Please enter a valid http:// or https:// URL (max 2,048 characters).' });
    return;
  }
  try {
    const result = analyzeUrl(url);
    const ins = db.prepare(`
      INSERT INTO url_scans (user_id, url, verdict, risk_score, confidence, indicators_json, features_json, explanation)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      req.user!.id,
      result.url,
      result.verdict,
      result.riskScore,
      result.confidence,
      JSON.stringify(result.indicators),
      JSON.stringify(result.features),
      result.explanation
    );
    const classification = classifyAndRecordScan({
      userId: req.user!.id,
      scanType: 'url',
      sourceScanId: Number(ins.lastInsertRowid),
      targetLabel: result.url,
      verdict: result.verdict,
      riskScore: result.riskScore,
      confidence: result.confidence,
      detectionSource: 'Random Forest URL Classifier',
      indicators: result.indicators,
      explanation: result.explanation,
    });
    res.json({ scanId: Number(ins.lastInsertRowid), ...result, classification });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to parse URL safely.' });
  }
});

// ------------------------------------------------------------------
// MODULE 2: MALICIOUS EMAIL SCANNER
// ------------------------------------------------------------------

app.post('/api/scan/email', requireAuth, upload.single('emlFile'), (req: AuthedRequest, res) => {
  try {
    let subject = '';
    let sender = '';
    let replyTo = '';
    let body = '';
    let sourceType: 'paste' | 'eml' = 'paste';

    if (req.file) {
      const ext = path.extname(req.file.originalname || '').toLowerCase();
      if (ext !== '.eml' && ext !== '.txt') {
        res.status(400).json({ error: 'Only .eml or .txt email files are accepted.' });
        return;
      }
      const parsed = parseEmlContent(req.file.buffer.toString('utf-8'));
      subject = parsed.subject;
      sender = parsed.sender;
      replyTo = parsed.replyTo;
      body = parsed.body;
      sourceType = 'eml';
    } else {
      subject = String(req.body?.subject || '').trim();
      sender = String(req.body?.sender || '').trim();
      replyTo = String(req.body?.replyTo || '').trim();
      body = String(req.body?.body || '').trim();
      if (!subject && !body) {
        res.status(400).json({ error: 'Provide an email subject/body or upload an .eml file.' });
        return;
      }
    }

    const result = analyzeEmail({ subject, sender, replyTo, body, sourceType });
    const ins = db.prepare(`
      INSERT INTO email_scans (user_id, subject, sender, reply_to, body_excerpt, source_type, verdict, risk_score, confidence, indicators_json, extracted_urls_json, explanation)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      req.user!.id,
      result.subject,
      result.sender,
      result.replyTo,
      result.bodyExcerpt,
      result.sourceType,
      result.verdict,
      result.riskScore,
      result.confidence,
      JSON.stringify(result.indicators),
      JSON.stringify(result.extractedUrls),
      result.explanation
    );
    const classification = classifyAndRecordScan({
      userId: req.user!.id,
      scanType: 'email',
      sourceScanId: Number(ins.lastInsertRowid),
      targetLabel: `${result.subject} <${result.sender}>`,
      verdict: result.verdict,
      riskScore: result.riskScore,
      confidence: result.confidence,
      detectionSource: 'TF-IDF + Logistic Regression Classifier',
      indicators: result.indicators,
      explanation: result.explanation,
    });
    res.json({ scanId: Number(ins.lastInsertRowid), ...result, classification });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to analyze email.' });
  }
});

// ------------------------------------------------------------------
// MODULE 3: SUSPICIOUS FILE SCANNER
// ------------------------------------------------------------------

app.post('/api/scan/file', requireAuth, (req: AuthedRequest, res, next) => {
  upload.single('file')(req, res, (err) => {
    if (err) {
      res.status(400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'File exceeds the 10 MB upload limit.' : 'File upload rejected.' });
      return;
    }
    next();
  });
}, (req: AuthedRequest, res) => {
  if (!req.file) {
    res.status(400).json({ error: 'Please select a file to analyze.' });
    return;
  }
  const result = analyzeFileBuffer({
    originalName: req.file.originalname,
    buffer: req.file.buffer,
    mimeType: req.file.mimetype,
  });
  const ins = db.prepare(`
    INSERT INTO file_scans (user_id, filename, extension, detected_type, file_size, sha256_hash, entropy, verdict, risk_score, indicators_json, metadata_json, explanation)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    req.user!.id,
    result.filename,
    result.extension,
    result.detectedType,
    result.fileSize,
    result.sha256Hash,
    result.entropy,
    result.verdict,
    result.riskScore,
    JSON.stringify(result.indicators),
    JSON.stringify(result.metadata),
    result.explanation
  );
  const classification = classifyAndRecordScan({
    userId: req.user!.id,
    scanType: 'file',
    sourceScanId: Number(ins.lastInsertRowid),
    targetLabel: result.filename,
    verdict: result.verdict,
    riskScore: result.riskScore,
    confidence: 88,
    detectionSource: 'Static Binary & Metadata Analyzer',
    indicators: result.indicators,
    explanation: result.explanation,
  });
  res.json({ scanId: Number(ins.lastInsertRowid), ...result, classification });
});

// ------------------------------------------------------------------
// MODULE 4: NETWORK ANOMALY ANALYZER
// ------------------------------------------------------------------

app.get('/api/datasets/network-sample', requireAuth, (_req, res) => {
  const csvPath = path.resolve(process.cwd(), 'data', 'network_traffic_sample.csv');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="network_traffic_sample.csv"');
  res.send(fs.readFileSync(csvPath, 'utf-8'));
});

app.post('/api/scan/network', requireAuth, (req: AuthedRequest, res, next) => {
  upload.single('csvFile')(req, res, (err) => {
    if (err) {
      res.status(400).json({ error: 'CSV upload exceeds the 10 MB limit or is invalid.' });
      return;
    }
    next();
  });
}, (req: AuthedRequest, res) => {
  try {
    let csvText = '';
    let datasetName = 'uploaded_traffic.csv';
    if (req.file) {
      const ext = path.extname(req.file.originalname || '').toLowerCase();
      if (ext !== '.csv' && ext !== '.txt') {
        res.status(400).json({ error: 'Only .csv network traffic datasets are accepted.' });
        return;
      }
      csvText = req.file.buffer.toString('utf-8');
      datasetName = path.basename(req.file.originalname).replace(/[^\w.\- ()]/g, '_').slice(0, 120);
    } else if (req.body?.useSample) {
      csvText = fs.readFileSync(path.resolve(process.cwd(), 'data', 'network_traffic_sample.csv'), 'utf-8');
      datasetName = 'network_traffic_sample.csv (demo)';
    } else if (typeof req.body?.csvText === 'string' && req.body.csvText.trim()) {
      csvText = req.body.csvText;
      datasetName = 'pasted_network_records.csv';
    } else {
      res.status(400).json({ error: 'Upload a network traffic CSV file or run the sample dataset.' });
      return;
    }

    const result = analyzeNetworkCsv(csvText, datasetName);
    const ins = db.prepare(`
      INSERT INTO network_scans (user_id, dataset_name, total_records, normal_count, suspicious_count, anomaly_count, verdict, risk_score, records_json, summary_json, explanation)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      req.user!.id,
      result.datasetName,
      result.totalRecords,
      result.normalCount,
      result.suspiciousCount,
      result.anomalyCount,
      result.verdict,
      result.riskScore,
      JSON.stringify(result.records),
      JSON.stringify(result.summary),
      result.explanation
    );
    const classification = classifyAndRecordScan({
      userId: req.user!.id,
      scanType: 'network',
      sourceScanId: Number(ins.lastInsertRowid),
      targetLabel: result.datasetName,
      verdict: result.verdict,
      riskScore: result.riskScore,
      confidence: Number((result.summary.maxAnomalyScore * 100).toFixed(1)),
      detectionSource: 'Isolation Forest Anomaly Detector',
      indicators: [
        `${result.anomalyCount} anomalous record(s), ${result.suspiciousCount} suspicious out of ${result.totalRecords}`,
        `Max isolation anomaly score: ${result.summary.maxAnomalyScore}`,
      ],
      explanation: result.explanation,
    });
    res.json({ scanId: Number(ins.lastInsertRowid), ...result, classification });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to parse network CSV.' });
  }
});

// ------------------------------------------------------------------
// MODULE 5: AI THREAT INTELLIGENCE & ML MODELS
// ------------------------------------------------------------------

app.get('/api/models', requireAuth, (_req, res) => {
  const models = db.prepare(`SELECT * FROM ml_models_meta ORDER BY model_key`).all() as Array<Record<string, unknown>>;
  res.json({
    models: models.map((m) => ({
      ...m,
      confusion_matrix: JSON.parse(String(m.confusion_matrix_json || '{}')),
    })),
  });
});

app.post('/api/models/retrain', requireAuth, requireAdmin, (_req, res) => {
  const metrics = trainAllModels();
  const models = db.prepare(`SELECT * FROM ml_models_meta ORDER BY model_key`).all() as Array<Record<string, unknown>>;
  res.json({
    ok: true,
    metrics,
    models: models.map((m) => ({
      ...m,
      confusion_matrix: JSON.parse(String(m.confusion_matrix_json || '{}')),
    })),
  });
});

app.get('/api/threats', requireAuth, (req: AuthedRequest, res) => {
  const severity = String(req.query.severity || '').toUpperCase();
  const category = String(req.query.category || '').trim();
  const q = String(req.query.q || '').trim().toLowerCase();

  let sql = `SELECT * FROM threat_records WHERE user_id = ?`;
  const params: (string | number)[] = [req.user!.id];
  if (['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(severity)) {
    sql += ` AND severity = ?`;
    params.push(severity);
  }
  if (category) {
    sql += ` AND category = ?`;
    params.push(category);
  }
  if (q) {
    sql += ` AND (LOWER(target_label) LIKE ? OR LOWER(verdict) LIKE ? OR LOWER(explanation) LIKE ?)`;
    const like = `%${q}%`;
    params.push(like, like, like);
  }
  sql += ` ORDER BY created_at DESC, id DESC LIMIT 120`;

  const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
  const models = db.prepare(`SELECT * FROM ml_models_meta ORDER BY model_key`).all() as Array<Record<string, unknown>>;

  res.json({
    threats: rows.map((r) => ({
      ...r,
      indicators: JSON.parse(String(r.indicators_json || '[]')),
    })),
    models: models.map((m) => ({
      ...m,
      confusion_matrix: JSON.parse(String(m.confusion_matrix_json || '{}')),
    })),
  });
});

// ------------------------------------------------------------------
// MODULE 6: SECURITY ALERTS
// ------------------------------------------------------------------

app.get('/api/alerts', requireAuth, (req: AuthedRequest, res) => {
  const userId = req.user!.id;
  const severity = String(req.query.severity || '').toUpperCase();
  const dateFilter = String(req.query.date || '').trim();
  const unreadOnly = req.query.unreadOnly === 'true';

  let sql = `
    SELECT a.*
    FROM security_alerts a
    JOIN threat_records t ON t.id = a.threat_record_id
    WHERE t.user_id = ?
  `;
  const params: (string | number)[] = [userId];
  if (['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(severity)) {
    sql += ` AND a.severity = ?`;
    params.push(severity);
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(dateFilter)) {
    sql += ` AND substr(a.created_at, 1, 10) = ?`;
    params.push(dateFilter);
  }
  if (unreadOnly) {
    sql += ` AND a.is_read = 0`;
  }
  sql += ` ORDER BY a.is_read ASC, a.created_at DESC, a.id DESC LIMIT 150`;

  const alerts = db.prepare(sql).all(...params);
  const countsRows = db.prepare(`
    SELECT a.severity, COUNT(*) as total, SUM(CASE WHEN a.is_read = 0 THEN 1 ELSE 0 END) as unread
    FROM security_alerts a
    JOIN threat_records t ON t.id = a.threat_record_id
    WHERE t.user_id = ?
    GROUP BY a.severity
  `).all(userId) as Array<{ severity: string; total: number; unread: number }>;

  const counts: Record<string, { total: number; unread: number }> = {
    CRITICAL: { total: 0, unread: 0 },
    HIGH: { total: 0, unread: 0 },
    MEDIUM: { total: 0, unread: 0 },
    LOW: { total: 0, unread: 0 },
  };
  let totalUnread = 0;
  for (const r of countsRows) {
    counts[r.severity] = { total: r.total, unread: r.unread ?? 0 };
    totalUnread += r.unread ?? 0;
  }

  res.json({ alerts, counts, totalUnread });
});

app.patch('/api/alerts/:id/read', requireAuth, (req: AuthedRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid alert ID.' });
    return;
  }
  db.prepare(`
    UPDATE security_alerts
    SET is_read = 1
    WHERE id = ? AND threat_record_id IN (SELECT id FROM threat_records WHERE user_id = ?)
  `).run(id, req.user!.id);
  res.json({ ok: true });
});

app.post('/api/alerts/read-all', requireAuth, (req: AuthedRequest, res) => {
  db.prepare(`
    UPDATE security_alerts
    SET is_read = 1
    WHERE is_read = 0 AND threat_record_id IN (SELECT id FROM threat_records WHERE user_id = ?)
  `).run(req.user!.id);
  res.json({ ok: true });
});

app.delete('/api/alerts/:id', requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid alert ID.' });
    return;
  }
  db.prepare(`DELETE FROM security_alerts WHERE id = ?`).run(id);
  res.json({ ok: true });
});

// ------------------------------------------------------------------
// SCAN HISTORY
// ------------------------------------------------------------------

app.get('/api/history', requireAuth, (req: AuthedRequest, res) => {
  const scanType = String(req.query.type || '').toLowerCase();
  const severity = String(req.query.severity || '').toUpperCase();
  const q = String(req.query.q || '').trim().toLowerCase();

  let sql = `
    SELECT h.*, t.category, t.detection_source, t.explanation, t.recommended_action, t.indicators_json
    FROM scan_history h
    LEFT JOIN threat_records t ON t.id = h.threat_record_id
    WHERE h.user_id = ?
  `;
  const params: (string | number)[] = [req.user!.id];
  if (['url', 'email', 'file', 'network'].includes(scanType)) {
    sql += ` AND h.scan_type = ?`;
    params.push(scanType);
  }
  if (['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(severity)) {
    sql += ` AND h.severity = ?`;
    params.push(severity);
  }
  if (q) {
    sql += ` AND (LOWER(h.target_label) LIKE ? OR LOWER(h.report_id) LIKE ? OR LOWER(h.verdict) LIKE ?)`;
    const like = `%${q}%`;
    params.push(like, like, like);
  }
  sql += ` ORDER BY h.created_at DESC, h.id DESC LIMIT 200`;

  const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
  res.json({
    history: rows.map((r) => ({
      ...r,
      indicators: JSON.parse(String(r.indicators_json || '[]')),
    })),
  });
});

app.delete('/api/history/:id', requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid history record ID.' });
    return;
  }
  const row = db.prepare(`SELECT scan_type, source_scan_id, threat_record_id FROM scan_history WHERE id = ?`).get(id) as {
    scan_type: string;
    source_scan_id: number;
    threat_record_id: number | null;
  } | undefined;
  if (!row) {
    res.status(404).json({ error: 'Record not found.' });
    return;
  }

  db.prepare(`DELETE FROM scan_history WHERE id = ?`).run(id);
  if (row.threat_record_id) {
    db.prepare(`DELETE FROM threat_records WHERE id = ?`).run(row.threat_record_id);
  }
  if (row.scan_type === 'url') db.prepare(`DELETE FROM url_scans WHERE id = ?`).run(row.source_scan_id);
  else if (row.scan_type === 'email') db.prepare(`DELETE FROM email_scans WHERE id = ?`).run(row.source_scan_id);
  else if (row.scan_type === 'file') db.prepare(`DELETE FROM file_scans WHERE id = ?`).run(row.source_scan_id);
  else if (row.scan_type === 'network') db.prepare(`DELETE FROM network_scans WHERE id = ?`).run(row.source_scan_id);

  res.json({ ok: true });
});

// ------------------------------------------------------------------
// MODULE 8: PDF SECURITY REPORTS
// ------------------------------------------------------------------

app.get('/api/reports/scan/:reportId', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const reportId = String(req.params.reportId || '').trim();
    const row = db.prepare(`
      SELECT h.*, t.category, t.confidence, t.detection_source, t.explanation, t.recommended_action, t.indicators_json
      FROM scan_history h
      LEFT JOIN threat_records t ON t.id = h.threat_record_id
      WHERE h.report_id = ? AND h.user_id = ?
    `).get(reportId, req.user!.id) as Record<string, unknown> | undefined;

    if (!row) {
      res.status(404).json({ error: 'Scan report not found.' });
      return;
    }

    const extraDetails: Array<[string, string]> = [];
    if (row.scan_type === 'file') {
      const f = db.prepare(`SELECT sha256_hash, detected_type, file_size, entropy FROM file_scans WHERE id = ?`).get(Number(row.source_scan_id)) as Record<string, unknown> | undefined;
      if (f) {
        extraDetails.push(['SHA-256 Hash', String(f.sha256_hash)]);
        extraDetails.push(['Detected File Type', String(f.detected_type)]);
        extraDetails.push(['File Size / Entropy', `${f.file_size} bytes · ${f.entropy} bits/byte`]);
      }
    } else if (row.scan_type === 'email') {
      const e = db.prepare(`SELECT sender, reply_to, source_type FROM email_scans WHERE id = ?`).get(Number(row.source_scan_id)) as Record<string, unknown> | undefined;
      if (e) {
        extraDetails.push(['Sender Address', String(e.sender)]);
        if (e.reply_to) extraDetails.push(['Reply-To', String(e.reply_to)]);
        extraDetails.push(['Source Format', String(e.source_type).toUpperCase()]);
      }
    } else if (row.scan_type === 'network') {
      const n = db.prepare(`SELECT total_records, normal_count, suspicious_count, anomaly_count FROM network_scans WHERE id = ?`).get(Number(row.source_scan_id)) as Record<string, unknown> | undefined;
      if (n) {
        extraDetails.push(['Total Records Analyzed', String(n.total_records)]);
        extraDetails.push(['Flow Breakdown', `Normal: ${n.normal_count} · Suspicious: ${n.suspicious_count} · Anomalous: ${n.anomaly_count}`]);
      }
    }

    const pdf = await buildIndividualScanPdf({
      reportId: String(row.report_id),
      scanType: String(row.scan_type),
      createdAt: String(row.created_at),
      targetLabel: String(row.target_label),
      verdict: String(row.verdict),
      category: String(row.category || 'Unknown Threat'),
      severity: String(row.severity),
      riskScore: Number(row.risk_score),
      confidence: Number(row.confidence ?? 80),
      detectionSource: String(row.detection_source || 'BLUEHOST Scanner'),
      indicators: JSON.parse(String(row.indicators_json || '[]')),
      explanation: String(row.explanation || ''),
      recommendedAction: String(row.recommended_action || 'Review findings and retain audit log.'),
      extraDetails,
    });

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${reportId.replace(/[^\w-]/g, '_')}.pdf"`);
    res.send(pdf);
  } catch (err) {
    console.error('PDF generation error:', err);
    res.status(500).json({ error: 'Unable to generate PDF report.' });
  }
});

app.get('/api/reports/summary', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const userId = req.user!.id;
    const stats = getDashboardStats(userId);
    const severityRows = db.prepare(`SELECT severity, COUNT(*) as cnt FROM threat_records WHERE user_id = ? GROUP BY severity`).all(userId) as Array<{ severity: string; cnt: number }>;
    const severityBreakdown: Record<string, number> = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
    for (const r of severityRows) severityBreakdown[r.severity] = r.cnt;

    const recentThreats = db.prepare(`
      SELECT created_at, category, severity, risk_score, target_label, verdict
      FROM threat_records WHERE user_id = ? ORDER BY risk_score DESC, created_at DESC LIMIT 15
    `).all(userId) as Array<{ created_at: string; category: string; severity: string; risk_score: number; target_label: string; verdict: string }>;

    const models = db.prepare(`SELECT model_name, algorithm, accuracy, precision_score, recall_score, f1_score FROM ml_models_meta`).all() as Array<{
      model_name: string;
      algorithm: string;
      accuracy: number;
      precision_score: number;
      recall_score: number;
      f1_score: number;
    }>;

    const orgName = (db.prepare(`SELECT value FROM app_settings WHERE key = 'organization_name'`).get() as { value: string } | undefined)?.value ?? 'BLUEHOST SCANNER Security Lab';
    const reportId = `BHS-SUM-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}`;
    const pdf = await buildSummaryPdf({
      reportId,
      organization: orgName,
      stats,
      severityBreakdown,
      recentThreats,
      models,
    });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${reportId}.pdf"`);
    res.send(pdf);
  } catch (err) {
    console.error('Summary PDF error:', err);
    res.status(500).json({ error: 'Unable to generate summary PDF.' });
  }
});

app.get('/api/reports/threats', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const threats = db.prepare(`
      SELECT created_at, category, severity, risk_score, verdict, target_label, recommended_action
      FROM threat_records WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 100
    `).all(req.user!.id) as Array<{
      created_at: string;
      category: string;
      severity: string;
      risk_score: number;
      verdict: string;
      target_label: string;
      recommended_action: string;
    }>;
    const reportId = `BHS-THR-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}`;
    const pdf = await buildThreatHistoryPdf(reportId, threats);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${reportId}.pdf"`);
    res.send(pdf);
  } catch (err) {
    console.error('Threat history PDF error:', err);
    res.status(500).json({ error: 'Unable to generate threat history PDF.' });
  }
});

// ------------------------------------------------------------------
// MODULE 7: ADMIN MANAGEMENT
// ------------------------------------------------------------------

function generateTemporaryPassword(length = 14): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_';
  const all = upper + lower + digits + symbols;
  const chars = [
    upper[crypto.randomInt(upper.length)],
    lower[crypto.randomInt(lower.length)],
    digits[crypto.randomInt(digits.length)],
    symbols[crypto.randomInt(symbols.length)],
  ];
  for (let i = chars.length; i < length; i++) {
    chars.push(all[crypto.randomInt(all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const status = String(req.query.status || '').toLowerCase();
  const role = String(req.query.role || '').toLowerCase();

  let sql = `
    SELECT id, full_name, email, role, is_active, created_at, last_login_at
    FROM users
    WHERE 1=1
  `;
  const params: (string | number)[] = [];
  if (status === 'active') {
    sql += ` AND is_active = 1`;
  } else if (status === 'inactive' || status === 'deactivated') {
    sql += ` AND is_active = 0`;
  }
  if (role === 'admin' || role === 'analyst') {
    sql += ` AND role = ?`;
    params.push(role);
  }
  if (q) {
    sql += ` AND (LOWER(full_name) LIKE ? OR LOWER(email) LIKE ? OR CAST(id AS TEXT) = ?)`;
    const like = `%${q}%`;
    params.push(like, like, q);
  }
  sql += ` ORDER BY id ASC`;

  const users = db.prepare(sql).all(...params);
  const summary = db.prepare(`
    SELECT
      COUNT(*) as total,
      SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END) as active,
      SUM(CASE WHEN is_active = 0 THEN 1 ELSE 0 END) as inactive,
      SUM(CASE WHEN role = 'admin' THEN 1 ELSE 0 END) as admins
    FROM users
  `).get() as { total: number; active: number; inactive: number; admins: number };

  res.json({ users, summary });
});

app.post('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  const fullName = String(req.body?.fullName || '').trim();
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const role = req.body?.role === 'admin' ? 'admin' : 'analyst';

  if (fullName.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8) {
    res.status(400).json({ error: 'Provide a valid name, email, and password (8+ chars).' });
    return;
  }

  try {
    const ins = db.prepare(`
      INSERT INTO users (full_name, email, password_hash, role, is_active)
      VALUES (?, ?, ?, ?, 1)
    `).run(fullName.slice(0, 80), email, hashPassword(password), role);
    res.status(201).json({ id: Number(ins.lastInsertRowid) });
  } catch {
    res.status(409).json({ error: 'Email already exists.' });
  }
});

app.patch('/api/admin/users/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid user ID.' });
    return;
  }
  const existing = db.prepare(`SELECT id, role, is_active FROM users WHERE id = ?`).get(id) as { id: number; role: string; is_active: number } | undefined;
  if (!existing) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  if (id === req.user!.id && req.body?.is_active === 0) {
    res.status(400).json({ error: 'You cannot deactivate your own active administrator account.' });
    return;
  }
  const nextRole = req.body?.role === 'admin' ? 'admin' : req.body?.role === 'analyst' ? 'analyst' : existing.role;
  const nextActive = typeof req.body?.is_active === 'number' ? (req.body.is_active === 1 ? 1 : 0) : existing.is_active;
  db.prepare(`UPDATE users SET role = ?, is_active = ? WHERE id = ?`).run(nextRole, nextActive, id);
  if (nextActive === 0) {
    db.prepare(`DELETE FROM sessions WHERE user_id = ?`).run(id);
  }
  res.json({ ok: true });
});

app.post('/api/admin/users/:id/reset-password', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid user ID.' });
    return;
  }
  const target = db.prepare(`SELECT id, full_name, email FROM users WHERE id = ?`).get(id) as {
    id: number;
    full_name: string;
    email: string;
  } | undefined;
  if (!target) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }

  const mode = req.body?.mode === 'custom' ? 'custom' : 'generate';
  let nextPassword = '';
  if (mode === 'custom') {
    const provided = String(req.body?.newPassword || '');
    if (provided.length < 8 || provided.length > 128) {
      res.status(400).json({ error: 'Custom password must be between 8 and 128 characters.' });
      return;
    }
    nextPassword = provided;
  } else {
    nextPassword = generateTemporaryPassword(14);
  }

  const hashed = hashPassword(nextPassword);
  db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`).run(hashed, id);
  // Revoke existing sessions so user must authenticate with the reset password
  db.prepare(`DELETE FROM sessions WHERE user_id = ?`).run(id);

  res.json({
    ok: true,
    user: target,
    temporaryPassword: mode === 'generate' ? nextPassword : null,
    resetAt: new Date().toISOString(),
  });
});

app.delete('/api/admin/users/:id', requireAuth, requireAdmin, (req: AuthedRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid user ID.' });
    return;
  }
  if (id === req.user!.id) {
    res.status(400).json({ error: 'You cannot delete your own account.' });
    return;
  }
  const existing = db.prepare(`SELECT id FROM users WHERE id = ?`).get(id);
  if (!existing) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  db.prepare(`DELETE FROM sessions WHERE user_id = ?`).run(id);
  db.prepare(`DELETE FROM users WHERE id = ?`).run(id);
  res.json({ ok: true });
});

app.get('/api/admin/export', requireAuth, requireAdmin, (req, res) => {
  const format = String(req.query.format || 'csv').toLowerCase();
  const rows = db.prepare(`
    SELECT h.report_id, h.scan_type, h.target_label, h.verdict, h.severity, h.risk_score, h.created_at,
           t.category, t.detection_source, t.recommended_action
    FROM scan_history h
    LEFT JOIN threat_records t ON t.id = h.threat_record_id
    ORDER BY h.created_at DESC
  `).all() as Array<Record<string, unknown>>;

  if (format === 'json') {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="bluehost_scanner_records.json"');
    res.send(JSON.stringify(rows, null, 2));
    return;
  }

  const headers = ['report_id', 'scan_type', 'category', 'target_label', 'verdict', 'severity', 'risk_score', 'detection_source', 'recommended_action', 'created_at'];
  const csvLines = [headers.join(',')];
  for (const r of rows) {
    csvLines.push(headers.map((h) => escapeCsvCell(r[h])).join(','));
  }
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="bluehost_scanner_records.csv"');
  res.send(csvLines.join('\n'));
});

// ------------------------------------------------------------------
// SETTINGS
// ------------------------------------------------------------------

app.get('/api/settings', requireAuth, (_req, res) => {
  const rows = db.prepare(`SELECT key, value FROM app_settings`).all() as Array<{ key: string; value: string }>;
  const settings: Record<string, string> = {};
  for (const r of rows) settings[r.key] = r.value;
  res.json({ settings });
});

app.patch('/api/settings', requireAuth, requireAdmin, (req, res) => {
  const allowed = new Set(['alert_polling_seconds', 'max_file_size_mb', 'auto_alert_threshold', 'organization_name']);
  const stmt = db.prepare(`
    INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
  `);
  const body = req.body?.settings || {};
  for (const [k, v] of Object.entries(body)) {
    if (!allowed.has(k)) continue;
    stmt.run(k, String(v).slice(0, 120));
  }
  res.json({ ok: true });
});

// ------------------------------------------------------------------
// VITE MIDDLEWARE / STATIC SERVING
// ------------------------------------------------------------------

app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

async function startServer() {
  const PORT = Number(process.env.PORT || 3000);
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.resolve(process.cwd(), 'dist', 'index.html'));

  if (isProd) {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req, res) => {
      if (req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'API route not found.' });
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`BLUEHOST SCANNER server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
