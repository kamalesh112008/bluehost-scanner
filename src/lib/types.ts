export type PageId =
  | 'dashboard'
  | 'url'
  | 'email'
  | 'file'
  | 'network'
  | 'intelligence'
  | 'alerts'
  | 'history'
  | 'reports'
  | 'admin'
  | 'settings';

export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface UserProfile {
  id: number;
  full_name: string;
  email: string;
  role: 'admin' | 'analyst';
}

export interface DashboardData {
  stats: {
    totalScans: number;
    threatsDetected: number;
    safeFiles: number;
    phishingUrls: number;
    maliciousEmails: number;
    networkAnomalies: number;
  };
  severityBreakdown: Record<SeverityLevel, number>;
  categoryBreakdown: Array<{ category: string; cnt: number }>;
  activitySeries: Array<{ day: string; total: number; threats: number }>;
  recentIncidents: Array<{
    id: number;
    scan_type: string;
    target_label: string;
    category: string;
    severity: SeverityLevel;
    risk_score: number;
    verdict: string;
    detection_source: string;
    is_demo: number;
    created_at: string;
  }>;
  latestScans: Array<{
    id: number;
    report_id: string;
    scan_type: string;
    target_label: string;
    verdict: string;
    severity: SeverityLevel;
    risk_score: number;
    is_demo: number;
    created_at: string;
  }>;
  recentAlerts: AlertItem[];
  unreadAlerts: number;
  monitoring: {
    modulesActive: number;
    modelsLoaded: number;
    alertMechanism: string;
    networkMode: string;
  };
}

export interface ClassificationMeta {
  reportId: string;
  threatRecordId: number;
  alertId: number | null;
  category: string;
  severity: SeverityLevel;
  recommendedAction: string;
}

export interface AlertItem {
  id: number;
  threat_record_id?: number | null;
  title: string;
  message: string;
  category: string;
  severity: SeverityLevel;
  is_read: number;
  created_at: string;
}

export interface ModelMeta {
  model_key: string;
  model_name: string;
  algorithm: string;
  dataset_name: string;
  is_synthetic_demo: number;
  train_samples: number;
  test_samples: number;
  accuracy: number;
  precision_score: number;
  recall_score: number;
  f1_score: number;
  confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
  trained_at: string;
}

export interface HistoryItem {
  id: number;
  report_id: string;
  scan_type: 'url' | 'email' | 'file' | 'network';
  source_scan_id: number;
  threat_record_id: number | null;
  target_label: string;
  verdict: string;
  severity: SeverityLevel;
  risk_score: number;
  category?: string;
  detection_source?: string;
  explanation?: string;
  recommended_action?: string;
  indicators?: string[];
  is_demo: number;
  created_at: string;
}

export interface AdminUserRow {
  id: number;
  full_name: string;
  email: string;
  role: 'admin' | 'analyst';
  is_active: number;
  created_at: string;
  last_login_at: string | null;
}
