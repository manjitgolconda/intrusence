export type DisplayMode = 'standard' | 'advanced';

export interface TermDefinition {
  standard: string;
  advanced: string;
  tooltip: string;
}

export const TERMS: Record<string, TermDefinition> = {
  allSources: {
    standard: 'All Data Sources',
    advanced: 'All Provenance',
    tooltip: 'Include records from live capture, uploaded PCAP files, demo mode, and offline datasets.',
  },
  unusualActivity: {
    standard: 'Unusual Activity',
    advanced: 'Anomalies (IF)',
    tooltip: 'Network traffic that looks different from normal baseline patterns, flagged by Stage 1 (Isolation Forest).',
  },
  wsConnected: {
    standard: 'Real-time Connection Active',
    advanced: 'WS Connected',
    tooltip: 'Live streaming channel is connected to the backend server for instant updates.',
  },
  wsPolling: {
    standard: 'Periodic Refresh Active',
    advanced: 'REST Polling',
    tooltip: 'Updates are fetched periodically from the backend API instead of live streaming.',
  },
  networkMap: {
    standard: 'Network Map',
    advanced: 'Network Topology',
    tooltip: 'Passive diagram of observed devices and their connections. No active scanning is performed.',
  },
  deviceImportance: {
    standard: 'Device Importance',
    advanced: 'Asset Criticality',
    tooltip: 'Business importance score (1 to 5) contributing 10% to the overall risk score.',
  },
  eventHistory: {
    standard: 'Event History',
    advanced: 'Historical Events',
    tooltip: 'Complete searchable log of analyzed traffic flows and their AI decisions.',
  },
  aiProcessingTime: {
    standard: 'AI Processing Time',
    advanced: 'Inference Latency',
    tooltip: 'Milliseconds taken by the AI models to score and classify a single network flow.',
  },
  modelEvaluation: {
    standard: 'Model Evaluation',
    advanced: 'ML Analytics',
    tooltip: 'Offline CIC-IDS2017 benchmark performance metrics. Does not represent live network accuracy.',
  },
  unclassifiedAnomaly: {
    standard: 'Unusual Behavior (Unclassified)',
    advanced: 'UNCLASSIFIED_ANOMALY',
    tooltip: 'Flagged as unusual by Stage 1 but not matched to a known attack family by Stage 2. Requires analyst review.',
  },
  riskScore: {
    standard: 'Risk Score',
    advanced: '5-Factor Weighted Risk',
    tooltip: '0.30×Severity + 0.25×Confidence + 0.20×Anomaly + 0.15×Frequency + 0.10×Device Importance (0–100).',
  },
};

export function term(key: keyof typeof TERMS, mode: DisplayMode): string {
  const def = TERMS[key];
  if (!def) return key;
  return mode === 'advanced' ? def.advanced : def.standard;
}

export function termTip(key: keyof typeof TERMS): string {
  return TERMS[key]?.tooltip || '';
}

export const AUDIT_ACTION_LABELS: Record<string, string> = {
  MONITORING_START: 'Monitoring started',
  MONITORING_STOP: 'Monitoring stopped',
  MONITORING_PAUSE: 'Monitoring paused',
  MONITORING_RESUME: 'Monitoring resumed',
  INTERFACE_SELECT: 'Network interface selected',
  FILTER_UPDATE: 'Capture packet filters updated',
  PCAP_ANALYZE: 'PCAP file analyzed',
  DEMO_START: 'Demonstration mode started',
  DEMO_STOP: 'Demonstration mode stopped',
  INCIDENT_UPDATE: 'Incident updated',
  INCIDENT_FEEDBACK: 'Analyst feedback recorded',
  ALERT_STATUS_UPDATE: 'Alert status changed',
  ASSET_CREATE: 'Device asset added',
  ASSET_DELETE: 'Device asset removed',
  USER_CREATE: 'User account created',
  PASSWORD_CHANGE: 'Password changed',
  MODEL_RELOAD: 'AI models reloaded',
  MODEL_ROLLBACK: 'AI model rolled back',
  DB_BACKUP: 'Database backup created',
  RETENTION_RUN: 'Data retention cleanup ran',
  LOGIN_SUCCESS: 'User signed in',
  LOGIN_FAILED: 'Failed sign-in attempt',
};

export function humanizeAuditAction(action: string, mode: DisplayMode = 'standard'): string {
  if (mode === 'advanced') return action;
  return AUDIT_ACTION_LABELS[action] || action.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase());
}

export const DECISION_LABELS: Record<string, string> = {
  NORMAL_TRAFFIC: 'Normal Traffic',
  KNOWN_ATTACK_PREDICTION: 'Known Attack Prediction',
  SIGNATURE_MATCHED_THREAT: 'Signature Matched Threat',
  INTELLIGENCE_CORROBORATED_THREAT: 'Intelligence Corroborated Threat',
  STRONG_SUSPECTED_ATTACK: 'Strong Suspected Attack',
  SUSPECTED_KNOWN_ATTACK: 'Suspected Known Attack',
  SUSPICIOUS_BEHAVIOUR: 'Suspicious Behaviour',
  UNCLASSIFIED_ANOMALY: 'Unclassified Anomaly',
  BENIGN_ANOMALY: 'Benign Anomaly (Corroborated)',
  INSUFFICIENT_DATA: 'Insufficient Data',
  INVALID_FEATURES: 'Invalid Features',
  MODEL_UNAVAILABLE: 'Model Unavailable',
  INFERENCE_UNAVAILABLE: 'AI Detection Unavailable',
};

export function formatDecision(decision?: string | null, mode: DisplayMode = 'standard'): string {
  if (!decision) return '—';
  if (mode === 'advanced') return decision;
  return DECISION_LABELS[decision] || decision.replace(/_/g, ' ');
}

export const DATA_SOURCE_LABELS: Record<string, string> = {
  all: 'All Data Sources',
  live: 'Live Capture',
  pcap: 'PCAP File',
  demo: 'Demonstration',
  dataset: 'Benchmark Dataset',
};

import { formatDateTime } from './dateTime';

export const TIME_RANGE_OPTIONS = [
  { value: '5m', label: 'Last 5 min' },
  { value: '15m', label: 'Last 15 min' },
  { value: '30m', label: 'Last 30 min' },
  { value: '1h', label: 'Last 1 hour' },
  { value: '6h', label: 'Last 6 hours' },
  { value: '12h', label: 'Last 12 hours' },
  { value: '24h', label: 'Last 24 hours' },
  { value: 'today', label: 'Today' },
  { value: 'yesterday', label: 'Yesterday' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: 'all', label: 'All Time' },
] as const;

export const TIME_RANGE_HOURS: Record<string, number | undefined> = {
  '5m': 1,
  '15m': 1,
  '30m': 1,
  '1h': 1,
  '6h': 6,
  '12h': 12,
  '24h': 24,
  today: 24,
  yesterday: 48,
  '7d': 168,
  '30d': 720,
  all: undefined,
};

export function formatTimestamp(ts?: string | null): string {
  return formatDateTime(ts);
}

export function matchesRiskLevel(score: number | null | undefined, level: string): boolean {
  if (!level || level === 'ALL') return true;
  const s = Number(score ?? 0);
  switch (level.toUpperCase()) {
    case 'CRITICAL':
      return s >= 75;
    case 'HIGH':
      return s >= 50 && s < 75;
    case 'MEDIUM':
      return s >= 25 && s < 50;
    case 'LOW':
      return s < 25;
    default:
      return true;
  }
}

export function riskBandMin(level: string): number | undefined {
  switch (level.toUpperCase()) {
    case 'CRITICAL':
      return 75;
    case 'HIGH':
      return 50;
    case 'MEDIUM':
      return 25;
    case 'LOW':
      return 0;
    default:
      return undefined;
  }
}

export function canonicalRiskLabel(score: number): 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' {
  if (score >= 75) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 25) return 'MEDIUM';
  return 'LOW';
}

export function canonicalRiskColor(score: number): string {
  if (score >= 75) return '#FF626B';
  if (score >= 50) return '#FB923C';
  if (score >= 25) return '#FBBF24';
  return '#A89DA0';
}
