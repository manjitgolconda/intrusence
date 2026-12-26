/**
 * Shared badge, chart, and utility components for Intrusence UI/UX 2.0.
 * Aligned to the official Dark Burgundy / Crimson / Coral / Peach palette
 * and canonical 0-24 / 25-49 / 50-74 / 75-100 risk score bands.
 */

import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { canonicalRiskColor, canonicalRiskLabel } from '../utils/terminology';

// ── Severity Badge ──────────────────────────────────────────────────────────
export function SeverityBadge({ severity }: { severity: string }) {
  const upper = (severity || 'LOW').toUpperCase();
  const cls: Record<string, string> = {
    CRITICAL: 'badge badge-critical',
    HIGH: 'badge badge-high',
    MEDIUM: 'badge badge-medium',
    LOW: 'badge badge-low',
  };
  const dots: Record<string, string> = {
    CRITICAL: '#FF626B',
    HIGH: '#FB923C',
    MEDIUM: '#FBBF24',
    LOW: '#A89DA0',
  };
  return (
    <span className={cls[upper] || 'badge badge-low'}>
      <span
        className="w-1.5 h-1.5 rounded-full inline-block"
        style={{ backgroundColor: dots[upper] || '#A89DA0' }}
      />
      {upper}
    </span>
  );
}

// ── Data Source Badge ───────────────────────────────────────────────────────
export function DataSourceBadge({ source }: { source?: string | null }) {
  const lower = (source || 'demo').toLowerCase();
  const map: Record<string, { cls: string; label: string }> = {
    live: { cls: 'badge badge-info', label: 'Live' },
    pcap: { cls: 'badge badge-pcap', label: 'PCAP' },
    demo: { cls: 'badge badge-demo', label: 'Demo' },
    dataset: { cls: 'badge badge-dataset', label: 'Dataset' },
  };
  const cfg = map[lower] || { cls: 'badge badge-low', label: lower.toUpperCase() };
  return <span className={cfg.cls}>{cfg.label}</span>;
}

// ── Alert / Incident Status Badge ───────────────────────────────────────────
export function StatusBadge({ status }: { status?: string | null }) {
  const upper = (status || 'NEW').toUpperCase();
  const map: Record<string, string> = {
    NEW: 'badge badge-new',
    ACKNOWLEDGED: 'badge badge-info',
    INVESTIGATING: 'badge badge-investigating',
    UNDER_INVESTIGATION: 'badge badge-investigating',
    RESOLVED: 'badge badge-resolved',
    FALSE_POSITIVE: 'badge badge-false-positive',
  };
  return <span className={map[upper] || 'badge badge-low'}>{upper.replace(/_/g, ' ')}</span>;
}

// ── Risk Score Cell (Canonical 0-24 / 25-49 / 50-74 / 75-100) ───────────────
export function RiskScore({ score }: { score: number | null | undefined }) {
  const val = Number(score ?? 0);
  const color = canonicalRiskColor(val);
  return (
    <span className="font-mono tabular-nums font-semibold" style={{ color }}>
      {Math.round(val)}
    </span>
  );
}

// ── Severity label helper ───────────────────────────────────────────────────
export function riskLabel(score: number): 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' {
  return canonicalRiskLabel(score);
}

// ── Threat color palette (Burgundy / Crimson / Coral / Peach / Semantic) ────
export const THREAT_COLORS: Record<string, string> = {
  'DDoS': '#E25454',
  'DoS Hulk': '#FF806A',
  'DoS GoldenEye': '#FFB29D',
  'DoS Slowloris': '#FB923C',
  'DoS SlowHTTPTest': '#FBBF24',
  'FTP-Patator': '#C9424B',
  'SSH-Patator': '#E25454',
  'PortScan': '#FF9680',
  'Bot': '#FF626B',
  'Heartbleed': '#A52E36',
  'Infiltration': '#E86A6A',
  'Web Attack-Brute Force': '#FDBA74',
  'Web Attack-XSS': '#FBBF24',
  'Web Attack-SQL Injection': '#FF626B',
  'Unclassified Anomaly': '#FBBF24',
  'BENIGN': '#6E5A60',
};

export function getThreatColor(name: string): string {
  return THREAT_COLORS[name] || '#FF806A';
}

// ── Chart tooltip style ─────────────────────────────────────────────────────
export const CHART_TOOLTIP_STYLE = {
  contentStyle: {
    backgroundColor: '#28191D',
    border: '1px solid #69363F',
    borderRadius: '10px',
    fontSize: '12px',
    color: '#FFF4F1',
    boxShadow: '0 8px 24px rgba(0, 0, 0, 0.45)',
  },
  labelStyle: { color: '#FFB29D', marginBottom: 4, fontWeight: 600 },
  itemStyle: { color: '#FFE5DE' },
  cursor: { stroke: 'rgba(255, 178, 157, 0.35)', strokeWidth: 1, fill: 'rgba(53, 16, 22, 0.35)' },
};

// ── Spinner ─────────────────────────────────────────────────────────────────
export function Spinner({ size = 20, className = '' }: { size?: number; className?: string }) {
  return (
    <svg
      className={`spinner ${className}`}
      style={{ color: 'var(--brand-coral)' }}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-label="Loading"
    >
      <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" strokeOpacity="0.22" />
      <path d="M12 2a10 10 0 0 1 10 10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

// ── Page Header ─────────────────────────────────────────────────────────────
export function PageHeader({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 mb-5">
      <div className="min-w-0">
        <h2 className="text-[22px] font-semibold tracking-tight" style={{ color: 'var(--text-primary)' }}>
          {title}
        </h2>
        {subtitle && (
          <p className="text-[13px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
            {subtitle}
          </p>
        )}
      </div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  );
}

// ── Empty State (for tables & panels) ───────────────────────────────────────
export function EmptyState({
  message = 'No matching records available.',
  action,
}: {
  message?: string;
  action?: React.ReactNode;
}) {
  return (
    <tr>
      <td colSpan={99} className="px-4 py-12 text-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
        <div className="flex flex-col items-center gap-3">
          <span>{message}</span>
          {action}
        </div>
      </td>
    </tr>
  );
}

// ── Copy to Clipboard Button ────────────────────────────────────────────────
export function CopyButton({ value, label }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!value) return;
    navigator.clipboard?.writeText(value).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    }).catch(() => {});
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      title={copied ? 'Copied' : label || `Copy ${value}`}
      aria-label={copied ? 'Copied' : label || `Copy ${value}`}
      className="inline-flex items-center justify-center p-1 rounded hover:bg-[#301B20] transition-colors"
      style={{ color: copied ? 'var(--success)' : 'var(--text-muted)' }}
    >
      {copied ? <Check size={12} /> : <Copy size={12} />}
    </button>
  );
}
