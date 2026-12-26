import { useState, useEffect } from 'react';
import {
  FileText,
  Download,
  RefreshCw,
  Filter,
  Eye,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  ListChecks,
} from 'lucide-react';
import client from '../../api/client';
import { EmptyState } from '../../components/shared';
import { useSectionFilters, useTimePreferences } from '../../hooks/useFilters';
import { useToast } from '../../components/ui/ToastContext';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { getDisplayTimezone } from '../../utils/dateTime';
import { DATA_SOURCE_LABELS } from '../../utils/terminology';
import DeveloperWatermark from '../../components/ui/DeveloperWatermark';

const REPORT_TYPES = [
  { id: 'daily_summary', label: 'Daily Security Summary' },
  { id: 'weekly_summary', label: 'Weekly Security Summary' },
  { id: 'monthly_summary', label: 'Monthly Security Report' },
  { id: 'network_traffic', label: 'Network Traffic Report' },
  { id: 'threat_detection', label: 'Threat Detection Report' },
  { id: 'incident_report', label: 'Incident Investigation Report' },
  { id: 'threat_intelligence', label: 'Threat Intelligence Report' },
  { id: 'threat_distribution', label: 'Threat Distribution Report' },
  { id: 'risk_assessment', label: 'Risk Assessment Report' },
  { id: 'ml_evaluation', label: 'ML Evaluation Report' },
  { id: 'system_performance', label: 'System Performance Report' },
  { id: 'custom_report', label: 'Custom Security Report' },
];

const REPORT_STYLES: { id: 'executive' | 'detailed' | 'technical'; label: string }[] = [
  { id: 'executive', label: 'Executive Report' },
  { id: 'detailed', label: 'Detailed Security Report' },
  { id: 'technical', label: 'Technical Investigation Report' },
];

interface SessionOption {
  id: number;
  interface_name: string | null;
  mode: string;
  event_count: number;
}

const PRIORITY_BADGE: Record<string, string> = {
  P1: 'badge-critical',
  P2: 'badge-high',
  P3: 'badge-medium',
  P4: 'badge-low',
};

export default function ReportsTab() {
  const { notify } = useToast();
  const { filters, setFilters } = useSectionFilters('reports');
  const { timePrefs } = useTimePreferences();
  const [history, setHistory] = useState<any[]>([]);
  const [sessions, setSessions] = useState<SessionOption[]>([]);
  const [downloading, setDownloading] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [preview, setPreview] = useState<any | null>(null);

  const loadHistory = async () => {
    try {
      const res = await client.get('/reports/history');
      setHistory(res.data || []);
    } catch {
      // ignore transient error
    }
  };

  const loadSessions = async () => {
    try {
      const res = await client.get('/analytics/sessions', { params: { limit: 25 } });
      setSessions(res.data?.sessions || []);
    } catch {
      // ignore transient error
    }
  };

  useEffect(() => {
    loadHistory();
    loadSessions();
  }, []);

  const queryParams = () => ({
    report_type: filters.reportType,
    report_style: filters.reportStyle || 'detailed',
    data_source: filters.dataSource,
    session_id: filters.sessionId || 'all',
    tz: getDisplayTimezone(timePrefs.timezone),
  });

  const loadPreview = async () => {
    setPreviewLoading(true);
    try {
      const res = await client.get('/reports/preview', { params: queryParams() });
      setPreview(res.data);
      notify('Loaded report narrative preview', 'success');
    } catch {
      notify('Failed to load report preview.', 'error');
    } finally {
      setPreviewLoading(false);
    }
  };

  const downloadReport = async () => {
    setDownloading(true);
    try {
      const res = await client.get('/reports/generate', {
        params: {
          ...queryParams(),
          format: filters.format,
        },
        responseType: 'blob',
      });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const a = document.createElement('a');
      a.href = url;
      a.download = `intrusence_${filters.reportType}_${filters.reportStyle || 'detailed'}.${filters.format}`;
      a.click();
      window.URL.revokeObjectURL(url);
      notify(`Generated ${filters.format.toUpperCase()} report`, 'success');
      await loadHistory();
    } catch {
      notify('Failed to generate report.', 'error');
    } finally {
      setDownloading(false);
    }
  };

  const selectedLabel = REPORT_TYPES.find((r) => r.id === filters.reportType)?.label || filters.reportType;
  const selectedStyleLabel = REPORT_STYLES.find((s) => s.id === (filters.reportStyle || 'detailed'))?.label || 'Detailed Security Report';
  const scopeLabel =
    filters.sessionId === 'latest'
      ? 'Latest Capture Session'
      : filters.sessionId === 'all' || !filters.sessionId
      ? 'All Matching Sessions'
      : `Session #${filters.sessionId}`;

  const overall: string = preview?.risk_assessment?.overall_security_assessment || '';
  const assessmentTone = overall.includes('Critical')
    ? 'var(--danger)'
    : overall.includes('High-priority')
    ? 'var(--brand-crimson)'
    : overall.includes('Elevated')
    ? 'var(--warning)'
    : overall.includes('Low observed')
    ? 'var(--success)'
    : 'var(--text-secondary)';

  return (
    <div className="space-y-4 max-w-6xl">
      <div className="surface-card p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-3 items-end">
          <div>
            <label htmlFor="rep-type" className="text-[12px] block mb-1.5" style={{ color: 'var(--text-secondary)' }}>
              Report Type
            </label>
            <select
              id="rep-type"
              value={filters.reportType}
              onChange={(e) => setFilters({ reportType: e.target.value })}
              className="form-input form-select"
            >
              {REPORT_TYPES.map((r) => (
                <option key={r.id} value={r.id}>{r.label}</option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="rep-style" className="text-[12px] block mb-1.5" style={{ color: 'var(--text-secondary)' }}>
              Report Style
            </label>
            <select
              id="rep-style"
              value={filters.reportStyle || 'detailed'}
              onChange={(e) => setFilters({ reportStyle: e.target.value as 'executive' | 'detailed' | 'technical' })}
              className="form-input form-select"
            >
              {REPORT_STYLES.map((s) => (
                <option key={s.id} value={s.id}>{s.label}</option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="rep-session" className="text-[12px] block mb-1.5" style={{ color: 'var(--text-secondary)' }}>
              Capture Scope
            </label>
            <select
              id="rep-session"
              value={filters.sessionId || 'latest'}
              onChange={(e) => setFilters({ sessionId: e.target.value })}
              className="form-input form-select"
            >
              <option value="latest">Latest Capture Session</option>
              <option value="all">All Historical Sessions</option>
              {sessions.map((s) => (
                <option key={s.id} value={String(s.id)}>
                  Session #{s.id} ({s.mode}, {s.event_count} events)
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="rep-src" className="text-[12px] block mb-1.5" style={{ color: 'var(--text-secondary)' }}>
              Data Source
            </label>
            <select
              id="rep-src"
              value={filters.dataSource}
              onChange={(e) => setFilters({ dataSource: e.target.value })}
              className="form-input form-select"
            >
              <option value="all">All Data Sources</option>
              <option value="live">Live Capture</option>
              <option value="pcap">PCAP File</option>
              <option value="demo">Demonstration</option>
            </select>
          </div>
          <div>
            <label htmlFor="rep-fmt" className="text-[12px] block mb-1.5" style={{ color: 'var(--text-secondary)' }}>
              Format
            </label>
            <select
              id="rep-fmt"
              value={filters.format}
              onChange={(e) => setFilters({ format: e.target.value as 'pdf' | 'csv' | 'json' })}
              className="form-input form-select"
            >
              <option value="pdf">PDF Document</option>
              <option value="csv">CSV Spreadsheet</option>
              <option value="json">JSON Data</option>
            </select>
          </div>
        </div>

        {/* Explicit Included Filters Preview */}
        <div
          className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl text-[12px]"
          style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}
        >
          <div className="flex flex-wrap items-center gap-2">
            <Filter size={13} style={{ color: 'var(--brand-peach)' }} />
            <span style={{ color: 'var(--text-muted)' }}>Included:</span>
            <span className="badge badge-brand">{selectedLabel}</span>
            <span className="badge badge-medium">{selectedStyleLabel}</span>
            <span className="badge badge-info">{scopeLabel}</span>
            <span className="badge badge-info">{DATA_SOURCE_LABELS[filters.dataSource] || filters.dataSource}</span>
            <span className="badge badge-low">{filters.format.toUpperCase()}</span>
          </div>
          <div className="flex items-center gap-2">
            <button type="button" onClick={loadPreview} disabled={previewLoading} className="btn btn-secondary btn-sm">
              <Eye size={14} /> {previewLoading ? 'Loading…' : 'Preview Narrative'}
            </button>
            <button type="button" onClick={downloadReport} disabled={downloading} className="btn btn-primary btn-sm">
              <Download size={14} /> {downloading ? 'Generating…' : 'Generate & Download'}
            </button>
          </div>
        </div>
      </div>

      {/* Live In-App Narrative Preview */}
      {preview && (
        <div className="surface-card p-5 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-3 pb-3" style={{ borderBottom: '1px solid var(--border-default)' }}>
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-[14px] font-semibold" style={{ color: assessmentTone }}>
                <ShieldAlert size={16} />
                <span>Overall Security Assessment: {overall || 'Insufficient evidence for assessment'}</span>
              </div>
              <p className="text-[12.5px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
                {preview.risk_assessment?.assessment_rationale}
              </p>
            </div>
            {preview.validation && (
              <span
                className={`badge ${preview.validation.passed ? 'badge-low' : 'badge-high'} flex items-center gap-1`}
              >
                {preview.validation.passed ? <CheckCircle2 size={12} /> : <AlertTriangle size={12} />}
                {preview.validation.passed ? 'Validated' : 'Check Warnings'} ({preview.validation.checks_passed}/{preview.validation.checks_run})
              </span>
            )}
          </div>

          {/* Executive Summary Narrative */}
          <div className="space-y-2">
            <h3 className="text-[13.5px] font-semibold" style={{ color: 'var(--brand-peach)' }}>Executive Summary</h3>
            <p className="text-[12.5px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
              {preview.executive_summary?.overview_paragraph}
            </p>
            <p className="text-[12.5px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
              {preview.executive_summary?.detection_significance_paragraph}
            </p>
            <p className="text-[12.5px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
              {preview.executive_summary?.risk_posture_paragraph}
            </p>
          </div>

          {/* Key Observations & Unresolved Concerns */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="rounded-xl p-3.5 space-y-1.5" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div className="text-[12px] font-semibold" style={{ color: 'var(--text-primary)' }}>Major Observations</div>
              <ul className="space-y-1 text-[12px] list-disc pl-4" style={{ color: 'var(--text-secondary)' }}>
                {(preview.executive_summary?.major_observations || []).map((m: string, idx: number) => (
                  <li key={idx}>{m}</li>
                ))}
              </ul>
            </div>
            <div className="rounded-xl p-3.5 space-y-1.5" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div className="text-[12px] font-semibold" style={{ color: 'var(--text-primary)' }}>Unresolved Concerns</div>
              {(preview.executive_summary?.unresolved_concerns || []).length === 0 ? (
                <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>No unresolved concerns recorded for this scope.</p>
              ) : (
                <ul className="space-y-1 text-[12px] list-disc pl-4" style={{ color: 'var(--text-secondary)' }}>
                  {preview.executive_summary.unresolved_concerns.map((u: string, idx: number) => (
                    <li key={idx}>{u}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Threat Assessments */}
          {(preview.threat_assessments || []).length > 0 && (
            <div className="space-y-2">
              <h3 className="text-[13.5px] font-semibold" style={{ color: 'var(--brand-peach)' }}>Observed Threat Assessments</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {preview.threat_assessments.map((ta: any) => (
                  <div
                    key={ta.category}
                    className="rounded-xl p-3.5 space-y-1.5"
                    style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-default)' }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>{ta.category}</span>
                      <span className="badge badge-brand">{ta.event_count} ({ta.pct_of_all_flows}%)</span>
                    </div>
                    <p className="text-[11.5px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
                      {ta.plain_english_explanation}
                    </p>
                    <div className="text-[11px] font-mono" style={{ color: 'var(--text-muted)' }}>
                      Max risk: {ta.max_risk_score}/100 · Status: {ta.investigation_status}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Recommendations */}
          {(preview.recommendations || []).length > 0 && (
            <div className="space-y-2">
              <h3 className="text-[13.5px] font-semibold flex items-center gap-1.5" style={{ color: 'var(--brand-peach)' }}>
                <ListChecks size={14} /> Prioritized Defensive Recommendations ({preview.recommendations.length})
              </h3>
              <div className="overflow-x-auto rounded-xl" style={{ border: '1px solid var(--border-default)' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Priority</th>
                      <th>Recommendation & Action</th>
                      <th>Owner</th>
                      <th>Timeframe</th>
                    </tr>
                  </thead>
                  <tbody>
                    {preview.recommendations.map((rec: any) => (
                      <tr key={rec.id}>
                        <td className="font-mono text-[11.5px]">{rec.id}</td>
                        <td><span className={`badge ${PRIORITY_BADGE[rec.priority] || 'badge-low'}`}>{rec.priority}</span></td>
                        <td className="text-[12px] space-y-0.5">
                          <div className="font-semibold" style={{ color: 'var(--text-primary)' }}>{rec.title}</div>
                          <div style={{ color: 'var(--text-secondary)' }}>{rec.recommended_action}</div>
                          <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>Verify: {rec.verification_criteria}</div>
                        </td>
                        <td className="text-[11.5px] whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>{rec.responsible_role}</td>
                        <td className="text-[11.5px] whitespace-nowrap" style={{ color: 'var(--text-muted)' }}>{rec.timeframe}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Action Plan */}
          {preview.action_plan && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {[
                { label: 'Immediate Actions', items: preview.action_plan.immediate_actions || [] },
                { label: 'Short-Term Improvements', items: preview.action_plan.short_term_improvements || [] },
                { label: 'Long-Term Improvements', items: preview.action_plan.long_term_improvements || [] },
              ].map((grp) => (
                <div
                  key={grp.label}
                  className="rounded-xl p-3 space-y-1.5"
                  style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}
                >
                  <div className="text-[12px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                    {grp.label} ({grp.items.length})
                  </div>
                  {grp.items.length === 0 ? (
                    <p className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>None triggered.</p>
                  ) : (
                    <ul className="space-y-1 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                      {grp.items.map((it: any) => (
                        <li key={it.id}>
                          <span className="font-mono">{it.id}</span> [{it.priority}] {it.title}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              ))}
            </div>
          )}

          {/* Limitations */}
          <div className="text-[11.5px] pt-2 space-y-1" style={{ borderTop: '1px solid var(--border-default)', color: 'var(--text-muted)' }}>
            <div className="font-semibold" style={{ color: 'var(--text-secondary)' }}>Monitoring Limitations & Disclaimers</div>
            {(preview.limitations || []).map((lim: string, idx: number) => (
              <div key={idx}>• {lim}</div>
            ))}
          </div>

          <DeveloperWatermark
            variant="preview"
            reportId={preview.report_id}
            generatedAt={preview.generated_at_display}
          />
        </div>
      )}

      <div className="surface-card overflow-hidden">
        <div className="px-5 py-3 flex items-center justify-between" style={{ borderBottom: '1px solid var(--border-default)' }}>
          <span className="text-[13.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <FileText size={14} style={{ color: 'var(--brand-coral)' }} /> Generated Report History
          </span>
          <button type="button" onClick={loadHistory} className="btn btn-ghost btn-xs" aria-label="Refresh report history">
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Generated At</th>
                <th>Report Type</th>
                <th>Format</th>
                <th>Generated By</th>
              </tr>
            </thead>
            <tbody>
              {history.length === 0 ? (
                <EmptyState message="No reports have been generated yet." />
              ) : (
                history.map((h) => (
                  <tr key={h.id}>
                    <td className="font-mono text-[12px]" style={{ color: 'var(--text-muted)' }}>#{h.id}</td>
                    <td><Timestamp value={h.generated_at} className="font-mono text-[12px] whitespace-nowrap" /></td>
                    <td className="text-[12.5px]">{h.report_type}</td>
                    <td><span className="badge badge-brand">{h.format}</span></td>
                    <td className="text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>{h.generated_by || '—'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
