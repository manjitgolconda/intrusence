import { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, Info, SearchCode, Download, ExternalLink, ShieldAlert, Radar, RefreshCw, AlertTriangle } from 'lucide-react';
import DetailDrawer from '../../components/ui/DetailDrawer';
import { SeverityBadge, DataSourceBadge, StatusBadge, RiskScore, CopyButton, Spinner } from '../../components/shared';
import client from '../../api/client';
import { useSectionFilters, useTimePreferences, useUserPreferences } from '../../hooks/useFilters';
import { formatDecision } from '../../utils/terminology';
import { formatDateTime } from '../../utils/dateTime';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { useToast } from '../../components/ui/ToastContext';

export type DrawerRecordKind = 'detection' | 'alert' | 'incident' | 'event';

interface SecurityInvestigationDrawerProps {
  open: boolean;
  kind: DrawerRecordKind;
  record: any | null;
  onClose: () => void;
  onAlertStatusChange?: (alertId: number, status: string) => Promise<void>;
  onIncidentUpdated?: () => void;
}

const ALERT_STATUSES = ['NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];
const INC_STATUSES = ['NEW', 'ACKNOWLEDGED', 'UNDER_INVESTIGATION', 'RESOLVED', 'FALSE_POSITIVE'];
const FEEDBACK_LABELS = [
  { id: 'benign', text: 'Benign' },
  { id: 'false_positive', text: 'False Positive' },
  { id: 'suspicious', text: 'Suspicious' },
  { id: 'confirmed_attack', text: 'Confirmed Attack' },
  { id: 'unknown', text: 'Unknown' },
];
const VERIFIED_ATTACK_CATEGORIES = [
  '', 'DDoS', 'DoS Hulk', 'DoS GoldenEye', 'DoS Slowloris', 'DoS SlowHTTPTest',
  'PortScan', 'FTP-Patator', 'SSH-Patator', 'Bot', 'Infiltration', 'Heartbleed',
  'Web Attack-Brute Force', 'Web Attack-XSS', 'Web Attack-SQL Injection', 'Other Attack',
];

export default function SecurityInvestigationDrawer({
  open,
  kind,
  record,
  onClose,
  onAlertStatusChange,
  onIncidentUpdated,
}: SecurityInvestigationDrawerProps) {
  const navigate = useNavigate();
  const { notify } = useToast();
  const { displayMode, isAdvanced } = useUserPreferences();
  const { timePrefs } = useTimePreferences();
  const { setFilters: setInvFilters } = useSectionFilters('flowInvestigation');

  const [incidentDetail, setIncidentDetail] = useState<any>(null);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [tlSearch, setTlSearch] = useState('');
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [noteInput, setNoteInput] = useState('');
  const [assignInput, setAssignInput] = useState('');
  const [verifiedCategory, setVerifiedCategory] = useState('');
  const [reviewSubmitted, setReviewSubmitted] = useState<string | null>(null);
  const [enrichment, setEnrichment] = useState<any>(null);
  const [evidenceItems, setEvidenceItems] = useState<any[]>([]);
  const [signatureAlerts, setSignatureAlerts] = useState<any[]>([]);
  const [loadingEnrich, setLoadingEnrich] = useState(false);
  const [enrichBusy, setEnrichBusy] = useState(false);
  const [busy, setBusy] = useState(false);

  const incidentId = kind === 'incident' ? record?.id : record?.incident_id;
  const eventId = kind === 'detection' || kind === 'event' ? record?.id : record?.event_id;

  const loadEnrichment = useCallback(async (id: number, activeRef?: { current: boolean }) => {
    setLoadingEnrich(true);
    try {
      const [enRes, evRes] = await Promise.all([
        client.get(`/events/${id}/enrichment`),
        client.get(`/events/${id}/evidence`),
      ]);
      if (activeRef && !activeRef.current) return;
      setEnrichment(enRes.data);
      setEvidenceItems(evRes.data?.evidence || []);
      setSignatureAlerts(evRes.data?.signature_alerts || []);
    } catch {
      if (activeRef && !activeRef.current) return;
      setEnrichment(null);
      setEvidenceItems([]);
      setSignatureAlerts([]);
    } finally {
      if (!activeRef || activeRef.current) setLoadingEnrich(false);
    }
  }, []);

  useEffect(() => {
    if (!open || !eventId) {
      setEnrichment(null);
      setEvidenceItems([]);
      setSignatureAlerts([]);
      return;
    }
    const activeRef = { current: true };
    loadEnrichment(eventId, activeRef);
    return () => {
      activeRef.current = false;
    };
  }, [open, eventId, loadEnrichment]);

  const handleEnrichNow = async (forceRefresh = false) => {
    if (!eventId) return;
    setEnrichBusy(true);
    try {
      await client.post(`/events/${eventId}/enrich`, { sync: true, force_refresh: forceRefresh });
      await loadEnrichment(eventId);
      onIncidentUpdated?.();
      notify(`Event #${eventId} enriched from active threat intelligence sources.`, 'success');
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Enrichment requires analyst or admin role.', 'error');
    } finally {
      setEnrichBusy(false);
    }
  };

  useEffect(() => {
    if (!open || !incidentId) {
      setIncidentDetail(null);
      setTimeline([]);
      return;
    }
    let active = true;
    setLoadingDetail(true);
    Promise.all([
      client.get(`/incidents/${incidentId}`),
      client.get(`/incidents/${incidentId}/timeline`),
    ])
      .then(([dRes, tlRes]) => {
        if (!active) return;
        setIncidentDetail(dRes.data);
        setTimeline(tlRes.data?.timeline || []);
        setNoteInput(dRes.data?.notes || '');
        setAssignInput(dRes.data?.assigned_to || '');
      })
      .catch(() => {
        if (active) {
          setIncidentDetail(null);
          setTimeline([]);
        }
      })
      .finally(() => {
        if (active) setLoadingDetail(false);
      });
    return () => {
      active = false;
    };
  }, [open, incidentId]);

  if (!record) return null;

  const riskScore = record.risk_score ?? record.highest_risk_score ?? 0;
  const title =
    kind === 'incident'
      ? `Incident #${record.id} · ${record.title}`
      : record.attack_type || formatDecision(record.decision, displayMode) || record.prediction || 'Security Record';
  const srcIp = record.source_ip || record.primary_source_ip || '—';
  const dstIp = record.destination_ip || record.target_ip || '—';
  const explanation = record.explanation || incidentDetail?.explanation;
  const riskComponents = record.risk_components;
  const recommendations: string[] = record.recommendations || incidentDetail?.recommendations || [];

  const handleAlertStatus = async (status: string) => {
    if (!onAlertStatusChange) return;
    setBusy(true);
    try {
      await onAlertStatusChange(record.id, status);
      notify(`Alert #${record.id} marked ${status.replace('_', ' ')}`, 'success');
    } finally {
      setBusy(false);
    }
  };

  const handleUpdateIncident = async (payload: any) => {
    if (!incidentId) return;
    setBusy(true);
    try {
      await client.patch(`/incidents/${incidentId}`, payload);
      const [dRes, tlRes] = await Promise.all([
        client.get(`/incidents/${incidentId}`),
        client.get(`/incidents/${incidentId}/timeline`),
      ]);
      setIncidentDetail(dRes.data);
      setTimeline(tlRes.data?.timeline || []);
      onIncidentUpdated?.();
      notify(`Incident #${incidentId} updated`, 'success');
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Update requires analyst or admin role.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const submitFeedback = async (label: string) => {
    setBusy(true);
    try {
      const payload = {
        label,
        verified_attack_category: verifiedCategory || undefined,
        notes: noteInput || undefined,
      };
      if (incidentId) {
        await client.post(`/incidents/${incidentId}/feedback`, payload);
        const tlRes = await client.get(`/incidents/${incidentId}/timeline`);
        setTimeline(tlRes.data?.timeline || []);
      } else if (eventId) {
        await client.post(`/events/${eventId}/feedback`, payload);
      } else {
        return;
      }
      setReviewSubmitted(label);
      onIncidentUpdated?.();
      notify(`Recorded analyst review: ${label.replace(/_/g, ' ')}`, 'success');
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Feedback requires analyst or admin role.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const exportTimeline = async (fmt: 'csv' | 'json') => {
    if (!incidentId) return;
    try {
      const r = await client.get(`/incidents/${incidentId}/timeline/export?format=${fmt}`, { responseType: 'blob' });
      const url = URL.createObjectURL(r.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `incident_${incidentId}_timeline.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      notify('Unable to export timeline.', 'error');
    }
  };

  const filteredTimeline = timeline.filter((t) => {
    if (!tlSearch.trim()) return true;
    const s = tlSearch.toLowerCase();
    return (
      t.kind?.toLowerCase().includes(s) ||
      t.summary?.toLowerCase().includes(s) ||
      t.actor?.toLowerCase().includes(s)
    );
  });

  return (
    <DetailDrawer
      open={open}
      onClose={onClose}
      title={title}
      subtitle={`${srcIp} → ${dstIp}${record.timestamp || record.last_seen ? ` · ${formatDateTime(record.timestamp || record.last_seen, timePrefs)}` : ''}`}
      headerExtra={<SeverityBadge severity={record.severity} />}
    >
      <div className="space-y-5 text-[13px]">
        {/* 1. Original ML Decision Summary Grid */}
        <section className="space-y-2">
          <h4 className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
            Original ML Decision (Immutable)
          </h4>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            <MetaTile label="Original Risk" value={<RiskScore score={riskScore} />} />
            <MetaTile label="Data Source" value={<DataSourceBadge source={record.data_source} />} />
            <MetaTile
              label="IF Deviation (0–100)"
              value={record.anomaly_score != null ? `${Number(record.anomaly_score).toFixed(1)} (not prob)` : '—'}
              mono
            />
            <MetaTile
              label="ML Status"
              value={record.status ? <StatusBadge status={record.status} /> : formatDecision(record.decision, displayMode)}
            />
          </div>
        </section>

        {/* Model Disagreement / Uncertainty Notice */}
        {record.is_anomaly && Number(record.benign_probability || 0) >= 0.95 && record.prediction !== 'MALICIOUS' && (
          <section className="flex items-start gap-2 p-3 rounded-xl text-[12px]" style={{ background: 'rgba(251,191,36,0.10)', border: '1px solid rgba(251,191,36,0.45)', color: 'var(--warning)' }}>
            <AlertTriangle size={15} className="shrink-0 mt-0.5" />
            <div>
              <strong>Model Disagreement / High Uncertainty:</strong> Isolation Forest flagged statistical deviation ({record.anomaly_score != null ? Number(record.anomaly_score).toFixed(1) : '—'}/100, <em>not</em> attack probability), while Random Forest predicted <strong>BENIGN ({(Number(record.benign_probability) * 100).toFixed(2)}%)</strong>. Verify contextual rule evidence before escalating.
            </div>
          </section>
        )}

        {/* Separated RF Probability Breakdown (Never show Benign Prob as Attack Confidence!) */}
        {(record.benign_probability != null || record.highest_attack_probability != null || record.rf_probabilities) && (
          <section className="p-3.5 rounded-xl space-y-2" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
            <h4 className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
              Stage 2 Random Forest Probability Separation
            </h4>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[12px] font-mono">
              <div className="p-2 rounded-lg" style={{ background: 'var(--bg-card)' }}>
                <div className="text-[10px] font-sans" style={{ color: 'var(--text-muted)' }}>Benign Class Prob</div>
                <div className="font-semibold" style={{ color: 'var(--success)' }}>
                  {record.benign_probability != null ? `${(Number(record.benign_probability) * 100).toFixed(2)}%` : '—'}
                </div>
              </div>
              <div className="p-2 rounded-lg" style={{ background: 'var(--bg-card)' }}>
                <div className="text-[10px] font-sans" style={{ color: 'var(--text-muted)' }}>Summed Attack Prob</div>
                <div className="font-semibold" style={{ color: 'var(--warning)' }}>
                  {record.summed_attack_probability != null
                    ? `${(Number(record.summed_attack_probability) * 100).toFixed(2)}%`
                    : record.benign_probability != null
                      ? `${(Math.max(0, 1 - Number(record.benign_probability)) * 100).toFixed(2)}%`
                      : '—'}
                </div>
              </div>
              <div className="p-2 rounded-lg" style={{ background: 'var(--bg-card)' }}>
                <div className="text-[10px] font-sans" style={{ color: 'var(--text-muted)' }}>Highest Attack Prob</div>
                <div className="font-semibold" style={{ color: 'var(--danger)' }}>
                  {record.highest_attack_probability != null ? `${(Number(record.highest_attack_probability) * 100).toFixed(2)}%` : '—'}
                </div>
              </div>
              <div className="p-2 rounded-lg" style={{ background: 'var(--bg-card)' }}>
                <div className="text-[10px] font-sans" style={{ color: 'var(--text-muted)' }}>Top Attack Candidate</div>
                <div className="font-semibold truncate" style={{ color: 'var(--brand-peach)' }}>
                  {record.highest_attack_class && Number(record.highest_attack_probability || 0) > 0
                    ? record.highest_attack_class
                    : 'None (0.00%)'}
                </div>
              </div>
            </div>
            {record.rf_probabilities && Object.keys(record.rf_probabilities).length > 0 && (
              <div className="text-[11px] font-mono pt-1" style={{ color: 'var(--text-secondary)' }}>
                Top candidates:{' '}
                {Object.entries(record.rf_probabilities)
                  .slice(0, 3)
                  .map(([cls, p]: any) => `${cls}: ${(Number(p) * 100).toFixed(1)}%`)
                  .join(' · ')}
              </div>
            )}
            {record.decision_reason && (
              <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                Decision reason: <span className="font-mono">{record.decision_reason}</span>
              </div>
            )}
          </section>
        )}

        {/* 4. Behavioural Analysis (Stage 3 Contextual) */}
        {record.contextual_assessment && (
          <section className="p-3.5 rounded-xl space-y-2" style={{ background: 'var(--bg-input)', border: '1px solid var(--brand-wine)' }}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-[12px] font-semibold" style={{ color: 'var(--brand-peach)' }}>
                Behavioural Analysis: {record.contextual_assessment.behaviour_label || record.contextual_assessment.behaviour_category}
              </h4>
              <span className="badge badge-brand">
                Evidence: {record.contextual_assessment.evidence_strength || 'LOW'}
              </span>
            </div>
            <ul className="list-disc pl-5 space-y-1 text-[12px]" style={{ color: 'var(--text-secondary)' }}>
              {(record.contextual_assessment.supporting_observations || []).map((obs: string, idx: number) => (
                <li key={idx}>{obs}</li>
              ))}
            </ul>
            <div className="text-[11px] font-mono flex flex-wrap gap-x-3 gap-y-1" style={{ color: 'var(--text-secondary)' }}>
              <span>Rule ID: <strong>{record.contextual_assessment.rule_id || record.contextual_assessment.decision_reason || '—'}</strong></span>
              {record.contextual_assessment.scan_type && (
                <span>Scan Type: <strong>{record.contextual_assessment.scan_type}</strong></span>
              )}
              {record.contextual_assessment.unique_probe_ports_on_target != null && (
                <span>Probed Ports: <strong>{record.contextual_assessment.unique_probe_ports_on_target}</strong></span>
              )}
              {record.contextual_assessment.unique_probe_targets != null && (
                <span>Probed Hosts: <strong>{record.contextual_assessment.unique_probe_targets}</strong></span>
              )}
              {record.contextual_assessment.probe_ratio != null && (
                <span>Probe Ratio: <strong>{(Number(record.contextual_assessment.probe_ratio) * 100).toFixed(0)}%</strong></span>
              )}
            </div>
            <div className="text-[11px] font-mono" style={{ color: 'var(--text-muted)' }}>
              Rule version: {record.contextual_assessment.analyzer_version} · Baseline: {record.contextual_assessment.baseline_status}
              {record.contextual_assessment.baseline_corroborated ? ' (corroborated benign)' : ''}
            </div>
          </section>
        )}

        {/* 2. Threat Intelligence Evidence & 3. Signature Analysis & 5. Final Assessment */}
        {eventId && (
          <>
            <section className="p-3.5 rounded-xl space-y-2.5" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-[12px] font-semibold flex items-center gap-1.5" style={{ color: 'var(--brand-peach)' }}>
                  <ShieldAlert size={14} /> Threat Intelligence
                </h4>
                <button
                  type="button"
                  disabled={enrichBusy}
                  onClick={() => handleEnrichNow(!!enrichment?.updated_at)}
                  className="btn btn-ghost btn-xs"
                  style={{ color: 'var(--brand-peach)' }}
                >
                  <RefreshCw size={12} className={enrichBusy ? 'animate-spin' : ''} />
                  {enrichBusy ? 'Enriching…' : enrichment?.updated_at ? 'Re-Enrich' : 'Enrich Now'}
                </button>
              </div>
              {loadingEnrich ? (
                <div className="flex justify-center py-3"><Spinner size={18} /></div>
              ) : evidenceItems.filter((i) => !['suricata', 'zeek'].includes(String(i.source).toLowerCase())).length === 0 ? (
                <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  No active external or local IOC hits recorded for this event. Missing threat intelligence never proves traffic is benign.
                </p>
              ) : (
                <div className="space-y-2">
                  {evidenceItems
                    .filter((i) => !['suricata', 'zeek'].includes(String(i.source).toLowerCase()))
                    .map((ev) => (
                      <div key={ev.id} className="p-2.5 rounded-lg space-y-1 text-[12px]" style={{ background: 'var(--bg-card)', border: '1px solid var(--border-default)' }}>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold uppercase text-[11px]" style={{ color: 'var(--brand-coral)' }}>
                            {ev.source} · {ev.evidence_type}
                          </span>
                          <span className="font-mono text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                            lineage: {ev.feed_lineage || ev.source}
                          </span>
                        </div>
                        <div className="font-mono text-[11.5px]" style={{ color: 'var(--text-primary)' }}>
                          {ev.indicator_value || '—'}
                          {ev.proposed_category ? ` → ${ev.proposed_category}` : ''}
                          {ev.provider_confidence != null ? ` (provider conf: ${ev.provider_confidence})` : ''}
                        </div>
                        {Array.isArray(ev.observations) && ev.observations.length > 0 && (
                          <ul className="list-disc pl-4 space-y-0.5 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                            {ev.observations.map((o: string, idx: number) => <li key={idx}>{o}</li>)}
                          </ul>
                        )}
                        {ev.limitations && (
                          <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                            Limitation: {ev.limitations}
                          </div>
                        )}
                        <div className="text-[10.5px] font-mono" style={{ color: 'var(--text-muted)' }}>
                          Retrieved: <Timestamp value={ev.retrieved_at} className="font-mono text-[10.5px]" />
                          {ev.expires_at ? <> · Expires: <Timestamp value={ev.expires_at} className="font-mono text-[10.5px]" /></> : null}
                        </div>
                      </div>
                    ))}
                </div>
              )}
            </section>

            <section className="p-3.5 rounded-xl space-y-2.5" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <h4 className="text-[12px] font-semibold flex items-center gap-1.5" style={{ color: 'var(--brand-peach)' }}>
                <Radar size={14} /> Signature Analysis (Suricata / Zeek)
              </h4>
              {signatureAlerts.length === 0 ? (
                <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  No correlated Suricata or Zeek sensor alerts matched this flow&apos;s canonical 5-tuple and timestamp window.
                </p>
              ) : (
                <div className="space-y-2">
                  {signatureAlerts.map((sa) => (
                    <div key={sa.id} className="p-2.5 rounded-lg text-[12px] space-y-1" style={{ background: 'var(--bg-card)', border: '1px solid var(--border-default)' }}>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold uppercase text-[11px]" style={{ color: 'var(--brand-coral)' }}>
                          {sa.sensor} {sa.signature_id ? `· ${sa.signature_id}` : ''}
                        </span>
                        <SeverityBadge severity={sa.severity} />
                      </div>
                      <div style={{ color: 'var(--text-primary)' }}>{sa.signature_desc}</div>
                      <div className="text-[10.5px] font-mono" style={{ color: 'var(--text-muted)' }}>
                        Category: {sa.category || '—'} · <Timestamp value={sa.timestamp} className="font-mono text-[10.5px]" />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="p-3.5 rounded-xl space-y-2.5" style={{ background: 'var(--bg-selected)', border: '1px solid var(--brand-wine)' }}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-[12px] font-semibold" style={{ color: 'var(--brand-blush)' }}>
                  Final Assessment
                </h4>
                <span className="badge badge-brand font-mono text-[10.5px]">
                  {enrichment?.enrichment_status || record.enrichment_status || 'NOT_REQUESTED'}
                </span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[12px]">
                <MetaTile
                  label="Enriched Decision"
                  value={formatDecision(enrichment?.enriched_decision || record.enriched_decision || record.decision, displayMode)}
                />
                <MetaTile
                  label="Evidence Strength"
                  value={enrichment?.evidence_strength || record.evidence_strength || 'INSUFFICIENT'}
                  mono
                />
                <MetaTile
                  label="Original Risk"
                  value={<RiskScore score={enrichment?.original_risk_score ?? riskScore} />}
                />
                <MetaTile
                  label="Enhanced Risk"
                  value={<RiskScore score={enrichment?.enhanced_risk_score ?? riskScore} />}
                />
              </div>
              {enrichment?.conflicting_evidence && (
                <div className="flex items-start gap-2 p-2.5 rounded-lg text-[11.5px]" style={{ background: 'rgba(255,128,106,0.12)', color: 'var(--brand-coral)', border: '1px solid var(--brand-coral)' }}>
                  <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                  <span>Conflicting evidence detected between sources (e.g., known benign infrastructure vs malicious report). Escalation paused for analyst review.</span>
                </div>
              )}
              {enrichment?.explanation && (
                <p className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                  {enrichment.explanation}
                </p>
              )}
              <div className="text-[10.5px] font-mono" style={{ color: 'var(--text-muted)' }}>
                Formula: {enrichment?.risk_formula_version || 'baseline-v1'}
                {enrichment?.updated_at ? <> · Updated: <Timestamp value={enrichment.updated_at} className="font-mono text-[10.5px]" /></> : null}
              </div>
            </section>
          </>
        )}

        {/* Cross-Links to Associated Records */}
        <section className="flex flex-wrap gap-2">
          {record.flow_id && (
            <button
              type="button"
              onClick={() => {
                setInvFilters({ selectedFlowId: record.flow_id });
                onClose();
                navigate('/network-monitor/investigation');
              }}
              className="btn btn-ghost btn-xs"
              style={{ color: 'var(--brand-peach)' }}
            >
              <SearchCode size={12} /> Inspect Flow Journey
            </button>
          )}
          {record.source_ip && (
            <span className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] font-mono" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              Src: {srcIp} <CopyButton value={srcIp} />
            </span>
          )}
          {record.destination_ip && (
            <span className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11.5px] font-mono" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              Dst: {dstIp} <CopyButton value={dstIp} />
            </span>
          )}
          {incidentId && kind !== 'incident' && (
            <button
              type="button"
              onClick={() => {
                onClose();
                navigate('/security-center/incidents');
              }}
              className="btn btn-ghost btn-xs"
            >
              <ExternalLink size={12} /> Incident #{incidentId}
            </button>
          )}
        </section>

        {/* Alert Workflow Actions */}
        {kind === 'alert' && onAlertStatusChange && (
          <section className="p-3.5 rounded-xl space-y-2" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
            <h4 className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
              Alert Triage Status
            </h4>
            <div className="flex flex-wrap gap-2">
              {ALERT_STATUSES.map((s) => (
                <button
                  key={s}
                  type="button"
                  disabled={busy || record.status === s}
                  onClick={() => handleAlertStatus(s)}
                  className={`btn btn-xs ${record.status === s ? 'btn-primary' : 'btn-ghost'}`}
                >
                  {s.replace('_', ' ')}
                </button>
              ))}
            </div>
          </section>
        )}

        {/* Measured Detection Explanation */}
        {explanation && (explanation.summary?.length > 0 || explanation.top_features?.length > 0) && (
          <section className="p-4 rounded-xl space-y-3" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
            <h4 className="text-[12.5px] font-semibold flex items-center gap-1.5" style={{ color: 'var(--brand-peach)' }}>
              <Info size={14} /> Detection Explanation {isAdvanced && explanation.method ? `(${explanation.method})` : ''}
            </h4>
            {explanation.summary?.length > 0 && (
              <ul className="list-disc pl-5 space-y-1 text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
                {explanation.summary.map((line: string, i: number) => (
                  <li key={i}>{line}</li>
                ))}
              </ul>
            )}
            {explanation.top_features?.length > 0 && (
              <div className="overflow-x-auto">
                <table className="data-table text-[12px]">
                  <thead>
                    <tr>
                      <th>Feature</th>
                      <th>Measured</th>
                      <th>z-score</th>
                      <th>Direction</th>
                    </tr>
                  </thead>
                  <tbody>
                    {explanation.top_features.slice(0, 5).map((f: any) => (
                      <tr key={f.feature}>
                        <td className="font-mono">{f.feature}</td>
                        <td className="font-mono">{f.measured_value}</td>
                        <td className="font-mono" style={{ color: 'var(--warning)' }}>{f.z_score}</td>
                        <td style={{ color: 'var(--text-muted)' }}>{f.direction}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {/* 5-Factor Risk Breakdown */}
        {riskComponents && (
          <section className="space-y-2">
            <h4 className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
              Risk Score Breakdown
            </h4>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
              {Object.entries(riskComponents).map(([k, v]) => (
                <div key={k} className="p-2.5 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                  <div className="text-[10px] uppercase truncate" style={{ color: 'var(--text-muted)' }}>
                    {k.replace(/_/g, ' ')}
                  </div>
                  <div className="font-mono font-semibold text-[14px]" style={{ color: 'var(--text-primary)' }}>
                    {String(v)}
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Technical Evidence */}
        <section className="p-3.5 rounded-xl space-y-1.5 text-[12px]" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
          <h4 className="text-[11px] font-semibold uppercase tracking-wider mb-1.5" style={{ color: 'var(--text-muted)' }}>
            Technical Evidence
          </h4>
          <div className="grid grid-cols-2 gap-2 font-mono">
            <span>Protocol: {record.protocol || '—'}</span>
            <span>Model: {record.model_version || '—'}</span>
            {record.anomaly_score != null && <span>Anomaly Score: {Number(record.anomaly_score).toFixed(2)}</span>}
            {record.packet_count != null && <span>Packets: {record.packet_count}</span>}
            {record.occurrence_count != null && <span>Occurrences: ×{record.occurrence_count}</span>}
            {record.byte_count != null && <span>Bytes: {record.byte_count}</span>}
          </div>
          {record.description && (
            <p className="font-sans pt-2 text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
              {record.description}
            </p>
          )}
        </section>

        {/* Defensive Recommendations (Passive Mode) */}
        {recommendations.length > 0 && (
          <section className="p-4 rounded-xl space-y-2" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
            <h4 className="text-[12.5px] font-semibold flex items-center gap-1.5" style={{ color: 'var(--success)' }}>
              <CheckCircle2 size={14} /> Defensive Recommendations (Passive Mode)
            </h4>
            <ul className="list-disc pl-5 space-y-1 text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
              {recommendations.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </section>
        )}

        {/* Standalone Event Analyst Review (when no Incident is linked) */}
        {!incidentId && eventId && (
          <section className="p-3.5 rounded-xl space-y-2.5" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
            <h4 className="text-[12px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              Analyst Review (Original AI Predictions Preserved Unchanged)
            </h4>
            {record.analyst_review && (
              <div className="text-[11.5px]" style={{ color: 'var(--success)' }}>
                Reviewed as <strong>{String(record.analyst_review.label).replace(/_/g, ' ')}</strong> by {record.analyst_review.analyst}
                {record.analyst_review.verified_attack_category ? ` (${record.analyst_review.verified_attack_category})` : ''}
              </div>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <select
                aria-label="Verified attack category"
                value={verifiedCategory}
                onChange={(e) => setVerifiedCategory(e.target.value)}
                className="form-input form-input-sm form-select"
              >
                <option value="">Optional: Verified Attack Category…</option>
                {VERIFIED_ATTACK_CATEGORIES.filter(Boolean).map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
              <input
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder="Investigation notes…"
                className="form-input form-input-sm"
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {FEEDBACK_LABELS.map((fb) => (
                <button
                  key={fb.id}
                  type="button"
                  disabled={busy}
                  onClick={() => submitFeedback(fb.id)}
                  className={`btn btn-xs ${reviewSubmitted === fb.id ? 'btn-primary' : 'btn-ghost'}`}
                >
                  {fb.text}
                </button>
              ))}
            </div>
          </section>
        )}

        {/* Incident Workflow, Analyst Feedback & Timeline */}
        {incidentId && (
          <section className="space-y-4 pt-2" style={{ borderTop: '1px solid var(--border-default)' }}>
            {loadingDetail ? (
              <div className="flex justify-center py-6"><Spinner size={22} /></div>
            ) : incidentDetail ? (
              <>
                <div className="space-y-2">
                  <h4 className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
                    Incident Workflow
                  </h4>
                  <div className="flex flex-wrap gap-1.5">
                    {INC_STATUSES.map((st) => (
                      <button
                        key={st}
                        type="button"
                        disabled={busy || incidentDetail.status === st}
                        onClick={() => handleUpdateIncident({ status: st })}
                        className={`btn btn-xs ${incidentDetail.status === st ? 'btn-primary' : 'btn-ghost'}`}
                      >
                        {st.replace(/_/g, ' ')}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="flex gap-1.5">
                    <input
                      value={assignInput}
                      onChange={(e) => setAssignInput(e.target.value)}
                      placeholder="Assign analyst…"
                      className="form-input form-input-sm flex-1"
                    />
                    <button type="button" disabled={busy} onClick={() => handleUpdateIncident({ assigned_to: assignInput })} className="btn btn-ghost btn-sm">
                      Assign
                    </button>
                  </div>
                  <div className="flex gap-1.5">
                    <input
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                      placeholder="Investigation note…"
                      className="form-input form-input-sm flex-1"
                    />
                    <button type="button" disabled={busy} onClick={() => handleUpdateIncident({ note: noteInput })} className="btn btn-ghost btn-sm">
                      Save
                    </button>
                  </div>
                </div>

                <div className="p-3.5 rounded-xl space-y-2" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                  <h4 className="text-[12px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                    Analyst Review &amp; Feedback (Original AI Predictions Preserved Unchanged)
                  </h4>
                  <select
                    aria-label="Verified attack category"
                    value={verifiedCategory}
                    onChange={(e) => setVerifiedCategory(e.target.value)}
                    className="form-input form-input-sm form-select"
                  >
                    <option value="">Optional: Verified Attack Category…</option>
                    {VERIFIED_ATTACK_CATEGORIES.filter(Boolean).map((c) => (
                      <option key={c} value={c}>{c}</option>
                    ))}
                  </select>
                  <div className="flex flex-wrap gap-1.5">
                    {FEEDBACK_LABELS.map((fb) => (
                      <button
                        key={fb.id}
                        type="button"
                        disabled={busy}
                        onClick={() => submitFeedback(fb.id)}
                        className={`btn btn-xs ${reviewSubmitted === fb.id ? 'btn-primary' : 'btn-ghost'}`}
                      >
                        {fb.text}
                      </button>
                    ))}
                  </div>
                </div>

                {timeline.length > 0 && (
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-[11.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
                        Incident Timeline ({filteredTimeline.length})
                      </h4>
                      <div className="flex items-center gap-1.5">
                        <input
                          value={tlSearch}
                          onChange={(e) => setTlSearch(e.target.value)}
                          placeholder="Filter timeline…"
                          className="form-input form-input-sm w-36"
                        />
                        <button type="button" onClick={() => exportTimeline('csv')} className="btn btn-ghost btn-xs" title="Export CSV">
                          <Download size={12} /> CSV
                        </button>
                        <button type="button" onClick={() => exportTimeline('json')} className="btn btn-ghost btn-xs" title="Export JSON">
                          JSON
                        </button>
                      </div>
                    </div>
                    <div className="space-y-1.5 max-h-52 overflow-y-auto pr-1">
                      {filteredTimeline.map((h, i) => (
                        <div key={i} className="px-3 py-2 rounded-lg text-[11.5px] font-mono" style={{ background: 'var(--bg-input)', borderLeft: '2px solid var(--brand-coral)' }}>
                          <div className="flex justify-between gap-2" style={{ color: 'var(--text-muted)' }}>
                            <span><Timestamp value={h.timestamp} className="font-mono text-[11px]" /></span>
                            <span style={{ color: 'var(--brand-peach)' }}>{h.kind} · {h.actor}</span>
                          </div>
                          <div className="font-sans mt-0.5" style={{ color: 'var(--text-primary)' }}>{h.summary}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            ) : null}
          </section>
        )}
      </div>
    </DetailDrawer>
  );
}

function MetaTile({ label, value, mono = false }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="p-2.5 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
      <div className="text-[10.5px] uppercase tracking-wider mb-1" style={{ color: 'var(--text-muted)' }}>
        {label}
      </div>
      <div className={`text-[13px] ${mono ? 'font-mono font-semibold' : ''}`} style={{ color: 'var(--text-primary)' }}>
        {value}
      </div>
    </div>
  );
}
