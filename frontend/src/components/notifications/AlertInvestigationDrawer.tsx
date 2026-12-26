import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Activity, AlertTriangle, CheckCircle2, Info, Radar, Shield, ShieldAlert, X, Send
} from 'lucide-react';
import client from '../../api/client';
import { DataSourceBadge, RiskScore, SeverityBadge, Spinner, StatusBadge } from '../shared';
import { Timestamp } from '../ui/DateTimeComponents';
import { useToast } from '../ui/ToastContext';

interface AlertInvestigationDrawerProps {
  alertId: number | null;
  open: boolean;
  onClose: () => void;
  onUpdated?: () => void;
}

const ALERT_STATUSES = ['NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];

export default function AlertInvestigationDrawer({
  alertId,
  open,
  onClose,
  onUpdated,
}: AlertInvestigationDrawerProps) {
  const { notify } = useToast();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);

  const load = async (id: number) => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.get(`/alerts/${id}/detail`);
      setData(res.data);
    } catch (e: any) {
      setError(e.response?.data?.detail || 'Unable to load alert investigation details.');
      setData(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!open || !alertId) {
      setData(null);
      return;
    }
    load(alertId);
  }, [open, alertId]);

  if (!open || !alertId) return null;

  const alert = data?.alert;
  const ml = data?.ml_evidence;
  const flow = data?.network_flow;
  const beh = data?.asset_behaviour;
  const ti = data?.threat_intelligence;
  const sensors = data?.sensors;
  const risk = data?.risk_breakdown;
  const beginner = data?.beginner_summary;

  const updateStatus = async (status: string) => {
    setBusy(true);
    try {
      await client.patch(`/alerts/${alertId}/status`, { status });
      notify(`Alert #${alertId} updated to ${status.replace('_', ' ')}`, 'success');
      await load(alertId);
      onUpdated?.();
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Analyst or Admin role required.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const submitNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!note.trim()) return;
    setBusy(true);
    try {
      await client.post(`/alerts/${alertId}/notes`, { note: note.trim() });
      setNote('');
      notify('Analyst note saved', 'success');
      await load(alertId);
      onUpdated?.();
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Analyst or Admin role required.', 'error');
    } finally {
      setBusy(false);
    }
  };

  return createPortal(
    <div className="fixed inset-0 z-[120] flex justify-end" role="dialog" aria-modal="true" aria-label={`Alert #${alertId} Investigation`}>
      <div className="fixed inset-0 bg-black/65" onClick={onClose} />
      <aside
        className="relative w-[min(680px,100vw)] h-full flex flex-col z-10 slide-in-right shadow-2xl"
        style={{ background: '#1A0F13', borderLeft: '1px solid #A52E36' }}
      >
        {/* Header */}
        <div
          className="flex items-start justify-between gap-3 px-5 py-4 flex-shrink-0"
          style={{ background: '#351016', borderBottom: '1px solid #69363F' }}
        >
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <ShieldAlert size={16} style={{ color: '#FF806A' }} />
              <span className="font-mono text-[12px]" style={{ color: '#FFB29D' }}>Alert #{alertId}</span>
              {alert && <SeverityBadge severity={alert.severity} />}
              {alert && <StatusBadge status={alert.status} />}
              {alert && <DataSourceBadge source={alert.data_source} />}
            </div>
            <h3 className="text-[16px] font-semibold mt-1 truncate" style={{ color: '#FFE5DE' }}>
              {alert?.attack_type || 'Alert Investigation'}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close alert investigation"
            className="p-1.5 rounded-lg hover:bg-white/10"
            style={{ color: '#FFB29D' }}
          >
            <X size={18} />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-[12.5px]">
          {loading ? (
            <div className="py-16 flex justify-center"><Spinner size={26} /></div>
          ) : error ? (
            <div className="p-4 rounded-xl" style={{ background: 'rgba(226,84,84,0.12)', border: '1px solid #E25454', color: '#FFB29D' }}>
              {error}
            </div>
          ) : alert && (
            <>
              {/* Workflow Controls */}
              <Section title="Investigation Status" icon={<CheckCircle2 size={14} />}>
                <div className="flex flex-wrap gap-1.5">
                  {ALERT_STATUSES.map((st) => (
                    <button
                      key={st}
                      type="button"
                      disabled={busy || alert.status === st}
                      onClick={() => updateStatus(st)}
                      className="btn btn-xs"
                      style={
                        alert.status === st
                          ? { background: '#A52E36', color: '#FFE5DE', borderColor: '#FF806A' }
                          : { background: '#261419', color: '#FFB29D', borderColor: '#69363F' }
                      }
                    >
                      {st.replace('_', ' ')}
                    </button>
                  ))}
                </div>
              </Section>

              {/* Beginner-Friendly 5-Question Summary */}
              {beginner && (
                <Section title="Plain-Language Summary" icon={<Info size={14} />}>
                  <div className="grid grid-cols-1 gap-2">
                    <KV label="What happened?" value={beginner.what_happened} />
                    <KV label="Why was it flagged?" value={beginner.why_generated} />
                    <KV label="How serious is it?" value={beginner.how_serious} />
                    <KV label="Supporting evidence" value={beginner.supporting_evidence} />
                    <KV label="What to investigate next" value={beginner.next_steps} />
                  </div>
                </Section>
              )}

              {/* 1 & 2. Overview + Endpoints */}
              <Section title="Alert Overview & Endpoints" icon={<Shield size={14} />}>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                  <MiniStat label="Risk Score" value={<RiskScore score={alert.risk_score} />} />
                  <MiniStat label="Occurrences" value={`×${alert.occurrence_count}`} mono />
                  <MiniStat label="Protocol" value={alert.protocol || '—'} mono />
                  <MiniStat label="Source" value={`${alert.source_ip || '—'}${alert.source_port ? `:${alert.source_port}` : ''}`} mono />
                  <MiniStat label="Destination" value={`${alert.destination_ip || '—'}${alert.destination_port ? `:${alert.destination_port}` : ''}`} mono />
                  <MiniStat label="Last Seen" value={<Timestamp value={alert.timestamp} />} />
                </div>
              </Section>

              {/* 3. Network Flow Statistics */}
              <Section title="Network Flow Statistics" icon={<Activity size={14} />}>
                {flow ? (
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                    <MiniStat label="Duration" value={`${Number(flow.duration_s || 0).toFixed(3)}s`} mono />
                    <MiniStat label="Fwd / Bwd Pkts" value={`${flow.fwd_packets ?? 0} / ${flow.bwd_packets ?? 0}`} mono />
                    <MiniStat label="Fwd / Bwd Bytes" value={`${flow.fwd_bytes ?? 0} / ${flow.bwd_bytes ?? 0}`} mono />
                    <MiniStat label="State" value={flow.state || '—'} mono />
                  </div>
                ) : (
                  <UnavailableNote text="Linked bidirectional flow record unavailable for this alert." />
                )}
              </Section>

              {/* 4 & 5. ML Evidence (IF + RF) */}
              <Section title="Machine Learning Evidence (IF + RF)" icon={<Radar size={14} />}>
                {ml?.available ? (
                  <div className="space-y-2">
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                      <MiniStat label="Model" value={ml.model_version || '—'} mono />
                      <MiniStat label="IF Anomaly Score" value={ml.anomaly_score != null ? `${Number(ml.anomaly_score).toFixed(1)}/100` : '—'} mono />
                      <MiniStat label="RF Benign Prob" value={ml.benign_probability != null ? `${(Number(ml.benign_probability) * 100).toFixed(1)}%` : '—'} mono />
                      <MiniStat label="Top Attack Prob" value={ml.highest_attack_probability != null ? `${(Number(ml.highest_attack_probability) * 100).toFixed(1)}%` : '—'} mono />
                    </div>
                    <p className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                      Original Decision: <span className="font-mono text-[#FFE5DE]">{ml.original_decision || '—'}</span> · Effective: <span className="font-mono text-[#FF806A]">{ml.effective_decision || '—'}</span>
                    </p>
                  </div>
                ) : (
                  <UnavailableNote text="Underlying ML event telemetry unavailable." />
                )}
              </Section>

              {/* 6 & 7. Contextual & Asset Baseline Deviations */}
              <Section title="Contextual & Asset Baseline Evidence" icon={<AlertTriangle size={14} />}>
                {data?.contextual_assessment?.behaviour_category && (
                  <p className="mb-2 text-[12px]" style={{ color: '#FFB29D' }}>
                    Contextual Category: <span className="font-mono font-semibold">{data.contextual_assessment.behaviour_category}</span>
                  </p>
                )}
                {beh?.available ? (
                  <div className="space-y-2">
                    <p className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                      Baseline: <span className="font-mono text-[#FFE5DE]">{beh.baseline_status}</span> ({beh.baseline_observations} observations, drift {beh.drift_score}) · Identity: <span className="font-mono">{beh.identity_confidence || '—'}</span>
                    </p>
                    {(beh.deviations || []).length > 0 ? (
                      <div className="space-y-1.5">
                        {beh.deviations.slice(0, 4).map((d: any) => (
                          <div key={d.id} className="p-2 rounded-lg text-[11.5px]" style={{ background: '#261419', border: '1px solid #69363F' }}>
                            <span className="font-mono font-semibold text-[#FF806A]">{d.deviation_type}</span>: {d.observed_value} vs {d.expected_range}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <UnavailableNote text="No behavioural deviations recorded for this asset." />
                    )}
                  </div>
                ) : (
                  <UnavailableNote text="No passive asset baseline exists yet for this source IP." />
                )}
              </Section>

              {/* 8. Threat Intelligence */}
              <Section title={`Threat Intelligence (${ti?.enrichment_status || 'NOT_REQUESTED'})`} icon={<Shield size={14} />}>
                {(ti?.items || []).length > 0 ? (
                  <div className="space-y-1.5">
                    {ti.items.map((item: any) => (
                      <div key={item.id} className="p-2 rounded-lg text-[11.5px]" style={{ background: '#261419', border: '1px solid #69363F' }}>
                        <strong className="text-[#FF806A]">{item.source}</strong> · {item.evidence_type} · {item.verdict || 'unknown'} — {item.summary || item.indicator}
                      </div>
                    ))}
                  </div>
                ) : (
                  <UnavailableNote text="No external threat intelligence IOC matches linked to this alert." />
                )}
              </Section>

              {/* 9 & 10. Suricata & Zeek Sensors */}
              <Section title="Passive Sensor Evidence (Suricata & Zeek)" icon={<Radar size={14} />}>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div>
                    <div className="text-[11px] font-semibold mb-1" style={{ color: '#FFB29D' }}>Suricata Signatures</div>
                    {sensors?.suricata_available ? (
                      sensors.suricata_alerts.map((s: any) => (
                        <div key={s.id} className="p-2 rounded-lg text-[11px] mb-1" style={{ background: '#261419', border: '1px solid #69363F' }}>
                          SID {s.signature_id}: {s.signature_desc}
                        </div>
                      ))
                    ) : (
                      <UnavailableNote text="No Suricata signature alerts correlated." />
                    )}
                  </div>
                  <div>
                    <div className="text-[11px] font-semibold mb-1" style={{ color: '#FFB29D' }}>Zeek Observations</div>
                    {sensors?.zeek_available ? (
                      sensors.zeek_observations.map((z: any) => (
                        <div key={z.id} className="p-2 rounded-lg text-[11px] mb-1" style={{ background: '#261419', border: '1px solid #69363F' }}>
                          {z.category}: {z.signature_desc}
                        </div>
                      ))
                    ) : (
                      <UnavailableNote text="No Zeek observations correlated." />
                    )}
                  </div>
                </div>
              </Section>

              {/* 11. Risk Score Breakdown */}
              <Section title="Risk Score Breakdown" icon={<Activity size={14} />}>
                {risk?.components ? (
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    {Object.entries(risk.components).map(([k, v]) => (
                      <MiniStat key={k} label={k.replace(/_/g, ' ')} value={typeof v === 'object' ? JSON.stringify(v) : String(v)} mono />
                    ))}
                  </div>
                ) : (
                  <UnavailableNote text="Component-level risk breakdown unavailable." />
                )}
              </Section>

              {/* 12 & 13. Timeline & Related Incident */}
              <Section title="Timeline & Correlated Incident" icon={<Activity size={14} />}>
                {data?.incident && (
                  <p className="mb-2 text-[12px]" style={{ color: '#FFE5DE' }}>
                    Linked Incident <span className="font-mono text-[#FF806A]">#{data.incident.id}</span>: {data.incident.title} ({data.incident.event_count} events, {data.incident.status})
                  </p>
                )}
                {(data?.timeline || []).length > 0 ? (
                  <div className="space-y-1.5">
                    {data.timeline.map((t: any) => (
                      <div key={t.id} className="flex items-start justify-between gap-2 text-[11.5px] p-2 rounded-lg" style={{ background: '#261419' }}>
                        <div>
                          <span className="font-semibold text-[#FFB29D]">{t.actor}</span>: {t.old_status} → <span className="text-[#FFE5DE]">{t.new_status}</span>
                          {t.note && <div className="mt-0.5 text-[11px]" style={{ color: 'var(--text-secondary)' }}>{t.note}</div>}
                        </div>
                        <Timestamp value={t.timestamp} className="text-[10.5px] font-mono whitespace-nowrap" />
                      </div>
                    ))}
                  </div>
                ) : (
                  <UnavailableNote text="No status transitions logged yet." />
                )}
              </Section>

              {/* 14 & 15. Recommendations & Containment */}
              <Section title="Recommendations & Passive Containment Guidance" icon={<Shield size={14} />}>
                <ul className="list-disc list-inside space-y-1 text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                  {(data?.recommendations || []).map((r: string, i: number) => <li key={`r-${i}`}>{r}</li>)}
                  {(data?.containment_guidance || []).map((c: string, i: number) => <li key={`c-${i}`} style={{ color: '#FFB29D' }}>{c}</li>)}
                </ul>
              </Section>

              {/* 16. Analyst Notes */}
              <Section title="Analyst Notes" icon={<Send size={14} />}>
                {alert.notes && (
                  <pre className="p-2.5 rounded-lg text-[11px] font-mono whitespace-pre-wrap mb-2" style={{ background: '#140A0D', border: '1px solid #69363F', color: '#FFE5DE' }}>
                    {alert.notes}
                  </pre>
                )}
                <form onSubmit={submitNote} className="flex gap-2">
                  <input
                    type="text"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    placeholder="Add investigation note…"
                    className="form-input form-input-sm flex-1"
                  />
                  <button type="submit" disabled={busy || !note.trim()} className="btn btn-primary btn-sm">
                    Save
                  </button>
                </form>
              </Section>
            </>
          )}
        </div>
      </aside>
    </div>,
    document.body
  );
}

function Section({ title, icon, children }: { title: string; icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="p-3.5 rounded-xl" style={{ background: '#211317', border: '1px solid rgba(105, 54, 63, 0.55)' }}>
      <h4 className="text-[12.5px] font-semibold flex items-center gap-1.5 mb-2.5" style={{ color: '#FFB29D' }}>
        {icon} {title}
      </h4>
      {children}
    </div>
  );
}

function MiniStat({ label, value, mono = false }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="p-2 rounded-lg" style={{ background: '#180C10', border: '1px solid rgba(105,54,63,0.4)' }}>
      <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>{label}</div>
      <div className={`text-[12px] font-medium mt-0.5 truncate ${mono ? 'font-mono' : ''}`} style={{ color: '#FFE5DE' }}>
        {value}
      </div>
    </div>
  );
}

function KV({ label, value }: { label: string; value: string }) {
  return (
    <div className="text-[12px]">
      <span className="font-semibold" style={{ color: '#FFB29D' }}>{label} </span>
      <span style={{ color: 'rgba(255,229,222,0.88)' }}>{value}</span>
    </div>
  );
}

function UnavailableNote({ text }: { text: string }) {
  return (
    <p className="text-[11.5px] italic" style={{ color: 'var(--text-muted)' }}>
      {text}
    </p>
  );
}
