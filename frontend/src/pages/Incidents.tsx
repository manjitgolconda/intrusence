import { useState, useEffect, useCallback } from 'react';
import { Flame, RefreshCw, ChevronDown, CheckCircle } from 'lucide-react';
import client from '../api/client';
import { SeverityBadge, DataSourceBadge, RiskScore, PageHeader, Spinner } from '../components/shared';

const INC_STATUSES = ['NEW', 'ACKNOWLEDGED', 'UNDER_INVESTIGATION', 'RESOLVED', 'FALSE_POSITIVE'];
const FEEDBACK_LABELS = [
  { id: 'confirmed_malicious', text: 'Confirmed Malicious' },
  { id: 'false_positive', text: 'False Positive' },
  { id: 'benign_unusual_activity', text: 'Benign Unusual' },
  { id: 'requires_investigation', text: 'Requires Investigation' },
  { id: 'insufficient_evidence', text: 'Insufficient Evidence' },
];

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [expanded, setExpanded] = useState<number | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [fbMsg, setFbMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [noteInput, setNoteInput] = useState('');
  const [assignInput, setAssignInput] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await client.get('/incidents', { params: { status: statusFilter } });
      setIncidents(res.data || []);
      setError(null);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to load incidents.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => { load(); }, [load]);

  const openDetail = async (id: number) => {
    if (expanded === id) {
      setExpanded(null);
      setDetail(null);
      return;
    }
    setExpanded(id);
    setFbMsg(null);
    setError(null);
    try {
      const [res, tl] = await Promise.all([
        client.get(`/incidents/${id}`),
        client.get(`/incidents/${id}/timeline`),
      ]);
      setDetail(res.data);
      setTimeline(tl.data?.timeline || []);
      setNoteInput(res.data.notes || '');
      setAssignInput(res.data.assigned_to || '');
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to load incident details.');
    }
  };

  const submitFeedback = async (id: number, label: string) => {
    setError(null);
    try {
      await client.post(`/incidents/${id}/feedback`, { label, notes: noteInput || undefined });
      setFbMsg(`Saved analyst feedback: ${label}`);
      const tl = await client.get(`/incidents/${id}/timeline`);
      setTimeline(tl.data?.timeline || []);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to save feedback (analyst or admin role required).');
    }
  };

  const exportFeedback = async (fmt: 'csv' | 'json') => {
    setError(null);
    try {
      const r = await client.get(`/feedback/export?format=${fmt}`, { responseType: 'blob' });
      const url = URL.createObjectURL(r.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `intrusence_analyst_feedback.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to export analyst feedback.');
    }
  };

  const updateIncident = async (id: number, payload: any) => {
    setError(null);
    try {
      await client.patch(`/incidents/${id}`, payload);
      await load();
      const [res, tl] = await Promise.all([
        client.get(`/incidents/${id}`),
        client.get(`/incidents/${id}/timeline`),
      ]);
      setDetail(res.data);
      setTimeline(tl.data?.timeline || []);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to update incident (analyst or admin role required).');
    }
  };

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Incident Management" subtitle="Correlated security incidents, analyst workflow, and defensive response recommendations">
        <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} className="form-input form-select py-1.5 text-xs w-auto">
          <option value="ALL">All Statuses</option>
          {INC_STATUSES.map(s => <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>)}
        </select>
        <button onClick={() => exportFeedback('csv')} className="btn btn-ghost btn-sm">Export Feedback CSV</button>
        <button onClick={load} className="btn btn-ghost btn-sm"><RefreshCw size={13} /> Refresh</button>
      </PageHeader>

      {error && (
        <div className="p-4 rounded-xl mb-5 text-sm bg-[#181818] border border-red-500/40 text-[#FF3131]">
          {typeof error === 'string' ? error : JSON.stringify(error)}
        </div>
      )}

      {loading && <div className="flex justify-center py-12"><Spinner size={28} /></div>}

      {!loading && incidents.length === 0 && (
        <div className="glass-panel p-10 text-center text-sm text-[#888888]">
          No correlated incidents recorded yet. Start live monitoring, upload a PCAP, or run the simulator to generate correlated incidents.
        </div>
      )}

      <div className="space-y-3">
        {incidents.map(inc => (
          <div key={inc.id} className="glass-panel overflow-hidden">
            <div className="flex items-center gap-4 px-5 py-4 cursor-pointer" onClick={() => openDetail(inc.id)}>
              <SeverityBadge severity={inc.severity} />
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2">
                  <Flame size={14} className="text-[#FF6B00]" />
                  <span className="text-sm font-semibold text-[#F5F5F5]">#{inc.id} · {inc.title}</span>
                  <span className="badge badge-medium">×{inc.event_count} events</span>
                </div>
                <div className="text-xs text-[#888888] font-mono mt-0.5">
                  Sources: {(inc.unique_sources || []).length} ({inc.primary_source_ip || '—'}) · First: {inc.first_seen} · Last: {inc.last_seen}
                </div>
              </div>
              <div className="flex items-center gap-3">
                <DataSourceBadge source={inc.data_source} />
                <span className="badge badge-new">{inc.status.replace(/_/g, ' ')}</span>
                <RiskScore score={inc.highest_risk_score} />
                <ChevronDown size={14} className={`text-[#888888] transition-transform ${expanded === inc.id ? 'rotate-180' : ''}`} />
              </div>
            </div>

            {expanded === inc.id && detail && (
              <div className="border-t border-[#262626] bg-[#080808] p-5 space-y-5">
                {/* Status workflow */}
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs text-[#888888] mr-1">Workflow Status:</span>
                  {INC_STATUSES.map(st => (
                    <button key={st} onClick={() => updateIncident(inc.id, { status: st })}
                      disabled={detail.status === st}
                      className={`btn btn-sm ${detail.status === st ? 'btn-primary' : 'btn-ghost'}`}>
                      {st.replace(/_/g, ' ')}
                    </button>
                  ))}
                </div>

                {/* Assign + Notes */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="flex gap-2">
                    <input value={assignInput} onChange={e => setAssignInput(e.target.value)} placeholder="Assign analyst username..." className="form-input py-2 text-xs" />
                    <button onClick={() => updateIncident(inc.id, { assigned_to: assignInput })} className="btn btn-ghost btn-sm">Assign</button>
                  </div>
                  <div className="flex gap-2">
                    <input value={noteInput} onChange={e => setNoteInput(e.target.value)} placeholder="Add investigation note..." className="form-input py-2 text-xs" />
                    <button onClick={() => updateIncident(inc.id, { note: noteInput })} className="btn btn-ghost btn-sm">Save Note</button>
                  </div>
                </div>

                {/* Recommendations */}
                {detail.recommendations?.length > 0 && (
                  <div className="p-4 rounded-xl bg-[#111111] border border-[#262626]">
                    <div className="text-xs font-semibold text-[#F5F5F5] mb-2 flex items-center gap-1.5">
                      <CheckCircle size={13} className="text-emerald-400" /> Analyst-Reviewed Response Recommendations (Passive Mode)
                    </div>
                    <ul className="list-disc pl-5 text-xs text-[#CCCCCC] space-y-1">
                      {detail.recommendations.map((r: string, i: number) => <li key={i}>{r}</li>)}
                    </ul>
                  </div>
                )}

                {/* Analyst Feedback (Stored Separately from Model Labels) */}
                <div className="p-4 rounded-xl bg-[#111111] border border-[#262626]">
                  <div className="text-xs font-semibold text-[#F5F5F5] mb-2">Analyst Feedback (Stored Separately from Model Predictions)</div>
                  <div className="flex flex-wrap gap-2">
                    {FEEDBACK_LABELS.map(fb => (
                      <button key={fb.id} onClick={() => submitFeedback(inc.id, fb.id)} className="btn btn-ghost btn-sm text-[11px]">
                        {fb.text}
                      </button>
                    ))}
                  </div>
                  {fbMsg && <p className="text-[11px] text-emerald-400 mt-2">{fbMsg}</p>}
                </div>

                {/* Chronological Timeline */}
                {timeline.length > 0 && (
                  <div>
                    <div className="text-xs font-semibold text-[#888888] uppercase mb-2">Chronological Investigation Timeline ({timeline.length})</div>
                    <div className="space-y-1 text-xs font-mono text-[#888888] max-h-48 overflow-y-auto">
                      {timeline.map((h: any, i: number) => (
                        <div key={i}>
                          [{h.timestamp}] <span className="text-[#FF3131]">{h.kind}</span> · <span className="text-[#F5F5F5]">{h.actor}</span> — {h.summary}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
