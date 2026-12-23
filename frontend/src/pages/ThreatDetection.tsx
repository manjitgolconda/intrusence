import { useState, useEffect, useCallback } from 'react';
import { ShieldAlert, RefreshCw, ChevronDown, Info } from 'lucide-react';
import client from '../api/client';
import { SeverityBadge, DataSourceBadge, RiskScore, PageHeader, Spinner } from '../components/shared';

export default function ThreatDetectionPage() {
  const [events, setEvents] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [source, setSource] = useState('All');
  const [expanded, setExpanded] = useState<number | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params: any = { page: 1, page_size: 40 };
      if (source !== 'All') params.data_source = source;
      const res = await client.get('/events', { params });
      const items = (res.data.items || []).filter((e: any) => e.prediction !== 'BENIGN');
      setEvents(items);
    } finally {
      setLoading(false);
    }
  }, [source]);

  useEffect(() => { load(); }, [load]);

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Threat Detection & Explainability" subtitle="Two-stage Isolation Forest + Random Forest detections with measured feature attributions">
        <select value={source} onChange={e => setSource(e.target.value)} className="form-input form-select py-1.5 text-xs w-auto">
          {['All', 'live', 'pcap', 'demo', 'dataset'].map(s => <option key={s} value={s}>{s === 'All' ? 'All Sources' : s.toUpperCase()}</option>)}
        </select>
        <button onClick={load} className="btn btn-ghost btn-sm"><RefreshCw size={13} /> Refresh</button>
      </PageHeader>

      {loading && <div className="flex justify-center py-12"><Spinner size={28} /></div>}

      {!loading && events.length === 0 && (
        <div className="glass-panel p-10 text-center text-sm text-[#888888]">
          No suspicious detections found for the selected source.
        </div>
      )}

      <div className="space-y-3">
        {events.map((e: any) => (
          <div key={e.id} className="glass-panel overflow-hidden">
            <div className="flex items-center gap-4 px-5 py-4 cursor-pointer" onClick={() => setExpanded(expanded === e.id ? null : e.id)}>
              <SeverityBadge severity={e.severity} />
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2">
                  <ShieldAlert size={14} className="text-[#FF3131]" />
                  <span className="text-sm font-semibold text-[#F5F5F5]">{e.attack_type || 'Unclassified Anomaly'}</span>
                  {e.decision && <span className="badge badge-low text-[10px]">{e.decision}</span>}
                </div>
                <div className="text-xs text-[#888888] font-mono mt-0.5">
                  {e.source_ip} → {e.destination_ip} · {e.protocol} · {e.timestamp} · model {e.model_version || '—'}
                </div>
              </div>
              <div className="flex items-center gap-3">
                <DataSourceBadge source={e.data_source} />
                <div className="text-right text-xs font-mono">
                  <div className="text-[#888888]">Conf {e.confidence ? `${(e.confidence * 100).toFixed(1)}%` : '—'}</div>
                  <div className="text-[#FFB000]">Anom {e.anomaly_score != null ? Number(e.anomaly_score).toFixed(1) : '—'}</div>
                </div>
                <RiskScore score={e.risk_score} />
                <ChevronDown size={14} className={`text-[#888888] transition-transform ${expanded === e.id ? 'rotate-180' : ''}`} />
              </div>
            </div>

            {expanded === e.id && (
              <div className="border-t border-[#262626] bg-[#080808] p-5 space-y-4">
                {e.explanation?.summary?.length > 0 ? (
                  <div>
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-[#F5F5F5] mb-2 flex items-center gap-1.5">
                      <Info size={13} className="text-[#FF6B00]" /> Measured Detection Explanation ({e.explanation.method})
                    </h4>
                    <ul className="list-disc pl-5 text-xs text-[#CCCCCC] space-y-1">
                      {e.explanation.summary.map((line: string, i: number) => <li key={i}>{line}</li>)}
                    </ul>
                    {e.explanation.top_features?.length > 0 && (
                      <div className="mt-3 overflow-x-auto">
                        <table className="data-table text-xs">
                          <thead>
                            <tr><th>Feature</th><th>Measured Value</th><th>z-score</th><th>RF Importance</th><th>Direction</th></tr>
                          </thead>
                          <tbody>
                            {e.explanation.top_features.map((f: any) => (
                              <tr key={f.feature}>
                                <td className="font-mono text-[#F5F5F5]">{f.feature}</td>
                                <td className="font-mono">{f.measured_value}</td>
                                <td className="font-mono text-[#FFB000]">{f.z_score}</td>
                                <td className="font-mono text-[#888888]">{f.model_importance ?? '—'}</td>
                                <td className="text-[#888888]">{f.direction}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                ) : (
                  <p className="text-xs text-[#888888]">Local feature attribution is attached to detections produced by the v2 live/PCAP inference pipeline.</p>
                )}

                {e.risk_components && (
                  <div className="grid grid-cols-2 md:grid-cols-5 gap-2 text-xs">
                    {Object.entries(e.risk_components).map(([k, v]) => (
                      <div key={k} className="p-2.5 rounded-lg bg-[#111111] border border-[#262626]">
                        <div className="text-[10px] text-[#888888] uppercase">{k.replace('_', ' ')}</div>
                        <div className="font-mono font-bold text-[#F5F5F5]">{String(v)}</div>
                      </div>
                    ))}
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
