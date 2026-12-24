import { useState, useEffect } from 'react';
import { GitBranch, Cpu, ShieldAlert, Search, Sparkles } from 'lucide-react';
import client from '../api/client';
import { DataSourceBadge, SeverityBadge, PageHeader, Spinner } from '../components/shared';

export default function FlowInvestigationPage() {
  const [flows, setFlows] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [journey, setJourney] = useState<any>(null);
  const [deepExp, setDeepExp] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [loadingJourney, setLoadingJourney] = useState(false);
  const [explaining, setExplaining] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [decisionFilter, setDecisionFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const loadFlows = async () => {
    setLoading(true);
    try {
      const r = await client.get('/flows/investigate', { params: { limit: 100, decision: decisionFilter } });
      setFlows(r.data.flows || []);
      setError(null);
    } catch (e: any) {
      setError(e.response?.data?.detail || 'Failed to load recorded flows.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadFlows(); }, [decisionFilter]);

  const selectFlow = async (fid: string) => {
    setSelectedId(fid);
    setDeepExp(null);
    setError(null);
    setLoadingJourney(true);
    try {
      const r = await client.get(`/flows/${fid}/journey`);
      setJourney(r.data);
    } catch (e: any) {
      setJourney(null);
      setError(e.response?.data?.detail || 'Failed to load flow journey.');
    } finally {
      setLoadingJourney(false);
    }
  };

  const runDeepExplain = async () => {
    if (!selectedId) return;
    setExplaining(true);
    try {
      const r = await client.post(`/ml/explain/${selectedId}`);
      setDeepExp(r.data);
    } catch (e: any) {
      setDeepExp({ error: e.response?.data?.detail || 'Explanation unavailable for this flow.' });
    } finally {
      setExplaining(false);
    }
  };

  const filtered = flows.filter(f =>
    !search || f.flow_id.includes(search) || f.source_ip?.includes(search) || f.destination_ip?.includes(search) || f.attack_type?.toLowerCase().includes(search.toLowerCase())
  );
  const st = journey?.stages;

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Flow Investigation" subtitle="13-stage genuine packet-to-decision flow journey">
        <div className="relative">
          <Search size={13} className="absolute left-3 top-2.5 text-[#888888]" />
          <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search IP / Flow ID..." className="form-input pl-8 py-1.5 text-xs w-48" />
        </div>
        <select value={decisionFilter} onChange={e => setDecisionFilter(e.target.value)} className="form-input form-select py-1.5 text-xs w-auto">
          <option value="ALL">All Decisions</option>
          <option value="NORMAL_TRAFFIC">Normal Traffic</option>
          <option value="STRONG_SUSPECTED_ATTACK">Strong Suspected Attack</option>
          <option value="SUSPECTED_KNOWN_ATTACK">Suspected Known Attack</option>
          <option value="UNCLASSIFIED_ANOMALY">Unclassified Anomaly</option>
        </select>
      </PageHeader>

      {error && (
        <div className="p-4 rounded-xl mb-5 text-sm bg-[#181818] border border-red-500/40 text-[#FF3131]">
          {typeof error === 'string' ? error : JSON.stringify(error)}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="glass-panel p-4 max-h-[75vh] overflow-y-auto">
          <h3 className="text-sm font-semibold text-[#F5F5F5] mb-3 flex items-center gap-2">
            <GitBranch size={14} className="text-[#FF3131]" /> Recorded Flows ({filtered.length})
          </h3>
          {loading ? (
            <div className="flex justify-center py-10"><Spinner size={24} /></div>
          ) : filtered.length === 0 ? (
            <p className="text-xs text-[#888888] py-8 text-center">No recorded flows available. Start live capture or analyze a PCAP file.</p>
          ) : (
            <div className="space-y-2">
              {filtered.map(f => (
                <button
                  key={f.flow_id}
                  onClick={() => selectFlow(f.flow_id)}
                  className={`w-full text-left p-3 rounded-xl border transition-all text-xs ${selectedId === f.flow_id ? 'bg-[#E50914]/15 border-[#E50914]/50' : 'bg-[#111111] border-[#262626] hover:border-[#404040]'}`}
                >
                  <div className="flex justify-between items-center mb-1">
                    <span className="font-mono text-[#F5F5F5] font-semibold">{f.source_ip}:{f.source_port} → {f.destination_ip}:{f.destination_port}</span>
                    <DataSourceBadge source={f.data_source} />
                  </div>
                  <div className="flex justify-between items-center text-[11px] text-[#888888]">
                    <span>{f.protocol} · {f.total_packets} pkts · {f.attack_type || f.decision || '—'}</span>
                    {f.risk_score != null && <span className="font-mono text-[#FF3131]">Risk {f.risk_score}</span>}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-2 glass-panel p-6 max-h-[75vh] overflow-y-auto">
          {!selectedId ? (
            <div className="flex flex-col items-center justify-center py-20 text-[#888888] text-sm">
              <Cpu size={28} className="mb-3 opacity-50" />
              Select a flow from the left panel to inspect its complete 13-stage processing journey.
            </div>
          ) : loadingJourney ? (
            <div className="flex justify-center py-20"><Spinner size={28} /></div>
          ) : st ? (
            <div className="space-y-4">
              <div className="flex justify-between items-center border-b border-[#262626] pb-3">
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5] font-mono">Flow Journey: {journey.flow_id}</h3>
                  <p className="text-xs text-[#888888]">Model: {st['12_model_version'] || '—'} · Inference: {st['13_inference_duration_ms'] ?? '—'} ms</p>
                </div>
                <button onClick={runDeepExplain} disabled={explaining || !st['4_extracted_features']?.available} className="btn btn-primary btn-sm">
                  {explaining ? <Spinner size={12} /> : <Sparkles size={12} />} Explain (Tree-Path)
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <StageCard n={1} title="Network Metadata">
                  <div className="font-mono">{st['1_network_metadata'].source_ip}:{st['1_network_metadata'].source_port} → {st['1_network_metadata'].destination_ip}:{st['1_network_metadata'].destination_port}</div>
                  <div className="text-[#888888]">Proto: {st['1_network_metadata'].protocol} · Iface: {st['1_network_metadata'].interface || '—'} · Source: {st['1_network_metadata'].data_source}</div>
                </StageCard>
                <StageCard n={2} title="Packet Count">
                  <div className="font-mono">Total: {st['2_packet_count'].total_packets} (Fwd {st['2_packet_count'].fwd_packets} / Bwd {st['2_packet_count'].bwd_packets})</div>
                </StageCard>
                <StageCard n={3} title="Flow Reconstruction">
                  <div className="font-mono">Duration: {st['3_flow_reconstruction'].duration_s}s · Bytes: {st['3_flow_reconstruction'].total_bytes}</div>
                  <div className="text-[#888888]">State: {st['3_flow_reconstruction'].state} · End: {st['3_flow_reconstruction'].termination_reason}</div>
                </StageCard>
                <StageCard n={5} title="Preprocessing Status">
                  <div>Status: <span className="font-mono text-[#F5F5F5]">{st['5_preprocessing_status'].status}</span> · Schema v{st['5_preprocessing_status'].schema_version}</div>
                  <div className="text-[#888888]">OOR: {st['5_preprocessing_status'].data_quality?.out_of_range ?? 0} · Invalid: {st['5_preprocessing_status'].data_quality?.invalid_values ?? 0}</div>
                </StageCard>
                <StageCard n={6} title="Isolation Forest (Stage 1)">
                  <div className="font-mono">Anomaly Score: {st['6_isolation_forest'].anomaly_score_0_100 ?? '—'} / 100 (th={st['6_isolation_forest'].threshold})</div>
                  <div className="text-[#888888]">Raw decision: {st['6_isolation_forest'].raw_score ?? '—'} · Anomaly: {st['6_isolation_forest'].is_anomaly ? 'YES' : 'NO'}</div>
                </StageCard>
                <StageCard n={7} title="Random Forest (Stage 2) & Confidence (#8)">
                  <div className="font-mono">{st['7_random_forest'].prediction} {st['7_random_forest'].attack_type ? `· ${st['7_random_forest'].attack_type}` : ''} ({st['8_classification_confidence'] != null ? `${(st['8_classification_confidence']*100).toFixed(2)}%` : '—'})</div>
                  <div className="text-[#888888] mt-1">{Object.entries(st['7_random_forest'].top_probabilities || {}).map(([k, v]: any) => `${k}: ${(Number(v)*100).toFixed(1)}%`).join(' | ')}</div>
                </StageCard>
                <StageCard n={9} title="Combined Detection Decision">
                  <div className="font-mono font-bold text-[#FF3131]">{st['9_combined_decision'] || '—'}</div>
                </StageCard>
                <StageCard n={10} title="Dynamic Risk Breakdown">
                  <div className="flex items-center gap-2 font-mono">Score: {st['10_risk_breakdown'].risk_score} / 100 <SeverityBadge severity={st['10_risk_breakdown'].severity} /></div>
                  {st['10_risk_breakdown'].components_normalized && (
                    <div className="text-[#888888] mt-1 text-[11px]">
                      {Object.entries(st['10_risk_breakdown'].components_normalized).map(([k, v]: any) => `${k}: ${v}`).join(' · ')}
                    </div>
                  )}
                </StageCard>
                <StageCard n={11} title="Associated Incident">
                  {st['11_associated_incident'] ? (
                    <div className="font-mono">#{st['11_associated_incident'].id} — {st['11_associated_incident'].title} ({st['11_associated_incident'].status})</div>
                  ) : (
                    <div className="text-[#888888]">No correlated incident generated.</div>
                  )}
                </StageCard>
                <StageCard n={12} title="Model Version & Latency (#13)">
                  <div className="font-mono">{st['12_model_version'] || '—'} · {st['13_inference_duration_ms'] ?? '—'} ms/flow</div>
                </StageCard>
              </div>

              {deepExp && (
                <div className="p-4 rounded-xl bg-[#111111] border border-[#E50914]/40 text-xs">
                  <h4 className="font-semibold text-[#F5F5F5] mb-2 flex items-center gap-2">
                    <ShieldAlert size={14} className="text-[#FF3131]" /> Deep Attribution ({deepExp.explanation?.method || 'error'})
                  </h4>
                  {deepExp.error ? (
                    <p className="text-[#FFB000]">{deepExp.error}</p>
                  ) : (
                    <>
                      <div className="space-y-1.5 mb-2">
                        {(deepExp.explanation?.top_features || []).map((tf: any) => (
                          <div key={tf.feature} className="flex justify-between font-mono text-[11px] bg-[#181818] px-3 py-1.5 rounded-lg">
                            <span className="text-[#F5F5F5]">{tf.feature} = {tf.measured_value}</span>
                            <span className={tf.contribution >= 0 ? 'text-[#FF3131]' : 'text-emerald-400'}>
                              {tf.contribution >= 0 ? '+' : ''}{tf.contribution} (z={tf.z_score})
                            </span>
                          </div>
                        ))}
                      </div>
                      <p className="text-[10px] text-[#888888]">{deepExp.explanation?.disclaimer}</p>
                    </>
                  )}
                </div>
              )}

              <StageCard n={4} title={`Extracted Feature Vector (${st['4_extracted_features'].count} features)`}>
                {st['4_extracted_features'].available ? (
                  <div className="grid grid-cols-2 md:grid-cols-3 gap-1.5 max-h-56 overflow-y-auto font-mono text-[10px]">
                    {Object.entries(st['4_extracted_features'].values).map(([k, v]: any) => (
                      <div key={k} className="flex justify-between bg-[#0a0a0a] px-2 py-1 rounded">
                        <span className="text-[#888888] truncate mr-2">{k}</span>
                        <span className="text-[#F5F5F5]">{Number(v).toFixed(2)}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-[#888888]">Full feature vector was not persisted for this legacy flow record.</p>
                )}
              </StageCard>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function StageCard({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <div className="p-3 rounded-xl bg-[#111111] border border-[#262626]">
      <div className="text-[10px] font-semibold uppercase tracking-wider text-[#FF3131] mb-1">Stage {n} · {title}</div>
      <div className="text-[#F5F5F5]">{children}</div>
    </div>
  );
}
