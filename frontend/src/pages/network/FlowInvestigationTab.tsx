import { useState, useEffect, useMemo } from 'react';
import { GitBranch, Cpu, ShieldAlert, Sparkles, ChevronDown, Activity, Database } from 'lucide-react';
import client from '../../api/client';
import { DataSourceBadge, SeverityBadge, Spinner } from '../../components/shared';
import { useSectionFilters, useUserPreferences } from '../../hooks/useFilters';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { formatDuration } from '../../utils/dateTime';
import { formatDecision, term } from '../../utils/terminology';

export default function FlowInvestigationTab() {
  const { filters, setFilters, resetFilters } = useSectionFilters('flowInvestigation');
  const { displayMode, isAdvanced } = useUserPreferences();

  const [flows, setFlows] = useState<any[]>([]);
  const [journey, setJourney] = useState<any>(null);
  const [deepExp, setDeepExp] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [loadingJourney, setLoadingJourney] = useState(false);
  const [explaining, setExplaining] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({
    collection: true,
    features: isAdvanced,
    ai: true,
    risk: true,
    sensors: true,
  });

  const loadFlows = async () => {
    setLoading(true);
    try {
      const r = await client.get('/flows/investigate', { params: { limit: 120, decision: filters.decision } });
      setFlows(r.data.flows || []);
      setError(null);
    } catch (e: any) {
      setError(e.response?.data?.detail || 'Failed to load recorded flows.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadFlows();
  }, [filters.decision]);

  useEffect(() => {
    if (!filters.selectedFlowId) {
      setJourney(null);
      return;
    }
    let active = true;
    setLoadingJourney(true);
    setDeepExp(null);
    client
      .get(`/flows/${filters.selectedFlowId}/journey`)
      .then((r) => {
        if (active) {
          setJourney(r.data);
          setError(null);
        }
      })
      .catch((e: any) => {
        if (active) {
          setJourney(null);
          setError(e.response?.data?.detail || 'Failed to load flow journey.');
        }
      })
      .finally(() => {
        if (active) setLoadingJourney(false);
      });
    return () => {
      active = false;
    };
  }, [filters.selectedFlowId]);

  const runDeepExplain = async () => {
    if (!filters.selectedFlowId) return;
    setExplaining(true);
    try {
      const r = await client.post(`/ml/explain/${filters.selectedFlowId}`);
      setDeepExp(r.data);
    } catch (e: any) {
      setDeepExp({ error: e.response?.data?.detail || 'Explanation unavailable for this flow.' });
    } finally {
      setExplaining(false);
    }
  };

  const filtered = useMemo(() => {
    const q = filters.search.trim().toLowerCase();
    return flows.filter(
      (f) =>
        !q ||
        String(f.flow_id).toLowerCase().includes(q) ||
        f.source_ip?.toLowerCase().includes(q) ||
        f.destination_ip?.toLowerCase().includes(q) ||
        f.attack_type?.toLowerCase().includes(q)
    );
  }, [flows, filters.search]);

  const chips = useMemo<FilterChip[]>(() => {
    const list: FilterChip[] = [];
    if (filters.search) list.push({ key: 'q', label: `Search: ${filters.search}`, onRemove: () => setFilters({ search: '' }) });
    if (filters.decision !== 'ALL') list.push({ key: 'dec', label: formatDecision(filters.decision, displayMode), onRemove: () => setFilters({ decision: 'ALL' }) });
    return list;
  }, [filters, setFilters, displayMode]);

  const toggleGroup = (id: string) => setOpenGroups((g) => ({ ...g, [id]: !g[id] }));
  const st = journey?.stages;

  return (
    <div className="space-y-4">
      <FilterToolbar
        search={filters.search}
        onSearchChange={(val) => setFilters({ search: val })}
        searchPlaceholder="Search IP address, Flow ID, or threat…"
        chips={chips}
        onReset={resetFilters}
        onRefresh={loadFlows}
        loading={loading}
        matchCount={filtered.length}
        matchLabel="flows"
      >
        <select
          aria-label="Decision filter"
          value={filters.decision}
          onChange={(e) => setFilters({ decision: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[180px]"
        >
          <option value="ALL">All Decisions</option>
          <option value="NORMAL_TRAFFIC">Normal Traffic</option>
          <option value="KNOWN_ATTACK_PREDICTION">Known Attack Prediction</option>
          <option value="SUSPICIOUS_BEHAVIOUR">Suspicious Behaviour</option>
          <option value="UNCLASSIFIED_ANOMALY">Unclassified Anomaly</option>
          <option value="BENIGN_ANOMALY">Benign Anomaly (Corroborated)</option>
          <option value="INSUFFICIENT_DATA">Insufficient Data</option>
        </select>
      </FilterToolbar>

      {error && (
        <div
          className="p-3.5 rounded-xl text-[13px]"
          style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}
        >
          {typeof error === 'string' ? error : JSON.stringify(error)}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Flow List */}
        <div className="lg:col-span-4 surface-card p-4 max-h-[74vh] overflow-y-auto">
          <h3 className="text-[13.5px] font-semibold mb-3 flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <GitBranch size={14} style={{ color: 'var(--brand-coral)' }} />
            Recorded Flows ({filtered.length})
          </h3>
          {loading ? (
            <div className="flex justify-center py-10"><Spinner size={24} /></div>
          ) : filtered.length === 0 ? (
            <p className="text-[12.5px] py-8 text-center" style={{ color: 'var(--text-muted)' }}>
              No recorded flows match your filters.
            </p>
          ) : (
            <div className="space-y-2">
              {filtered.map((f) => {
                const selected = filters.selectedFlowId === f.flow_id;
                return (
                  <button
                    key={f.flow_id}
                    type="button"
                    onClick={() => setFilters({ selectedFlowId: f.flow_id })}
                    className="w-full text-left p-3 rounded-xl transition-all text-[12px]"
                    style={{
                      background: selected ? 'var(--bg-selected)' : 'var(--bg-input)',
                      border: `1px solid ${selected ? 'var(--brand-wine)' : 'var(--border-default)'}`,
                    }}
                  >
                    <div className="flex justify-between items-center gap-2 mb-1">
                      <span className="font-mono font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
                        {f.source_ip}:{f.source_port} → {f.destination_ip}:{f.destination_port}
                      </span>
                      <DataSourceBadge source={f.data_source} />
                    </div>
                    <div className="flex justify-between items-center text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                      <span className="truncate">{f.protocol} · {f.total_packets} pkts · {f.attack_type || formatDecision(f.decision, displayMode)}</span>
                      {f.risk_score != null && (
                        <span className="font-mono font-semibold ml-2" style={{ color: 'var(--brand-peach)' }}>
                          Risk {f.risk_score}
                        </span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* 4 Expandable Beginner-Friendly Groups containing ALL 13 Stages */}
        <div className="lg:col-span-8 surface-card p-5 max-h-[74vh] overflow-y-auto">
          {!filters.selectedFlowId ? (
            <div className="flex flex-col items-center justify-center py-20 text-[13px]" style={{ color: 'var(--text-muted)' }}>
              <Cpu size={28} className="mb-3 opacity-60" style={{ color: 'var(--brand-peach)' }} />
              Select a flow from the left list to explore all 13 processing stages grouped into 4 steps.
            </div>
          ) : loadingJourney ? (
            <div className="flex justify-center py-20"><Spinner size={28} /></div>
          ) : st ? (
            <div className="space-y-4">
              <div className="flex flex-wrap justify-between items-center gap-3 pb-3" style={{ borderBottom: '1px solid var(--border-default)' }}>
                <div>
                  <h3 className="text-[15px] font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>
                    Flow {journey.flow_id}
                  </h3>
                  <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
                    Model: {st['12_model_version'] || '—'} · {term('aiProcessingTime', displayMode)}: {st['13_inference_duration_ms'] ?? '—'} ms
                  </p>
                </div>
                <button
                  type="button"
                  onClick={runDeepExplain}
                  disabled={explaining || !st['4_extracted_features']?.available}
                  className="btn btn-coral btn-sm"
                >
                  {explaining ? <Spinner size={12} /> : <Sparkles size={13} />} Explain Decision
                </button>
              </div>

              {/* Group 1: Traffic Collection (Stages 1-3) */}
              <StageGroup
                title="1. Traffic Collection"
                subtitle="Stages 1–3 · Connection metadata, packet counts, and flow reconstruction"
                icon={<Activity size={15} />}
                open={openGroups.collection}
                onToggle={() => toggleGroup('collection')}
              >
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[12px]">
                  <StageCard n={1} title="Network Metadata">
                    <div className="font-mono break-all">{st['1_network_metadata'].source_ip}:{st['1_network_metadata'].source_port} → {st['1_network_metadata'].destination_ip}:{st['1_network_metadata'].destination_port}</div>
                    <div className="mt-1" style={{ color: 'var(--text-muted)' }}>{st['1_network_metadata'].protocol} · {st['1_network_metadata'].interface || '—'} · {st['1_network_metadata'].data_source}</div>
                    <div className="mt-1 text-[11px]" style={{ color: 'var(--text-muted)' }}>
                      Start: <Timestamp value={st['1_network_metadata'].started_at} withMs className="font-mono text-[11px]" />
                    </div>
                    <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                      End: <Timestamp value={st['1_network_metadata'].ended_at} withMs className="font-mono text-[11px]" />
                    </div>
                  </StageCard>
                  <StageCard n={2} title="Packet Count">
                    <div className="font-mono font-semibold text-[14px]">{st['2_packet_count'].total_packets} packets</div>
                    <div style={{ color: 'var(--text-muted)' }}>Forward {st['2_packet_count'].fwd_packets} / Backward {st['2_packet_count'].bwd_packets}</div>
                  </StageCard>
                  <StageCard n={3} title="Flow Reconstruction">
                    <div className="font-mono">Duration: {formatDuration(st['3_flow_reconstruction'].duration_s)}</div>
                    <div style={{ color: 'var(--text-muted)' }}>Bytes: {st['3_flow_reconstruction'].total_bytes} · End: {st['3_flow_reconstruction'].termination_reason}</div>
                  </StageCard>
                </div>
              </StageGroup>

              {/* Group 2: Feature Processing (Stages 4-5) */}
              <StageGroup
                title="2. Feature Processing"
                subtitle={`Stages 4–5 · ${st['4_extracted_features'].count} extracted features & preprocessing check`}
                icon={<Database size={15} />}
                open={openGroups.features}
                onToggle={() => toggleGroup('features')}
              >
                <div className="space-y-3 text-[12px]">
                  <StageCard n={5} title="Preprocessing Status">
                    <div>Status: <span className="font-mono font-semibold">{st['5_preprocessing_status'].status}</span> · Schema v{st['5_preprocessing_status'].schema_version}</div>
                    <div style={{ color: 'var(--text-muted)' }}>
                      Out-of-range: {st['5_preprocessing_status'].data_quality?.out_of_range ?? 0} · Invalid values: {st['5_preprocessing_status'].data_quality?.invalid_values ?? 0}
                    </div>
                  </StageCard>
                  <StageCard n={4} title={`Extracted Feature Vector (${st['4_extracted_features'].count} features)`}>
                    {st['4_extracted_features'].available ? (
                      <div className="grid grid-cols-2 md:grid-cols-3 gap-1.5 max-h-56 overflow-y-auto font-mono text-[11px] mt-1">
                        {Object.entries(st['4_extracted_features'].values).map(([k, v]: any) => (
                          <div key={k} className="flex justify-between px-2 py-1 rounded" style={{ background: 'var(--bg-app)' }}>
                            <span className="truncate mr-2" style={{ color: 'var(--text-muted)' }}>{k}</span>
                            <span style={{ color: 'var(--text-primary)' }}>{Number(v).toFixed(2)}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p style={{ color: 'var(--text-muted)' }}>Full feature vector was not persisted for this legacy flow record.</p>
                    )}
                  </StageCard>
                </div>
              </StageGroup>

              {/* Group 3: AI Detection (Stages 6-8) */}
              <StageGroup
                title="3. AI Detection"
                subtitle="Stages 6–8 · Isolation Forest anomaly check, Random Forest classification & confidence"
                icon={<Cpu size={15} />}
                open={openGroups.ai}
                onToggle={() => toggleGroup('ai')}
              >
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12px]">
                  <StageCard n={6} title="Isolation Forest (Stage 1)">
                    <div className="font-mono font-semibold">Anomaly Score: {st['6_isolation_forest'].anomaly_score_0_100 ?? '—'} / 100</div>
                    <div style={{ color: 'var(--text-muted)' }}>
                      Threshold: {st['6_isolation_forest'].threshold} · Flagged: {st['6_isolation_forest'].is_anomaly ? 'Yes' : 'No'} (not probability)
                    </div>
                    {isAdvanced && (
                      <div className="font-mono text-[11px] mt-1" style={{ color: 'var(--text-muted)' }}>
                        raw: {st['6_isolation_forest'].raw_score ?? '—'} · samples: {st['6_isolation_forest'].score_samples ?? '—'} · offset: {st['6_isolation_forest'].offset != null ? Number(st['6_isolation_forest'].offset).toFixed(4) : '—'}
                      </div>
                    )}
                  </StageCard>
                  <StageCard n={7} title="Random Forest (Stage 2) & Probabilities (Stage 8)">
                    <div className="font-mono font-semibold">
                      {st['7_random_forest'].prediction} {st['7_random_forest'].attack_type ? `· ${st['7_random_forest'].attack_type}` : ''}
                    </div>
                    <div className="font-mono text-[11.5px] mt-0.5">
                      <span style={{ color: 'var(--success)' }}>
                        Benign: {st['7_random_forest'].benign_probability != null ? `${(Number(st['7_random_forest'].benign_probability) * 100).toFixed(2)}%` : '—'}
                      </span>
                      {' · '}
                      <span style={{ color: 'var(--danger)' }}>
                        Top Attack: {st['7_random_forest'].highest_attack_probability != null ? `${(Number(st['7_random_forest'].highest_attack_probability) * 100).toFixed(2)}%` : '—'}
                      </span>
                    </div>
                    {st['7_random_forest'].highest_attack_class && (
                      <div className="text-[11px]" style={{ color: 'var(--brand-peach)' }}>
                        Candidate: {st['7_random_forest'].highest_attack_class}
                      </div>
                    )}
                    {isAdvanced && (
                      <div className="text-[11px] mt-1" style={{ color: 'var(--text-muted)' }}>
                        {Object.entries(st['7_random_forest'].top_probabilities || {}).map(([k, v]: any) => `${k}: ${(Number(v) * 100).toFixed(1)}%`).join(' | ')}
                      </div>
                    )}
                  </StageCard>
                </div>

                {deepExp && (
                  <div className="mt-3 p-3.5 rounded-xl text-[12px]" style={{ background: 'var(--bg-input)', border: '1px solid var(--brand-wine)' }}>
                    <h4 className="font-semibold mb-2 flex items-center gap-1.5" style={{ color: 'var(--brand-peach)' }}>
                      <ShieldAlert size={13} /> Feature Attribution ({deepExp.explanation?.method || 'error'})
                    </h4>
                    {deepExp.error ? (
                      <p style={{ color: 'var(--warning)' }}>{deepExp.error}</p>
                    ) : (
                      <>
                        <div className="space-y-1.5 mb-2">
                          {(deepExp.explanation?.top_features || []).map((tf: any) => (
                            <div key={tf.feature} className="flex justify-between font-mono text-[11px] px-2.5 py-1.5 rounded-lg" style={{ background: 'var(--bg-card)' }}>
                              <span style={{ color: 'var(--text-primary)' }}>{tf.feature} = {tf.measured_value}</span>
                              <span style={{ color: tf.contribution >= 0 ? 'var(--danger)' : 'var(--success)' }}>
                                {tf.contribution >= 0 ? '+' : ''}{tf.contribution} (z={tf.z_score})
                              </span>
                            </div>
                          ))}
                        </div>
                        <p className="text-[11px]" style={{ color: 'var(--text-muted)' }}>{deepExp.explanation?.disclaimer}</p>
                      </>
                    )}
                  </div>
                )}
              </StageGroup>

              {/* Group 4: Risk Assessment & Decision (Stages 9-13) */}
              <StageGroup
                title="4. Risk Assessment & Decision"
                subtitle="Stages 9–13 · Combined decision, 5-factor risk, incident link, model version & timing"
                icon={<ShieldAlert size={15} />}
                open={openGroups.risk}
                onToggle={() => toggleGroup('risk')}
              >
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12px]">
                  <StageCard n={9} title="Combined Detection Decision">
                    <div className="font-semibold text-[13.5px]" style={{ color: 'var(--brand-coral)' }}>
                      {formatDecision(st['9_combined_decision'], displayMode)}
                    </div>
                    {journey.decision_reason && (
                      <div className="font-mono text-[11px] mt-1" style={{ color: 'var(--text-muted)' }}>
                        Reason: {journey.decision_reason}
                      </div>
                    )}
                    {journey.contextual_analysis && (
                      <div className="text-[11.5px] mt-1.5" style={{ color: 'var(--brand-peach)' }}>
                        Stage 3: {journey.contextual_analysis.behaviour_label} ({journey.contextual_analysis.evidence_strength})
                      </div>
                    )}
                  </StageCard>
                  <StageCard n={10} title="Dynamic Risk Breakdown">
                    <div className="flex items-center gap-2 font-mono font-semibold">
                      <span>Score: {st['10_risk_breakdown'].risk_score} / 100</span>
                      <SeverityBadge severity={st['10_risk_breakdown'].severity} />
                    </div>
                    {st['10_risk_breakdown'].components_normalized && (
                      <div className="mt-1 text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        {Object.entries(st['10_risk_breakdown'].components_normalized).map(([k, v]: any) => `${k}: ${v}`).join(' · ')}
                      </div>
                    )}
                  </StageCard>
                  <StageCard n={11} title="Associated Incident">
                    {st['11_associated_incident'] ? (
                      <div className="font-mono">
                        #{st['11_associated_incident'].id} — {st['11_associated_incident'].title} ({st['11_associated_incident'].status})
                      </div>
                    ) : (
                      <div style={{ color: 'var(--text-muted)' }}>No correlated incident generated for this flow.</div>
                    )}
                  </StageCard>
                  <StageCard n={12} title="Model Version & Processing Time (Stage 13)">
                    <div className="font-mono">{st['12_model_version'] || '—'} · {st['13_inference_duration_ms'] ?? '—'} ms/flow</div>
                  </StageCard>
                </div>
              </StageGroup>

              {/* Group 5: Sensors, Threat Intelligence & Enriched Assessment */}
              <StageGroup
                title="5. Sensors, Threat Intelligence &amp; Enriched Assessment"
                subtitle="Correlated Suricata signatures, Zeek metadata, AbuseIPDB/ThreatFox/Local IOC matches &amp; next steps"
                icon={<ShieldAlert size={15} />}
                open={openGroups.sensors}
                onToggle={() => toggleGroup('sensors')}
              >
                <div className="space-y-3 text-[12px]">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                      <div className="text-[10.5px] font-semibold uppercase tracking-wider mb-1" style={{ color: 'var(--brand-peach)' }}>
                        Enriched Classification
                      </div>
                      {journey.enriched_classification ? (
                        <div className="space-y-1">
                          <div className="font-semibold" style={{ color: 'var(--brand-coral)' }}>
                            {formatDecision(journey.enriched_classification.enriched_decision, displayMode)}
                          </div>
                          <div className="text-[11px] font-mono" style={{ color: 'var(--text-muted)' }}>
                            Evidence: {journey.enriched_classification.evidence_strength} · Risk: {journey.enriched_classification.original_risk_score} → {journey.enriched_classification.enhanced_risk_score ?? journey.enriched_classification.original_risk_score}
                          </div>
                          {journey.enriched_classification.explanation && (
                            <p className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                              {journey.enriched_classification.explanation}
                            </p>
                          )}
                        </div>
                      ) : (
                        <div style={{ color: 'var(--text-muted)' }}>Not enriched yet. Original ML prediction remains active.</div>
                      )}
                    </div>

                    <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                      <div className="text-[10.5px] font-semibold uppercase tracking-wider mb-1" style={{ color: 'var(--brand-peach)' }}>
                        Threat Intelligence Matches ({(journey.threat_intelligence_evidence || []).length})
                      </div>
                      {(journey.threat_intelligence_evidence || []).length === 0 ? (
                        <div style={{ color: 'var(--text-muted)' }}>No matched TI indicators recorded for this flow.</div>
                      ) : (
                        <ul className="space-y-1">
                          {journey.threat_intelligence_evidence.map((evi: any) => (
                            <li key={evi.id} className="text-[11.5px]">
                              <span className="font-mono font-semibold">{evi.source}</span>: {evi.indicator_value} ({evi.proposed_category || evi.evidence_type})
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                      <div className="text-[10.5px] font-semibold uppercase tracking-wider mb-1" style={{ color: 'var(--brand-peach)' }}>
                        Suricata Signatures ({(journey.suricata_signatures || []).length})
                      </div>
                      {(journey.suricata_signatures || []).length === 0 ? (
                        <div style={{ color: 'var(--text-muted)' }}>No correlated Suricata signatures.</div>
                      ) : (
                        <ul className="space-y-1.5">
                          {journey.suricata_signatures.map((s: any) => (
                            <li key={s.id} className="text-[11.5px]">
                              <span className="font-mono font-semibold">SID {s.signature_id}</span> [{s.severity}] — {s.signature_desc}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                      <div className="text-[10.5px] font-semibold uppercase tracking-wider mb-1" style={{ color: 'var(--brand-peach)' }}>
                        Zeek Observations ({(journey.zeek_observations || []).length})
                      </div>
                      {(journey.zeek_observations || []).length === 0 ? (
                        <div style={{ color: 'var(--text-muted)' }}>No correlated Zeek observations.</div>
                      ) : (
                        <ul className="space-y-1.5">
                          {journey.zeek_observations.map((z: any) => (
                            <li key={z.id} className="text-[11.5px]">
                              <span className="font-mono font-semibold">{z.category}</span> — {z.summary}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>

                  {(journey.recommended_steps || []).length > 0 && (
                    <div className="p-3 rounded-lg" style={{ background: 'var(--bg-app)', border: '1px solid var(--border-default)' }}>
                      <div className="text-[10.5px] font-semibold uppercase tracking-wider mb-1" style={{ color: 'var(--brand-coral)' }}>
                        Recommended Investigation Steps
                      </div>
                      <ul className="list-disc pl-4 space-y-0.5 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                        {journey.recommended_steps.map((step: string, idx: number) => (
                          <li key={idx}>{step}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </StageGroup>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function StageGroup({
  title,
  subtitle,
  icon,
  open,
  onToggle,
  children,
}: {
  title: string;
  subtitle: string;
  icon: React.ReactNode;
  open: boolean;
  onToggle: () => void;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-xl overflow-hidden" style={{ border: '1px solid var(--border-default)', background: 'var(--bg-card)' }}>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="w-full flex items-center justify-between gap-3 px-4 py-3 text-left hover:bg-[#24161A] transition-colors"
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <span style={{ color: 'var(--brand-coral)' }}>{icon}</span>
          <div className="min-w-0">
            <div className="text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>{title}</div>
            <div className="text-[11.5px] truncate" style={{ color: 'var(--text-muted)' }}>{subtitle}</div>
          </div>
        </div>
        <ChevronDown size={15} className={`flex-shrink-0 transition-transform ${open ? 'rotate-180' : ''}`} style={{ color: 'var(--text-muted)' }} />
      </button>
      {open && <div className="p-4 pt-2" style={{ borderTop: '1px solid rgba(60,39,45,0.55)' }}>{children}</div>}
    </section>
  );
}

function StageCard({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
      <div className="text-[10.5px] font-semibold uppercase tracking-wider mb-1" style={{ color: 'var(--brand-peach)' }}>
        Stage {n} · {title}
      </div>
      <div style={{ color: 'var(--text-primary)' }}>{children}</div>
    </div>
  );
}
