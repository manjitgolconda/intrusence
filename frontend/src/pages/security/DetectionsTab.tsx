import { useState, useEffect, useCallback, useMemo } from 'react';
import { Eye } from 'lucide-react';
import client from '../../api/client';
import { SeverityBadge, DataSourceBadge, RiskScore, EmptyState, CopyButton, Spinner } from '../../components/shared';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import { useSectionFilters, useSavedFilterPresets, useUserPreferences } from '../../hooks/useFilters';
import { useDebounce } from '../../hooks/useDebounce';
import { formatDecision, matchesRiskLevel } from '../../utils/terminology';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import SecurityInvestigationDrawer from './SecurityInvestigationDrawer';

const ATTACK_TYPES = [
  'All Types', 'DDoS', 'DoS Hulk', 'DoS GoldenEye', 'DoS Slowloris',
  'DoS SlowHTTPTest', 'FTP-Patator', 'SSH-Patator', 'PortScan', 'Bot',
  'Heartbleed', 'Infiltration', 'Web Attack-Brute Force', 'Web Attack-XSS',
  'Web Attack-SQL Injection', 'Unclassified Anomaly',
];

export default function DetectionsTab() {
  const { filters, setFilters, resetFilters } = useSectionFilters('detections');
  const { presets, savePreset, applyPreset, deletePreset } = useSavedFilterPresets('detections');
  const { displayMode } = useUserPreferences();
  const debouncedSearch = useDebounce(filters.search, 250);

  const [events, setEvents] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<any | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const params: any = { page: 1, page_size: 100, exclude_benign: filters.decisionCategory !== 'INSUFFICIENT_DATA' };
      if (filters.dataSource !== 'all') params.data_source = filters.dataSource;
      if (filters.severity !== 'ALL') params.severity = filters.severity;
      if (filters.attackType !== 'All Types') params.attack_type = filters.attackType;
      if (filters.decisionCategory && filters.decisionCategory !== 'ALL') params.decision = filters.decisionCategory;
      if (filters.enrichedDecision && filters.enrichedDecision !== 'ALL') params.enriched_decision = filters.enrichedDecision;
      if (filters.evidenceStrength && filters.evidenceStrength !== 'ALL') params.evidence_strength = filters.evidenceStrength;
      if (filters.enrichmentStatus && filters.enrichmentStatus !== 'ALL') params.enrichment_status = filters.enrichmentStatus;
      if (filters.reviewed === 'reviewed') params.reviewed = true;
      if (filters.reviewed === 'unreviewed') params.reviewed = false;
      const res = await client.get('/events', { params, signal });
      setEvents(res.data.items || []);
    } catch (err: any) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
    } finally {
      setLoading(false);
    }
  }, [filters.dataSource, filters.severity, filters.attackType, filters.decisionCategory, filters.enrichedDecision, filters.evidenceStrength, filters.enrichmentStatus, filters.reviewed]);

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const filtered = useMemo(() => {
    const q = debouncedSearch.trim().toLowerCase();
    return events.filter((e) => {
      if (!matchesRiskLevel(e.risk_score, filters.riskLevel)) return false;
      // Use highest_attack_probability (never benign probability) for min attack confidence filtering
      const atkProb = e.highest_attack_probability != null ? Number(e.highest_attack_probability) : (e.prediction === 'MALICIOUS' ? Number(e.confidence || 0) : 0);
      if (filters.minConfidence > 0 && atkProb * 100 < filters.minConfidence) return false;
      if (!q) return true;
      return (
        e.source_ip?.toLowerCase().includes(q) ||
        e.destination_ip?.toLowerCase().includes(q) ||
        e.attack_type?.toLowerCase().includes(q) ||
        e.decision?.toLowerCase().includes(q) ||
        e.behaviour_category?.toLowerCase().includes(q)
      );
    });
  }, [events, debouncedSearch, filters.riskLevel, filters.minConfidence]);

  const chips = useMemo<FilterChip[]>(() => {
    const list: FilterChip[] = [];
    if (filters.dataSource !== 'all') list.push({ key: 'ds', label: filters.dataSource.toUpperCase(), onRemove: () => setFilters({ dataSource: 'all' }) });
    if (filters.severity !== 'ALL') list.push({ key: 'sev', label: filters.severity, onRemove: () => setFilters({ severity: 'ALL' }) });
    if (filters.decisionCategory && filters.decisionCategory !== 'ALL') {
      list.push({ key: 'dec', label: formatDecision(filters.decisionCategory, displayMode), onRemove: () => setFilters({ decisionCategory: 'ALL' }) });
    }
    if (filters.enrichedDecision && filters.enrichedDecision !== 'ALL') {
      list.push({ key: 'edec', label: `Enriched: ${formatDecision(filters.enrichedDecision, displayMode)}`, onRemove: () => setFilters({ enrichedDecision: 'ALL' }) });
    }
    if (filters.evidenceStrength && filters.evidenceStrength !== 'ALL') {
      list.push({ key: 'evstr', label: `Evidence: ${filters.evidenceStrength}`, onRemove: () => setFilters({ evidenceStrength: 'ALL' }) });
    }
    if (filters.enrichmentStatus && filters.enrichmentStatus !== 'ALL') {
      list.push({ key: 'est', label: `Enrich: ${filters.enrichmentStatus}`, onRemove: () => setFilters({ enrichmentStatus: 'ALL' }) });
    }
    if (filters.reviewed && filters.reviewed !== 'ALL') {
      list.push({ key: 'rev', label: filters.reviewed === 'reviewed' ? 'Reviewed' : 'Unreviewed', onRemove: () => setFilters({ reviewed: 'ALL' }) });
    }
    if (filters.attackType !== 'All Types') list.push({ key: 'atk', label: filters.attackType, onRemove: () => setFilters({ attackType: 'All Types' }) });
    if (filters.riskLevel !== 'ALL') list.push({ key: 'risk', label: `Risk: ${filters.riskLevel}`, onRemove: () => setFilters({ riskLevel: 'ALL' }) });
    if (filters.minConfidence > 0) list.push({ key: 'conf', label: `Attack Prob ≥ ${filters.minConfidence}%`, onRemove: () => setFilters({ minConfidence: 0 }) });
    if (filters.search) list.push({ key: 'q', label: `Search: ${filters.search}`, onRemove: () => setFilters({ search: '' }) });
    return list;
  }, [filters, setFilters, displayMode]);

  return (
    <div className="space-y-4">
      <FilterToolbar
        search={filters.search}
        onSearchChange={(val) => setFilters({ search: val })}
        searchPlaceholder="Search IP or threat type…"
        chips={chips}
        onReset={resetFilters}
        onRefresh={() => load()}
        loading={loading}
        matchCount={filtered.length}
        matchLabel="detections"
        presets={presets}
        onSavePreset={(name) => savePreset(name)}
        onApplyPreset={(p) => applyPreset(p.id)}
        onDeletePreset={deletePreset}
        advancedContent={
          <div className="space-y-2.5">
            <div>
              <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>
                Minimum Confidence: {filters.minConfidence}%
              </label>
              <input
                type="range"
                min={0}
                max={100}
                step={5}
                value={filters.minConfidence}
                onChange={(e) => setFilters({ minConfidence: Number(e.target.value) })}
                className="w-full"
              />
            </div>
          </div>
        }
      >
        <select aria-label="Data source filter" value={filters.dataSource} onChange={(e) => setFilters({ dataSource: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[125px]">
          <option value="all">All Data Sources</option>
          <option value="live">Live Capture</option>
          <option value="pcap">PCAP File</option>
          <option value="demo">Demonstration</option>
          <option value="dataset">Dataset</option>
        </select>
        <select aria-label="Severity filter" value={filters.severity} onChange={(e) => setFilters({ severity: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[120px]">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => (
            <option key={s} value={s}>{s === 'ALL' ? 'All Severities' : s}</option>
          ))}
        </select>
        <select aria-label="Attack type filter" value={filters.attackType} onChange={(e) => setFilters({ attackType: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[155px]">
          {ATTACK_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <select aria-label="Decision category filter" value={filters.decisionCategory || 'ALL'} onChange={(e) => setFilters({ decisionCategory: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[165px]">
          <option value="ALL">All Categories</option>
          <option value="KNOWN_ATTACK_PREDICTION">Classified Attacks</option>
          <option value="SUSPICIOUS_BEHAVIOUR">Suspicious Behaviour</option>
          <option value="UNCLASSIFIED_ANOMALY">Unclassified Anomalies</option>
          <option value="BENIGN_ANOMALY">Benign Anomalies</option>
          <option value="INSUFFICIENT_DATA">Insufficient Data</option>
        </select>
        <select aria-label="Enriched decision filter" value={filters.enrichedDecision || 'ALL'} onChange={(e) => setFilters({ enrichedDecision: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[175px]">
          <option value="ALL">All Enriched Decisions</option>
          <option value="SIGNATURE_MATCHED_THREAT">Signature Matched</option>
          <option value="INTELLIGENCE_CORROBORATED_THREAT">Intel Corroborated</option>
          <option value="KNOWN_ATTACK_PREDICTION">Known Attack</option>
          <option value="SUSPICIOUS_BEHAVIOUR">Suspicious Behaviour</option>
          <option value="UNCLASSIFIED_ANOMALY">Unclassified Anomaly</option>
          <option value="BENIGN_ANOMALY">Benign Anomaly</option>
          <option value="INSUFFICIENT_DATA">Insufficient Data</option>
        </select>
        <select aria-label="Evidence strength filter" value={filters.evidenceStrength || 'ALL'} onChange={(e) => setFilters({ evidenceStrength: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[135px]">
          <option value="ALL">Any Evidence</option>
          <option value="STRONG">Strong</option>
          <option value="MODERATE">Moderate</option>
          <option value="WEAK">Weak</option>
          <option value="CONFLICTING">Conflicting</option>
          <option value="INSUFFICIENT">Insufficient</option>
        </select>
        <select aria-label="Enrichment status filter" value={filters.enrichmentStatus || 'ALL'} onChange={(e) => setFilters({ enrichmentStatus: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[135px]">
          <option value="ALL">Any Enrichment</option>
          <option value="COMPLETED">Completed</option>
          <option value="PARTIAL">Partial</option>
          <option value="QUEUED">Queued</option>
          <option value="CHECKING">Checking</option>
          <option value="UNAVAILABLE">Unavailable</option>
          <option value="NOT_REQUESTED">Not Requested</option>
        </select>
        <select aria-label="Review status filter" value={filters.reviewed || 'ALL'} onChange={(e) => setFilters({ reviewed: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[125px]">
          <option value="ALL">Any Review</option>
          <option value="reviewed">Reviewed</option>
          <option value="unreviewed">Unreviewed</option>
        </select>
        <select aria-label="Risk level filter" value={filters.riskLevel} onChange={(e) => setFilters({ riskLevel: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[115px]">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((r) => (
            <option key={r} value={r}>{r === 'ALL' ? 'Any Risk' : r}</option>
          ))}
        </select>
      </FilterToolbar>

      <div className="surface-card overflow-hidden">
        <div className="overflow-x-auto max-h-[64vh]">
          <table className="data-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Threat / Behaviour</th>
                <th>Source IP</th>
                <th>IF Score</th>
                <th>RF Attack / Benign</th>
                <th>Risk</th>
                <th>Decision</th>
                <th>Enriched / Evidence</th>
                <th>Review</th>
                <th>Timestamp</th>
                <th className="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {loading && events.length === 0 ? (
                <tr><td colSpan={11} className="text-center py-12"><Spinner size={22} className="mx-auto" /></td></tr>
              ) : filtered.length === 0 ? (
                <EmptyState message="No suspicious detections match the current filters." />
              ) : (
                filtered.map((e) => {
                  const atkPct = e.highest_attack_probability != null ? `${(Number(e.highest_attack_probability) * 100).toFixed(1)}%` : (e.prediction === 'MALICIOUS' && e.confidence != null ? `${(Number(e.confidence) * 100).toFixed(1)}%` : '—');
                  const sumAtkPct = e.summed_attack_probability != null ? `${(Number(e.summed_attack_probability) * 100).toFixed(2)}%` : '—';
                  const benPct = e.benign_probability != null ? `${(Number(e.benign_probability) * 100).toFixed(1)}%` : '—';
                  const strongBenignMismatch = e.benign_probability != null && Number(e.benign_probability) >= 0.95 && e.prediction !== 'MALICIOUS';
                  const strengthColor =
                    e.evidence_strength === 'STRONG' ? 'var(--danger)' :
                    e.evidence_strength === 'MODERATE' ? 'var(--warning)' :
                    e.evidence_strength === 'CONFLICTING' ? 'var(--brand-coral)' :
                    'var(--text-muted)';
                  const ctxStrength = e.contextual_assessment?.evidence_strength;
                  return (
                    <tr key={e.id} onClick={() => setSelected(e)} className="cursor-pointer">
                      <td><SeverityBadge severity={e.severity} /></td>
                      <td className="font-medium max-w-[210px] truncate" title={e.attack_type || e.behaviour_category || 'Unclassified Anomaly'}>
                        <div>{e.attack_type || 'Unclassified Anomaly'}</div>
                        <div className="flex flex-wrap items-center gap-1 mt-0.5 text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                          <DataSourceBadge source={e.data_source} />
                          {ctxStrength && (
                            <span className="font-mono px-1 rounded" style={{ background: 'var(--bg-elevated)', color: ctxStrength === 'STRONG' ? 'var(--danger)' : 'var(--text-secondary)' }}>
                              {ctxStrength}
                            </span>
                          )}
                          {strongBenignMismatch && (
                            <span className="font-mono px-1 rounded" style={{ background: 'rgba(251,191,36,0.12)', color: 'var(--warning)' }}>
                              RF Benign ≥95%
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="font-mono text-[12px]">
                        <span className="inline-flex items-center gap-1">{e.source_ip}<CopyButton value={e.source_ip} /></span>
                      </td>
                      <td className="font-mono text-[12px]">{e.anomaly_score != null ? Number(e.anomaly_score).toFixed(1) : '—'}</td>
                      <td className="font-mono text-[11.5px] whitespace-nowrap" title={`Top attack: ${atkPct} | Summed attack: ${sumAtkPct} | Benign: ${benPct}`}>
                        <span style={{ color: 'var(--danger)' }}>{atkPct}</span>
                        <span style={{ color: 'var(--text-muted)' }}> / </span>
                        <span style={{ color: 'var(--success)' }}>{benPct}</span>
                      </td>
                      <td><RiskScore score={e.risk_score} /></td>
                      <td><span className="badge badge-brand">{formatDecision(e.decision, displayMode)}</span></td>
                      <td className="text-[11.5px]">
                        {e.enriched_decision ? (
                          <div className="space-y-0.5">
                            <div className="font-medium whitespace-nowrap" style={{ color: 'var(--brand-peach)' }}>
                              {formatDecision(e.enriched_decision, displayMode)}
                            </div>
                            <div className="font-mono text-[10.5px] flex items-center gap-1.5">
                              <span style={{ color: strengthColor }}>{e.evidence_strength || 'INSUFFICIENT'}</span>
                              <span style={{ color: 'var(--text-muted)' }}>· {e.enrichment_status || 'DONE'}</span>
                            </div>
                          </div>
                        ) : (
                          <span className="font-mono text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                            {e.enrichment_status || 'NOT_REQUESTED'}
                          </span>
                        )}
                      </td>
                      <td>
                        {e.analyst_review ? (
                          <span className="badge badge-success">{String(e.analyst_review.label).replace(/_/g, ' ')}</span>
                        ) : (
                          <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>Pending</span>
                        )}
                      </td>
                      <td><Timestamp value={e.timestamp} className="font-mono text-[11.5px] whitespace-nowrap" /></td>
                      <td className="text-right">
                        <button type="button" onClick={(ev) => { ev.stopPropagation(); setSelected(e); }} className="btn btn-ghost btn-xs" style={{ color: 'var(--brand-peach)' }}>
                          <Eye size={12} /> Inspect
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <SecurityInvestigationDrawer
        open={!!selected}
        kind="detection"
        record={selected}
        onClose={() => setSelected(null)}
        onIncidentUpdated={() => load()}
      />
    </div>
  );
}
