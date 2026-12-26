import { useState, useEffect, useCallback, useMemo } from 'react';
import {
  AlertCircle, AlertTriangle, ArrowUpDown, Bell, Check, CheckCircle2,
  ChevronLeft, ChevronRight, Eye, ShieldAlert, ShieldCheck, XCircle,
} from 'lucide-react';
import client from '../../api/client';
import {
  SeverityBadge, DataSourceBadge, RiskScore, StatusBadge,
  EmptyState, CopyButton, Spinner,
} from '../../components/shared';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import { useSectionFilters, useSavedFilterPresets } from '../../hooks/useFilters';
import { wsHub } from '../../services/wsHub';
import { useDebounce } from '../../hooks/useDebounce';
import { matchesRiskLevel, DATA_SOURCE_LABELS } from '../../utils/terminology';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { useToast } from '../../components/ui/ToastContext';
import AlertInvestigationDrawer from '../../components/notifications/AlertInvestigationDrawer';

export interface AlertItem {
  id: number;
  event_id: number;
  incident_id?: number | null;
  first_seen?: string | null;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  source_port?: number | null;
  destination_port?: number | null;
  protocol?: string | null;
  attack_type: string;
  severity: string;
  previous_severity?: string | null;
  confidence: number | null;
  anomaly_score?: number | null;
  risk_score: number;
  risk_components?: Record<string, number>;
  explanation?: any;
  status: string;
  description: string | null;
  occurrence_count: number;
  data_source?: string;
  original_prediction?: string | null;
  original_decision?: string | null;
  effective_decision?: string | null;
  enrichment_status?: string | null;
  evidence_strength?: string | null;
  acknowledged_at?: string | null;
  acknowledged_by?: string | null;
  resolved_at?: string | null;
  resolved_by?: string | null;
  updated_by: string | null;
  updated_at: string;
}

const STATUSES = ['ALL', 'NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];
const STATUS_TABS: { key: string; label: string }[] = [
  { key: 'ALL', label: 'All Alerts' },
  { key: 'NEW', label: 'New Alerts' },
  { key: 'ACKNOWLEDGED', label: 'Acknowledged' },
  { key: 'INVESTIGATING', label: 'Investigating' },
  { key: 'RESOLVED', label: 'Resolved' },
  { key: 'FALSE_POSITIVE', label: 'False Positives' },
];
const SEVERITIES = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const SEV_RANK: Record<string, number> = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

export default function AlertsTab() {
  const { notify } = useToast();
  const { filters, setFilters, resetFilters } = useSectionFilters('alerts');
  const { presets, savePreset, applyPreset, deletePreset } = useSavedFilterPresets('alerts');
  const debouncedSearch = useDebounce(filters.search, 200);

  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [summaryCounts, setSummaryCounts] = useState<Record<string, number> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);

  const matchesActiveFilters = useCallback(
    (a: AlertItem) => {
      if (filters.status !== 'ALL' && (a.status || '').toUpperCase() !== filters.status.toUpperCase()) return false;
      if (filters.severity !== 'ALL' && (a.severity || '').toUpperCase() !== filters.severity.toUpperCase()) return false;
      if (filters.dataSource !== 'all' && (a.data_source || '').toLowerCase() !== filters.dataSource.toLowerCase()) return false;
      if (filters.attackType !== 'All Types' && a.attack_type !== filters.attackType) return false;
      if (!matchesRiskLevel(a.risk_score, filters.riskLevel)) return false;
      if (debouncedSearch.trim()) {
        const q = debouncedSearch.trim().toLowerCase();
        const hit =
          String(a.id).includes(q) ||
          a.source_ip?.toLowerCase().includes(q) ||
          a.destination_ip?.toLowerCase().includes(q) ||
          a.attack_type?.toLowerCase().includes(q) ||
          a.effective_decision?.toLowerCase().includes(q);
        if (!hit) return false;
      }
      return true;
    },
    [filters.status, filters.severity, filters.dataSource, filters.attackType, filters.riskLevel, debouncedSearch]
  );

  const fetchAlerts = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      try {
        const params: Record<string, string> = {};
        if (filters.status !== 'ALL') params.status = filters.status;
        if (filters.severity !== 'ALL') params.severity = filters.severity;
        if (filters.dataSource !== 'all') params.data_source = filters.dataSource;
        const [res, sumRes] = await Promise.all([
          client.get('/alerts', { params, signal }),
          client.get('/alerts/summary', {
            params: filters.dataSource !== 'all' ? { data_source: filters.dataSource } : {},
            signal,
          }).catch(() => ({ data: null })),
        ]);
        const list: AlertItem[] = Array.isArray(res.data) ? res.data : res.data?.items || [];
        setAlerts(list);
        if (sumRes?.data && typeof sumRes.data === 'object' && 'total' in sumRes.data) {
          setSummaryCounts(sumRes.data);
        } else {
          setSummaryCounts(null);
        }
        setError(null);
      } catch (err: any) {
        if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
        const msg =
          err.response?.data?.detail?.error?.message ||
          err.response?.data?.detail ||
          'Unable to load alerts from backend API.';
        setError(typeof msg === 'string' ? msg : 'Unable to load alerts.');
        setAlerts([]);
      } finally {
        setLoading(false);
      }
    },
    [filters.status, filters.severity, filters.dataSource]
  );

  useEffect(() => {
    const controller = new AbortController();
    fetchAlerts(controller.signal);
    return () => controller.abort();
  }, [fetchAlerts]);

  // Subscribe directly via singleton wsHub so rapid consecutive frames are never dropped
  useEffect(() => {
    const unsubscribe = wsHub.subscribe<AlertItem | AlertItem[]>('alerts', (payload) => {
      if (!payload) return;
      const incoming = Array.isArray(payload) ? payload : [payload];
      setAlerts((prev) => {
        const next = [...prev];
        let changed = false;
        incoming.forEach((item) => {
          if (!item || typeof item !== 'object' || item.id == null) return;
          if (!matchesActiveFilters(item)) return;
          const existingIdx = next.findIndex((x) => x.id === item.id);
          if (existingIdx >= 0) {
            next[existingIdx] = { ...next[existingIdx], ...item };
          } else {
            next.unshift(item);
          }
          changed = true;
        });
        return changed ? next : prev;
      });
    });
    return () => unsubscribe();
  }, [matchesActiveFilters]);

  const quickAcknowledge = async (e: React.MouseEvent, alertId: number) => {
    e.stopPropagation();
    try {
      await client.patch(`/alerts/${alertId}/status`, { status: 'ACKNOWLEDGED' });
      notify(`Alert #${alertId} acknowledged`, 'success');
      await fetchAlerts();
    } catch (err: any) {
      notify(err.response?.data?.detail || 'Analyst or Admin role required.', 'error');
    }
  };

  const toggleSort = (col: string) => {
    if (filters.sortBy === col) {
      setFilters({ sortDir: filters.sortDir === 'asc' ? 'desc' : 'asc', page: 1 });
    } else {
      setFilters({ sortBy: col, sortDir: 'desc', page: 1 });
    }
  };

  const filtered = useMemo(() => {
    const list = alerts.filter(matchesActiveFilters);
    const dir = filters.sortDir === 'asc' ? 1 : -1;
    return [...list].sort((a, b) => {
      switch (filters.sortBy) {
        case 'risk_score':
          return ((a.risk_score || 0) - (b.risk_score || 0)) * dir;
        case 'severity':
          return ((SEV_RANK[(a.severity || 'LOW').toUpperCase()] || 1) - (SEV_RANK[(b.severity || 'LOW').toUpperCase()] || 1)) * dir;
        case 'occurrence_count':
          return ((a.occurrence_count || 1) - (b.occurrence_count || 1)) * dir;
        case 'id':
          return (a.id - b.id) * dir;
        case 'timestamp':
        default:
          return (new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()) * dir;
      }
    });
  }, [alerts, matchesActiveFilters, filters.sortBy, filters.sortDir]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / filters.pageSize));
  const safePage = Math.min(filters.page, totalPages);
  const paged = filtered.slice((safePage - 1) * filters.pageSize, safePage * filters.pageSize);

  const localCounts = useMemo(() => ({
    critical: alerts.filter((a) => (a.severity || '').toUpperCase() === 'CRITICAL').length,
    high: alerts.filter((a) => (a.severity || '').toUpperCase() === 'HIGH').length,
    medium: alerts.filter((a) => (a.severity || '').toUpperCase() === 'MEDIUM').length,
    low: alerts.filter((a) => (a.severity || '').toUpperCase() === 'LOW').length,
    unacknowledged: alerts.filter((a) => (a.status || '').toUpperCase() === 'NEW').length,
    investigating: alerts.filter((a) => (a.status || '').toUpperCase() === 'INVESTIGATING').length,
    resolved: alerts.filter((a) => (a.status || '').toUpperCase() === 'RESOLVED').length,
    false_positive: alerts.filter((a) => (a.status || '').toUpperCase() === 'FALSE_POSITIVE').length,
  }), [alerts]);

  const c = summaryCounts || localCounts;

  const attackOptions = useMemo(() => {
    const set = new Set<string>(['All Types']);
    alerts.forEach((a) => { if (a.attack_type) set.add(a.attack_type); });
    if (filters.attackType !== 'All Types') set.add(filters.attackType);
    return Array.from(set);
  }, [alerts, filters.attackType]);

  const chips = useMemo<FilterChip[]>(() => {
    const list: FilterChip[] = [];
    if (filters.dataSource !== 'all') {
      list.push({
        key: 'dataSource',
        label: DATA_SOURCE_LABELS[filters.dataSource] || filters.dataSource.toUpperCase(),
        onRemove: () => setFilters({ dataSource: 'all', page: 1 }),
      });
    }
    if (filters.severity !== 'ALL') {
      list.push({
        key: 'severity',
        label: filters.severity.charAt(0) + filters.severity.slice(1).toLowerCase(),
        onRemove: () => setFilters({ severity: 'ALL', page: 1 }),
      });
    }
    if (filters.status !== 'ALL') {
      list.push({
        key: 'status',
        label: filters.status.replace('_', ' ').charAt(0) + filters.status.replace('_', ' ').slice(1).toLowerCase(),
        onRemove: () => setFilters({ status: 'ALL', page: 1 }),
      });
    }
    if (filters.attackType !== 'All Types') {
      list.push({
        key: 'attackType',
        label: filters.attackType,
        onRemove: () => setFilters({ attackType: 'All Types', page: 1 }),
      });
    }
    if (filters.riskLevel !== 'ALL') {
      list.push({
        key: 'riskLevel',
        label: `Risk: ${filters.riskLevel}`,
        onRemove: () => setFilters({ riskLevel: 'ALL', page: 1 }),
      });
    }
    if (filters.search) {
      list.push({
        key: 'search',
        label: `Search: ${filters.search}`,
        onRemove: () => setFilters({ search: '', page: 1 }),
      });
    }
    return list;
  }, [filters, setFilters]);

  const summaryCards = [
    { label: 'Critical', value: c.critical ?? 0, color: '#E25454', icon: <ShieldAlert size={15} />, onClick: () => setFilters({ severity: 'CRITICAL', page: 1 }) },
    { label: 'High', value: c.high ?? 0, color: '#FF806A', icon: <AlertTriangle size={15} />, onClick: () => setFilters({ severity: 'HIGH', page: 1 }) },
    { label: 'Medium', value: c.medium ?? 0, color: '#FBBF24', icon: <AlertTriangle size={15} />, onClick: () => setFilters({ severity: 'MEDIUM', page: 1 }) },
    { label: 'Low', value: c.low ?? 0, color: '#A89DA0', icon: <Bell size={15} />, onClick: () => setFilters({ severity: 'LOW', page: 1 }) },
    { label: 'Unacknowledged', value: c.unacknowledged ?? 0, color: '#FFB29D', icon: <Bell size={15} />, onClick: () => setFilters({ status: 'NEW', page: 1 }) },
    { label: 'Investigating', value: c.investigating ?? 0, color: '#FCD34D', icon: <Eye size={15} />, onClick: () => setFilters({ status: 'INVESTIGATING', page: 1 }) },
    { label: 'Resolved', value: c.resolved ?? 0, color: '#34D399', icon: <CheckCircle2 size={15} />, onClick: () => setFilters({ status: 'RESOLVED', page: 1 }) },
    { label: 'False Positives', value: c.false_positive ?? 0, color: '#B99DA2', icon: <XCircle size={15} />, onClick: () => setFilters({ status: 'FALSE_POSITIVE', page: 1 }) },
  ];

  return (
    <div className="space-y-4">
      {error && (
        <div
          className="flex items-center justify-between gap-3 px-4 py-3 rounded-xl text-[13px]"
          style={{ background: 'rgba(226,84,84,0.1)', border: '1px solid rgba(226,84,84,0.35)', color: '#FFB29D' }}
        >
          <div className="flex items-center gap-2"><AlertCircle size={15} /><span>{error}</span></div>
          <button type="button" onClick={() => fetchAlerts()} className="btn btn-ghost btn-sm">Retry</button>
        </div>
      )}

      {/* 8 Compact SOC Summary Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-2.5">
        {summaryCards.map((card) => (
          <button
            key={card.label}
            type="button"
            onClick={card.onClick}
            className="surface-card p-3 text-left hover:border-[#A52E36] transition-colors"
          >
            <div className="flex items-center justify-between gap-1">
              <span className="text-[11px] truncate" style={{ color: 'var(--text-muted)' }}>{card.label}</span>
              <span style={{ color: card.color }}>{card.icon}</span>
            </div>
            <div className="text-[20px] font-bold font-mono tabular-nums mt-1 leading-none" style={{ color: card.color }}>
              {card.value}
            </div>
          </button>
        ))}
      </div>

      {/* Organized Status Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 pb-1" role="tablist" aria-label="Alert workflow tabs">
        {STATUS_TABS.map((t) => {
          const active = (filters.status || 'ALL').toUpperCase() === t.key;
          return (
            <button
              key={t.key}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setFilters({ status: t.key, page: 1 })}
              className="px-3 py-1.5 rounded-lg text-[12px] font-medium transition-colors"
              style={
                active
                  ? { background: '#351016', color: '#FFE5DE', border: '1px solid #A52E36' }
                  : { background: 'var(--bg-card)', color: 'var(--text-secondary)', border: '1px solid var(--border-default)' }
              }
            >
              {t.label}
            </button>
          );
        })}
      </div>

      <FilterToolbar
        search={filters.search}
        onSearchChange={(val) => setFilters({ search: val, page: 1 })}
        searchPlaceholder="Search ID, IP, threat, decision…"
        chips={chips}
        onReset={resetFilters}
        onRefresh={() => fetchAlerts()}
        loading={loading}
        matchCount={filtered.length}
        matchLabel="alerts"
        presets={presets}
        onSavePreset={(name) => savePreset(name)}
        onApplyPreset={(p) => applyPreset(p.id)}
        onDeletePreset={deletePreset}
      >
        <select
          aria-label="Alert data source"
          value={filters.dataSource}
          onChange={(e) => setFilters({ dataSource: e.target.value, page: 1 })}
          className="form-input form-input-sm form-select w-auto min-w-[132px]"
        >
          <option value="all">All Data Sources</option>
          <option value="live">Live Capture</option>
          <option value="pcap">PCAP File</option>
          <option value="demo">Demonstration</option>
          <option value="dataset">Dataset</option>
        </select>
        <select
          aria-label="Alert severity"
          value={filters.severity}
          onChange={(e) => setFilters({ severity: e.target.value, page: 1 })}
          className="form-input form-input-sm form-select w-auto min-w-[125px]"
        >
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>{s === 'ALL' ? 'All Severities' : s.charAt(0) + s.slice(1).toLowerCase()}</option>
          ))}
        </select>
        <select
          aria-label="Alert status"
          value={filters.status}
          onChange={(e) => setFilters({ status: e.target.value, page: 1 })}
          className="form-input form-input-sm form-select w-auto min-w-[132px]"
        >
          {STATUSES.map((s) => (
            <option key={s} value={s}>{s === 'ALL' ? 'All Statuses' : s.replace('_', ' ')}</option>
          ))}
        </select>
        <select
          aria-label="Alert attack type"
          value={filters.attackType}
          onChange={(e) => setFilters({ attackType: e.target.value, page: 1 })}
          className="form-input form-input-sm form-select w-auto min-w-[135px]"
        >
          {attackOptions.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <select
          aria-label="Alert risk level"
          value={filters.riskLevel}
          onChange={(e) => setFilters({ riskLevel: e.target.value, page: 1 })}
          className="form-input form-input-sm form-select w-auto min-w-[115px]"
        >
          {SEVERITIES.map((r) => <option key={r} value={r}>{r === 'ALL' ? 'Any Risk' : r}</option>)}
        </select>
      </FilterToolbar>

      <div className="surface-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th><button type="button" onClick={() => toggleSort('id')} className="inline-flex items-center gap-1">ID <ArrowUpDown size={11} /></button></th>
                <th><button type="button" onClick={() => toggleSort('severity')} className="inline-flex items-center gap-1">Severity <ArrowUpDown size={11} /></button></th>
                <th>Category &amp; Classification</th>
                <th>Source → Destination</th>
                <th>Proto</th>
                <th><button type="button" onClick={() => toggleSort('risk_score')} className="inline-flex items-center gap-1">Risk <ArrowUpDown size={11} /></button></th>
                <th>Conf</th>
                <th>Provenance / TI</th>
                <th>Status</th>
                <th><button type="button" onClick={() => toggleSort('timestamp')} className="inline-flex items-center gap-1">Detected <ArrowUpDown size={11} /></button></th>
                <th className="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading && alerts.length === 0 ? (
                <tr><td colSpan={11} className="text-center py-12"><Spinner size={22} className="mx-auto" /></td></tr>
              ) : paged.length === 0 ? (
                <EmptyState message="No alerts match the selected filters." />
              ) : (
                paged.map((a) => (
                  <tr key={a.id} onClick={() => setSelectedId(a.id)} className="cursor-pointer">
                    <td className="font-mono text-[11.5px] whitespace-nowrap" style={{ color: '#FFB29D' }}>
                      #{a.id}
                      {a.incident_id && (
                        <div className="text-[10px]" style={{ color: 'var(--text-muted)' }}>Inc #{a.incident_id}</div>
                      )}
                    </td>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td>
                      <div className="font-medium flex items-center gap-1.5">
                        <span>{a.attack_type}</span>
                        {a.occurrence_count > 1 && <span className="badge badge-medium">×{a.occurrence_count}</span>}
                      </div>
                      <div className="text-[10.5px] font-mono mt-0.5 truncate max-w-[200px]" style={{ color: 'var(--text-muted)' }}>
                        {a.effective_decision || a.original_decision || a.original_prediction || '—'}
                      </div>
                    </td>
                    <td className="font-mono text-[11.5px] whitespace-nowrap">
                      <span className="inline-flex items-center gap-1">
                        {a.source_ip}{a.source_port ? `:${a.source_port}` : ''}
                        <CopyButton value={a.source_ip} />
                      </span>
                      <div className="text-[10.5px]" style={{ color: 'var(--text-secondary)' }}>
                        → {a.destination_ip}{a.destination_port ? `:${a.destination_port}` : ''}
                      </div>
                    </td>
                    <td className="font-mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>{a.protocol || '—'}</td>
                    <td><RiskScore score={a.risk_score} /></td>
                    <td className="font-mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                      {a.confidence != null ? `${(a.confidence * 100).toFixed(0)}%` : '—'}
                    </td>
                    <td>
                      <div className="flex flex-col gap-0.5">
                        <DataSourceBadge source={a.data_source} />
                        <span className="text-[10px] font-mono" style={{ color: 'var(--text-muted)' }}>
                          {a.enrichment_status || 'NOT_REQUESTED'}
                        </span>
                      </div>
                    </td>
                    <td><StatusBadge status={a.status} /></td>
                    <td><Timestamp value={a.timestamp} className="font-mono text-[11px] whitespace-nowrap" /></td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        {a.status === 'NEW' && (
                          <button
                            type="button"
                            onClick={(ev) => quickAcknowledge(ev, a.id)}
                            title="Acknowledge alert"
                            className="btn btn-ghost btn-xs"
                            style={{ color: '#FBBF24' }}
                          >
                            <Check size={11} /> Ack
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={(ev) => { ev.stopPropagation(); setSelectedId(a.id); }}
                          className="btn btn-ghost btn-xs"
                          style={{ color: 'var(--brand-peach)' }}
                        >
                          <ShieldCheck size={11} /> Investigate
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div className="flex items-center justify-between px-4 py-3 text-[12px]" style={{ borderTop: '1px solid var(--border-default)', color: 'var(--text-muted)' }}>
            <span>Page {safePage} of {totalPages} ({filtered.length} alerts)</span>
            <div className="flex items-center gap-1.5">
              <button type="button" disabled={safePage <= 1} onClick={() => setFilters({ page: safePage - 1 })} className="btn btn-ghost btn-xs">
                <ChevronLeft size={13} /> Prev
              </button>
              <button type="button" disabled={safePage >= totalPages} onClick={() => setFilters({ page: safePage + 1 })} className="btn btn-ghost btn-xs">
                Next <ChevronRight size={13} />
              </button>
            </div>
          </div>
        )}
      </div>

      <AlertInvestigationDrawer
        alertId={selectedId}
        open={selectedId !== null}
        onClose={() => setSelectedId(null)}
        onUpdated={() => fetchAlerts()}
      />
    </div>
  );
}
