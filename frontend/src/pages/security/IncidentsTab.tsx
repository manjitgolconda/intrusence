import { useState, useEffect, useCallback, useMemo } from 'react';
import { Download, Eye, ChevronLeft, ChevronRight, ArrowUpDown } from 'lucide-react';
import client from '../../api/client';
import {
  SeverityBadge, DataSourceBadge, RiskScore, StatusBadge,
  EmptyState, Spinner
} from '../../components/shared';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import { useSectionFilters } from '../../hooks/useFilters';
import { useDebounce } from '../../hooks/useDebounce';
import { matchesRiskLevel } from '../../utils/terminology';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { compareTimestamps } from '../../utils/dateTime';
import { useToast } from '../../components/ui/ToastContext';
import SecurityInvestigationDrawer from './SecurityInvestigationDrawer';

const INC_STATUSES = ['ALL', 'NEW', 'ACKNOWLEDGED', 'UNDER_INVESTIGATION', 'RESOLVED', 'FALSE_POSITIVE'];

export default function IncidentsTab() {
  const { notify } = useToast();
  const { filters, setFilters, resetFilters } = useSectionFilters('incidents');
  const debouncedSearch = useDebounce(filters.search, 200);

  const [incidents, setIncidents] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<any | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const params: any = { status: filters.status };
      if (filters.severity !== 'ALL') params.severity = filters.severity;
      if (filters.dataSource !== 'all') params.data_source = filters.dataSource;
      const res = await client.get('/incidents', { params, signal });
      setIncidents(res.data || []);
      setError(null);
    } catch (err: any) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      setError(err.response?.data?.detail || 'Failed to load incidents.');
    } finally {
      setLoading(false);
    }
  }, [filters.status, filters.severity, filters.dataSource]);

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const exportFeedback = async (fmt: 'csv' | 'json') => {
    try {
      const r = await client.get(`/feedback/export?format=${fmt}`, { responseType: 'blob' });
      const url = URL.createObjectURL(r.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `intrusence_analyst_feedback.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
      notify(`Exported analyst feedback (${fmt.toUpperCase()})`, 'success');
    } catch {
      notify('Failed to export analyst feedback.', 'error');
    }
  };

  const filtered = useMemo(() => {
    const q = debouncedSearch.trim().toLowerCase();
    const out = incidents.filter((inc) => {
      if (!matchesRiskLevel(inc.highest_risk_score, filters.riskLevel)) return false;
      if (!q) return true;
      return (
        String(inc.title || '').toLowerCase().includes(q) ||
        String(inc.primary_source_ip || '').toLowerCase().includes(q) ||
        String(inc.target_ip || '').toLowerCase().includes(q) ||
        String(inc.id).includes(q)
      );
    });
    const dir = filters.sortDir === 'asc' ? 1 : -1;
    out.sort((a, b) => {
      if (filters.sortBy === 'highest_risk_score') {
        return (Number(a.highest_risk_score || 0) - Number(b.highest_risk_score || 0)) * dir;
      }
      if (filters.sortBy === 'event_count') {
        return (Number(a.event_count || 0) - Number(b.event_count || 0)) * dir;
      }
      return compareTimestamps(a.last_seen, b.last_seen) * dir;
    });
    return out;
  }, [incidents, debouncedSearch, filters.riskLevel, filters.sortBy, filters.sortDir]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / filters.pageSize));
  const safePage = Math.min(filters.page, totalPages);
  const paged = filtered.slice((safePage - 1) * filters.pageSize, safePage * filters.pageSize);

  const toggleSort = (col: string) => {
    if (filters.sortBy === col) {
      setFilters({ sortDir: filters.sortDir === 'asc' ? 'desc' : 'asc' });
    } else {
      setFilters({ sortBy: col, sortDir: 'desc' });
    }
  };

  const chips = useMemo<FilterChip[]>(() => {
    const list: FilterChip[] = [];
    if (filters.status !== 'ALL') list.push({ key: 'st', label: filters.status.replace(/_/g, ' '), onRemove: () => setFilters({ status: 'ALL', page: 1 }) });
    if (filters.severity !== 'ALL') list.push({ key: 'sev', label: filters.severity, onRemove: () => setFilters({ severity: 'ALL', page: 1 }) });
    if (filters.riskLevel !== 'ALL') list.push({ key: 'risk', label: `Risk: ${filters.riskLevel}`, onRemove: () => setFilters({ riskLevel: 'ALL', page: 1 }) });
    if (filters.dataSource !== 'all') list.push({ key: 'ds', label: filters.dataSource.toUpperCase(), onRemove: () => setFilters({ dataSource: 'all', page: 1 }) });
    if (filters.search) list.push({ key: 'q', label: `Search: ${filters.search}`, onRemove: () => setFilters({ search: '', page: 1 }) });
    return list;
  }, [filters, setFilters]);

  return (
    <div className="space-y-4">
      {error && (
        <div className="p-3.5 rounded-xl text-[13px]" style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}>
          {error}
        </div>
      )}

      <FilterToolbar
        search={filters.search}
        onSearchChange={(val) => setFilters({ search: val, page: 1 })}
        searchPlaceholder="Search incident title, ID, or IP…"
        chips={chips}
        onReset={resetFilters}
        onRefresh={() => load()}
        loading={loading}
        matchCount={filtered.length}
        matchLabel="incidents"
        extraActions={
          <button type="button" onClick={() => exportFeedback('csv')} className="btn btn-ghost btn-sm">
            <Download size={13} /> Export Feedback
          </button>
        }
      >
        <select aria-label="Incident status" value={filters.status} onChange={(e) => setFilters({ status: e.target.value, page: 1 })} className="form-input form-input-sm form-select w-auto min-w-[145px]">
          {INC_STATUSES.map((s) => (
            <option key={s} value={s}>{s === 'ALL' ? 'All Statuses' : s.replace(/_/g, ' ')}</option>
          ))}
        </select>
        <select aria-label="Incident severity" value={filters.severity} onChange={(e) => setFilters({ severity: e.target.value, page: 1 })} className="form-input form-input-sm form-select w-auto min-w-[125px]">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => (
            <option key={s} value={s}>{s === 'ALL' ? 'All Severities' : s}</option>
          ))}
        </select>
        <select aria-label="Incident risk level" value={filters.riskLevel} onChange={(e) => setFilters({ riskLevel: e.target.value, page: 1 })} className="form-input form-input-sm form-select w-auto min-w-[115px]">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((r) => (
            <option key={r} value={r}>{r === 'ALL' ? 'Any Risk' : r}</option>
          ))}
        </select>
        <select aria-label="Incident source" value={filters.dataSource} onChange={(e) => setFilters({ dataSource: e.target.value, page: 1 })} className="form-input form-input-sm form-select w-auto min-w-[125px]">
          <option value="all">All Data Sources</option>
          <option value="live">Live Capture</option>
          <option value="pcap">PCAP File</option>
          <option value="demo">Demonstration</option>
        </select>
      </FilterToolbar>

      <div className="surface-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Incident</th>
                <th>Source IP</th>
                <th>Target IP</th>
                <th>
                  <button type="button" onClick={() => toggleSort('event_count')} className="inline-flex items-center gap-1 hover:text-[#FFF4F1]">
                    Events <ArrowUpDown size={11} />
                  </button>
                </th>
                <th>
                  <button type="button" onClick={() => toggleSort('highest_risk_score')} className="inline-flex items-center gap-1 hover:text-[#FFF4F1]">
                    Risk <ArrowUpDown size={11} />
                  </button>
                </th>
                <th>Source</th>
                <th>Status</th>
                <th>
                  <button type="button" onClick={() => toggleSort('last_seen')} className="inline-flex items-center gap-1 hover:text-[#FFF4F1]">
                    Last Seen <ArrowUpDown size={11} />
                  </button>
                </th>
                <th className="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {loading && incidents.length === 0 ? (
                <tr><td colSpan={10} className="text-center py-12"><Spinner size={22} className="mx-auto" /></td></tr>
              ) : paged.length === 0 ? (
                <EmptyState message="No correlated incidents match the current filters." />
              ) : (
                paged.map((inc) => (
                  <tr key={inc.id} onClick={() => setSelected(inc)} className="cursor-pointer">
                    <td><SeverityBadge severity={inc.severity} /></td>
                    <td className="font-medium max-w-[210px] truncate">#{inc.id} · {inc.title}</td>
                    <td className="font-mono text-[12px]">{inc.primary_source_ip || '—'}</td>
                    <td className="font-mono text-[12px]" style={{ color: 'var(--text-secondary)' }}>{inc.target_ip || '—'}</td>
                    <td className="font-mono text-[12px]">×{inc.event_count}</td>
                    <td><RiskScore score={inc.highest_risk_score} /></td>
                    <td><DataSourceBadge source={inc.data_source} /></td>
                    <td><StatusBadge status={inc.status} /></td>
                    <td><Timestamp value={inc.last_seen} className="font-mono text-[11.5px] whitespace-nowrap" /></td>
                    <td className="text-right">
                      <button type="button" onClick={(ev) => { ev.stopPropagation(); setSelected(inc); }} className="btn btn-ghost btn-xs" style={{ color: 'var(--brand-peach)' }}>
                        <Eye size={12} /> Open
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div className="flex items-center justify-between px-4 py-3 text-[12px]" style={{ borderTop: '1px solid var(--border-default)', color: 'var(--text-muted)' }}>
            <span>Page {safePage} of {totalPages} ({filtered.length} incidents)</span>
            <div className="flex items-center gap-1.5">
              <button type="button" disabled={safePage <= 1} onClick={() => setFilters({ page: safePage - 1 })} className="btn btn-ghost btn-xs"><ChevronLeft size={13} /> Prev</button>
              <button type="button" disabled={safePage >= totalPages} onClick={() => setFilters({ page: safePage + 1 })} className="btn btn-ghost btn-xs">Next <ChevronRight size={13} /></button>
            </div>
          </div>
        )}
      </div>

      <SecurityInvestigationDrawer
        open={!!selected}
        kind="incident"
        record={selected}
        onClose={() => setSelected(null)}
        onIncidentUpdated={() => load()}
      />
    </div>
  );
}
