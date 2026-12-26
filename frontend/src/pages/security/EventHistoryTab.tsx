import { useState, useEffect, useCallback, useMemo } from 'react';
import { ChevronLeft, ChevronRight, AlertCircle, Eye } from 'lucide-react';
import client from '../../api/client';
import {
  SeverityBadge, DataSourceBadge, RiskScore, Spinner, EmptyState, CopyButton
} from '../../components/shared';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import { useSectionFilters, useTimePreferences } from '../../hooks/useFilters';
import { useDebounce } from '../../hooks/useDebounce';
import { TIME_RANGE_OPTIONS } from '../../utils/terminology';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { getDisplayTimezone } from '../../utils/dateTime';
import type { TimeRangeFilter } from '../../store/useAppStore';
import SecurityInvestigationDrawer from './SecurityInvestigationDrawer';

const ALL_ATTACK_TYPES = [
  'All Types', 'BENIGN', 'DDoS', 'DoS Hulk', 'DoS GoldenEye', 'DoS Slowloris',
  'DoS SlowHTTPTest', 'FTP-Patator', 'SSH-Patator', 'PortScan', 'Bot',
  'Heartbleed', 'Infiltration', 'Web Attack-Brute Force', 'Web Attack-XSS',
  'Web Attack-SQL Injection', 'Unclassified Anomaly',
];

export default function EventHistoryTab() {
  const { filters, setFilters, resetFilters } = useSectionFilters('eventHistory');
  const { timePrefs } = useTimePreferences();
  const debouncedSrc = useDebounce(filters.sourceIp, 250);
  const debouncedDst = useDebounce(filters.destinationIp, 250);

  const [data, setData] = useState<{ items: any[]; total: number; page: number; pages: number } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<any | null>(null);

  const fetchEvents = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const tz = getDisplayTimezone(timePrefs.timezone);
      const params: Record<string, any> = {
        page: filters.page,
        page_size: filters.pageSize,
        tz,
      };
      if (filters.severity !== 'ALL') params.severity = filters.severity;
      if (filters.attackType !== 'All Types') params.attack_type = filters.attackType;
      if (filters.dataSource !== 'all') params.data_source = filters.dataSource;
      if (filters.protocol !== 'ALL') params.protocol = filters.protocol;
      if (filters.prediction !== 'ALL') params.prediction = filters.prediction;
      if (debouncedSrc.trim()) params.source_ip = debouncedSrc.trim();
      if (debouncedDst.trim()) params.destination_ip = debouncedDst.trim();
      if (filters.timeRange === 'custom' && filters.customStartDate) {
        params.start_date = filters.customStartDate;
        if (filters.customEndDate) params.end_date = filters.customEndDate;
      } else if (filters.timeRange !== 'all' && filters.timeRange !== 'custom') {
        params.time_range = filters.timeRange;
      }

      const res = await client.get('/events', { params, signal });
      setData(res.data);
      setError(null);
    } catch (err: any) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      const msg =
        err.response?.data?.detail?.error?.message ||
        err.response?.data?.detail ||
        'Unable to load event history from backend API.';
      setError(typeof msg === 'string' ? msg : 'Unable to load event history.');
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [
    filters.page,
    filters.pageSize,
    filters.severity,
    filters.attackType,
    filters.dataSource,
    filters.protocol,
    filters.prediction,
    filters.timeRange,
    filters.customStartDate,
    filters.customEndDate,
    timePrefs.timezone,
    debouncedSrc,
    debouncedDst,
  ]);

  useEffect(() => {
    const controller = new AbortController();
    fetchEvents(controller.signal);
    return () => controller.abort();
  }, [fetchEvents]);

  const chips = useMemo<FilterChip[]>(() => {
    const list: FilterChip[] = [];
    if (filters.sourceIp) list.push({ key: 'src', label: `Src: ${filters.sourceIp}`, onRemove: () => setFilters({ sourceIp: '', page: 1 }) });
    if (filters.destinationIp) list.push({ key: 'dst', label: `Dst: ${filters.destinationIp}`, onRemove: () => setFilters({ destinationIp: '', page: 1 }) });
    if (filters.prediction !== 'ALL') list.push({ key: 'pred', label: filters.prediction, onRemove: () => setFilters({ prediction: 'ALL', page: 1 }) });
    if (filters.attackType !== 'All Types') list.push({ key: 'atk', label: filters.attackType, onRemove: () => setFilters({ attackType: 'All Types', page: 1 }) });
    if (filters.protocol !== 'ALL') list.push({ key: 'proto', label: filters.protocol, onRemove: () => setFilters({ protocol: 'ALL', page: 1 }) });
    if (filters.severity !== 'ALL') list.push({ key: 'sev', label: filters.severity, onRemove: () => setFilters({ severity: 'ALL', page: 1 }) });
    if (filters.dataSource !== 'all') list.push({ key: 'ds', label: filters.dataSource.toUpperCase(), onRemove: () => setFilters({ dataSource: 'all', page: 1 }) });
    if (filters.timeRange === 'custom' && filters.customStartDate) {
      list.push({
        key: 'tr',
        label: `${filters.customStartDate}${filters.customEndDate ? ` → ${filters.customEndDate}` : ''}`,
        onRemove: () => setFilters({ timeRange: 'all', customStartDate: '', customEndDate: '', page: 1 }),
      });
    } else if (filters.timeRange !== 'all') {
      list.push({ key: 'tr', label: TIME_RANGE_OPTIONS.find((o) => o.value === filters.timeRange)?.label || filters.timeRange, onRemove: () => setFilters({ timeRange: 'all', page: 1 }) });
    }
    return list;
  }, [filters, setFilters]);

  return (
    <div className="space-y-4">
      {error && (
        <div
          className="flex items-center justify-between gap-3 px-4 py-3 rounded-xl text-[13px]"
          style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}
        >
          <div className="flex items-center gap-2"><AlertCircle size={15} /><span>{error}</span></div>
          <button type="button" onClick={() => fetchEvents()} className="btn btn-ghost btn-sm">Retry</button>
        </div>
      )}

      <FilterToolbar
        search={filters.sourceIp}
        onSearchChange={(val) => setFilters({ sourceIp: val, page: 1 })}
        searchPlaceholder="Search source IP…"
        chips={chips}
        onReset={resetFilters}
        onRefresh={() => fetchEvents()}
        loading={loading}
        matchCount={data?.total ?? 0}
        matchLabel="events"
        advancedContent={
          <div className="space-y-2.5">
            <div>
              <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>Destination IP</label>
              <input
                value={filters.destinationIp}
                onChange={(e) => setFilters({ destinationIp: e.target.value, page: 1 })}
                placeholder="e.g. 192.168.1.10"
                className="form-input form-input-sm"
              />
            </div>
            <div>
              <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>Attack Type</label>
              <select
                value={filters.attackType}
                onChange={(e) => setFilters({ attackType: e.target.value, page: 1 })}
                className="form-input form-input-sm form-select"
              >
                {ALL_ATTACK_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
            <div>
              <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>Rows per page</label>
              <select
                value={filters.pageSize}
                onChange={(e) => setFilters({ pageSize: Number(e.target.value), page: 1 })}
                className="form-input form-input-sm form-select"
              >
                {[10, 15, 25, 50].map((n) => <option key={n} value={n}>{n} rows</option>)}
              </select>
            </div>
          </div>
        }
      >
        <select aria-label="Prediction filter" value={filters.prediction} onChange={(e) => setFilters({ prediction: e.target.value, page: 1 })} className="form-input form-input-sm form-select w-auto min-w-[125px]">
          <option value="ALL">All Outcomes</option>
          <option value="MALICIOUS">Malicious</option>
          <option value="ANOMALY">Anomaly</option>
          <option value="BENIGN">Benign</option>
          <option value="UNAVAILABLE">Unavailable</option>
        </select>
        <select aria-label="Protocol filter" value={filters.protocol} onChange={(e) => setFilters({ protocol: e.target.value, page: 1 })} className="form-input form-input-sm form-select w-auto min-w-[115px]">
          {['ALL', 'TCP', 'UDP', 'ICMP'].map((p) => <option key={p} value={p}>{p === 'ALL' ? 'All Protocols' : p}</option>)}
        </select>
        <select aria-label="Severity filter" value={filters.severity} onChange={(e) => setFilters({ severity: e.target.value, page: 1 })} className="form-input form-input-sm form-select w-auto min-w-[120px]">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => <option key={s} value={s}>{s === 'ALL' ? 'All Severities' : s}</option>)}
        </select>
        <select aria-label="Data source filter" value={filters.dataSource} onChange={(e) => setFilters({ dataSource: e.target.value, page: 1 })} className="form-input form-input-sm form-select w-auto min-w-[120px]">
          <option value="all">All Sources</option>
          <option value="live">Live</option>
          <option value="pcap">PCAP</option>
          <option value="demo">Demo</option>
          <option value="dataset">Dataset</option>
        </select>
        <select aria-label="Time range filter" value={filters.timeRange} onChange={(e) => setFilters({ timeRange: e.target.value as TimeRangeFilter, page: 1 })} className="form-input form-input-sm form-select w-auto min-w-[125px]">
          {TIME_RANGE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          <option value="custom">Custom Range…</option>
        </select>
        {filters.timeRange === 'custom' && (
          <div className="flex items-center gap-1.5">
            <input
              type="date"
              aria-label="Start date"
              value={filters.customStartDate}
              onChange={(e) => setFilters({ customStartDate: e.target.value, page: 1 })}
              className="form-input form-input-sm w-auto"
            />
            <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>to</span>
            <input
              type="date"
              aria-label="End date"
              value={filters.customEndDate}
              onChange={(e) => setFilters({ customEndDate: e.target.value, page: 1 })}
              className="form-input form-input-sm w-auto"
            />
          </div>
        )}
      </FilterToolbar>

      <div className="surface-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Event / Prediction</th>
                <th>Source IP</th>
                <th>Destination IP</th>
                <th>Proto</th>
                <th>Risk</th>
                <th>Data Source</th>
                <th>Timestamp</th>
                <th className="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {loading && !data ? (
                <tr><td colSpan={9} className="text-center py-12"><Spinner size={22} className="mx-auto" /></td></tr>
              ) : !data || data.items.length === 0 ? (
                <EmptyState message={error ? 'Unable to load events.' : 'No events match your filters.'} />
              ) : (
                data.items.map((e) => (
                  <tr key={e.id} onClick={() => setSelected(e)} className="cursor-pointer">
                    <td><SeverityBadge severity={e.severity} /></td>
                    <td>
                      <div className="flex items-center gap-2">
                        <span
                          className={`badge ${
                            e.prediction === 'MALICIOUS'
                              ? 'badge-critical'
                              : e.prediction === 'ANOMALY'
                              ? 'badge-medium'
                              : 'badge-low'
                          }`}
                        >
                          {e.prediction}
                        </span>
                        <span className="text-[12.5px] truncate max-w-[150px]">{e.attack_type || '—'}</span>
                      </div>
                    </td>
                    <td className="font-mono text-[12px]">
                      <span className="inline-flex items-center gap-1">{e.source_ip}<CopyButton value={e.source_ip} /></span>
                    </td>
                    <td className="font-mono text-[12px]" style={{ color: 'var(--text-secondary)' }}>{e.destination_ip}</td>
                    <td className="font-mono text-[12px]">{e.protocol}</td>
                    <td><RiskScore score={e.risk_score} /></td>
                    <td><DataSourceBadge source={e.data_source} /></td>
                    <td><Timestamp value={e.timestamp} className="font-mono text-[11.5px] whitespace-nowrap" /></td>
                    <td className="text-right">
                      <button type="button" onClick={(ev) => { ev.stopPropagation(); setSelected(e); }} className="btn btn-ghost btn-xs" style={{ color: 'var(--brand-peach)' }}>
                        <Eye size={12} /> View
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {data && data.pages > 1 && (
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[12px]" style={{ borderTop: '1px solid var(--border-default)', color: 'var(--text-muted)' }}>
            <span>
              Showing {(data.page - 1) * filters.pageSize + 1}–{Math.min(data.page * filters.pageSize, data.total)} of {data.total.toLocaleString()}
            </span>
            <div className="flex items-center gap-1.5">
              <button type="button" onClick={() => setFilters({ page: Math.max(1, filters.page - 1) })} disabled={filters.page <= 1} className="btn btn-ghost btn-xs">
                <ChevronLeft size={13} /> Prev
              </button>
              <span className="px-2 font-mono">{data.page} / {data.pages}</span>
              <button type="button" onClick={() => setFilters({ page: Math.min(data.pages, filters.page + 1) })} disabled={filters.page >= data.pages} className="btn btn-ghost btn-xs">
                Next <ChevronRight size={13} />
              </button>
            </div>
          </div>
        )}
      </div>

      <SecurityInvestigationDrawer
        open={!!selected}
        kind="event"
        record={selected}
        onClose={() => setSelected(null)}
      />
    </div>
  );
}
