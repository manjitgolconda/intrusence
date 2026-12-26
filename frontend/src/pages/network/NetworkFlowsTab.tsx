import { useState, useEffect, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { GitBranch, ArrowUpDown, SearchCode } from 'lucide-react';
import client from '../../api/client';
import { DataSourceBadge, EmptyState, CopyButton } from '../../components/shared';
import { useWebSocket } from '../../hooks/useWebSocket';
import { useSectionFilters } from '../../hooks/useFilters';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { formatDuration } from '../../utils/dateTime';

export default function NetworkFlowsTab() {
  const navigate = useNavigate();
  const { filters, setFilters, resetFilters } = useSectionFilters('networkFlows');
  const { setFilters: setInvFilters } = useSectionFilters('flowInvestigation');

  const [activeFlows, setActiveFlows] = useState<any[]>([]);
  const [counts, setCounts] = useState({ active_count: 0, completed_total: 0, evicted_total: 0 });
  const [history, setHistory] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);

  const { data: wsFlows } = useWebSocket<{ active: any[]; active_count: number }>('flows', filters.tab === 'active');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [aRes, hRes] = await Promise.all([
        client.get('/flows/active'),
        client.get('/flows/history', { params: { page: filters.page, page_size: filters.pageSize, data_source: filters.dataSource } }),
      ]);
      setActiveFlows(aRes.data.flows || []);
      setCounts({
        active_count: aRes.data.active_count || 0,
        completed_total: aRes.data.completed_total || 0,
        evicted_total: aRes.data.evicted_total || 0,
      });
      setHistory(hRes.data.items || []);
    } catch {
      // preserve previous view
    } finally {
      setLoading(false);
    }
  }, [filters.page, filters.pageSize, filters.dataSource]);

  useEffect(() => {
    load();
    const id = window.setInterval(load, 5000);
    return () => window.clearInterval(id);
  }, [load]);

  useEffect(() => {
    if (wsFlows?.active) {
      setActiveFlows(wsFlows.active);
      setCounts((c) => ({ ...c, active_count: wsFlows.active_count }));
    }
  }, [wsFlows]);

  const displayed = useMemo(() => {
    const raw = filters.tab === 'active' ? activeFlows : history;
    const minDur = parseFloat(filters.minDuration);
    const out = raw.filter((f) => {
      const src = f.src_ip || f.source_ip || '';
      const dst = f.dst_ip || f.destination_ip || '';
      if (filters.protocol !== 'ALL' && f.protocol !== filters.protocol) return false;
      if (filters.sourceIp && !src.includes(filters.sourceIp)) return false;
      if (filters.destinationIp && !dst.includes(filters.destinationIp)) return false;
      if (!Number.isNaN(minDur) && Number(f.duration_s || 0) < minDur) return false;
      return true;
    });
    const dir = filters.sortDir === 'asc' ? 1 : -1;
    out.sort((a, b) => {
      const av = Number(a[filters.sortBy] ?? 0);
      const bv = Number(b[filters.sortBy] ?? 0);
      return (av - bv) * dir;
    });
    return out;
  }, [filters, activeFlows, history]);

  const toggleSort = (col: string) => {
    if (filters.sortBy === col) {
      setFilters({ sortDir: filters.sortDir === 'asc' ? 'desc' : 'asc' });
    } else {
      setFilters({ sortBy: col, sortDir: 'desc' });
    }
  };

  const investigateFlow = (flowId: string) => {
    setInvFilters({ selectedFlowId: flowId });
    navigate('/network-monitor/investigation');
  };

  const chips = useMemo<FilterChip[]>(() => {
    const list: FilterChip[] = [];
    if (filters.sourceIp) list.push({ key: 'src', label: `Src: ${filters.sourceIp}`, onRemove: () => setFilters({ sourceIp: '' }) });
    if (filters.destinationIp) list.push({ key: 'dst', label: `Dst: ${filters.destinationIp}`, onRemove: () => setFilters({ destinationIp: '' }) });
    if (filters.protocol !== 'ALL') list.push({ key: 'proto', label: filters.protocol, onRemove: () => setFilters({ protocol: 'ALL' }) });
    if (filters.minDuration) list.push({ key: 'dur', label: `Duration ≥ ${filters.minDuration}s`, onRemove: () => setFilters({ minDuration: '' }) });
    if (filters.dataSource !== 'all') list.push({ key: 'ds', label: `Source: ${filters.dataSource.toUpperCase()}`, onRemove: () => setFilters({ dataSource: 'all' }) });
    return list;
  }, [filters, setFilters]);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        {[
          { label: 'Active Flows', value: counts.active_count },
          { label: 'Completed (Session)', value: counts.completed_total },
          { label: 'Table Evictions', value: counts.evicted_total },
        ].map((c) => (
          <div key={c.label} className="surface-card p-4 flex items-center gap-3">
            <GitBranch size={18} style={{ color: 'var(--brand-coral)' }} />
            <div>
              <div className="text-[22px] font-bold font-mono tabular-nums" style={{ color: 'var(--text-primary)' }}>{c.value}</div>
              <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>{c.label}</div>
            </div>
          </div>
        ))}
      </div>

      {/* Segmented Active / Completed Toggle */}
      <div className="inline-flex p-1 rounded-xl" style={{ background: 'var(--bg-card)', border: '1px solid var(--border-default)' }}>
        {[
          { id: 'active' as const, label: `Active Flows (${counts.active_count})` },
          { id: 'history' as const, label: `Completed Flows (${history.length})` },
        ].map((seg) => (
          <button
            key={seg.id}
            type="button"
            onClick={() => setFilters({ tab: seg.id })}
            className="px-3.5 py-1.5 rounded-lg text-[12.5px] font-medium transition-colors"
            style={
              filters.tab === seg.id
                ? { background: 'var(--brand-burgundy)', color: 'var(--brand-blush)', border: '1px solid var(--brand-wine)' }
                : { color: 'var(--text-muted)', border: '1px solid transparent' }
            }
          >
            {seg.label}
          </button>
        ))}
      </div>

      <FilterToolbar
        search={filters.sourceIp}
        onSearchChange={(val) => setFilters({ sourceIp: val, page: 1 })}
        searchPlaceholder="Filter by source IP…"
        chips={chips}
        onReset={resetFilters}
        onRefresh={load}
        loading={loading}
        matchCount={displayed.length}
        matchLabel="flows"
        advancedContent={
          <div className="space-y-2.5">
            <div>
              <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>Destination IP</label>
              <input
                value={filters.destinationIp}
                onChange={(e) => setFilters({ destinationIp: e.target.value })}
                placeholder="e.g. 10.0.0.5"
                className="form-input form-input-sm"
              />
            </div>
            <div>
              <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>Minimum Duration (s)</label>
              <input
                type="number"
                min="0"
                step="0.1"
                value={filters.minDuration}
                onChange={(e) => setFilters({ minDuration: e.target.value })}
                placeholder="0.5"
                className="form-input form-input-sm"
              />
            </div>
          </div>
        }
      >
        <select
          aria-label="Flow protocol filter"
          value={filters.protocol}
          onChange={(e) => setFilters({ protocol: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[125px]"
        >
          {['ALL', 'TCP', 'UDP', 'ICMP', 'ICMPv6'].map((p) => (
            <option key={p} value={p}>{p === 'ALL' ? 'All Protocols' : p}</option>
          ))}
        </select>
        {filters.tab === 'history' && (
          <select
            aria-label="Flow data source filter"
            value={filters.dataSource}
            onChange={(e) => setFilters({ dataSource: e.target.value, page: 1 })}
            className="form-input form-input-sm form-select w-auto min-w-[130px]"
          >
            <option value="all">All Data Sources</option>
            <option value="live">Live Capture</option>
            <option value="pcap">PCAP File</option>
            <option value="demo">Demonstration</option>
          </select>
        )}
      </FilterToolbar>

      <div className="surface-card overflow-hidden">
        <div className="overflow-x-auto max-h-[60vh]">
          <table className="data-table">
            <thead>
              <tr>
                <th>Flow ID</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Protocol</th>
                <th>
                  <button type="button" onClick={() => toggleSort('duration_s')} className="inline-flex items-center gap-1 hover:text-[#FFF4F1]">
                    Duration (s) <ArrowUpDown size={11} />
                  </button>
                </th>
                <th>
                  <button type="button" onClick={() => toggleSort('fwd_packets')} className="inline-flex items-center gap-1 hover:text-[#FFF4F1]">
                    Fwd / Bwd Pkts <ArrowUpDown size={11} />
                  </button>
                </th>
                <th>
                  <button type="button" onClick={() => toggleSort('fwd_bytes')} className="inline-flex items-center gap-1 hover:text-[#FFF4F1]">
                    Fwd / Bwd Bytes <ArrowUpDown size={11} />
                  </button>
                </th>
                <th>State</th>
                {filters.tab === 'history' && <th>Ended</th>}
                {filters.tab === 'history' && <th>Source</th>}
                {filters.tab === 'history' && <th className="text-right">Action</th>}
              </tr>
            </thead>
            <tbody>
              {displayed.length === 0 ? (
                <EmptyState message={filters.tab === 'active' ? 'No active flows match the current filters.' : 'No completed flows match the current filters.'} />
              ) : (
                displayed.map((f: any) => {
                  const srcIp = f.src_ip || f.source_ip;
                  const dstIp = f.dst_ip || f.destination_ip;
                  return (
                    <tr key={`${f.flow_id}-${f.id || ''}`}>
                      <td className="font-mono text-[12px]" style={{ color: 'var(--text-muted)' }}>{f.flow_id}</td>
                      <td className="font-mono text-[12px]">
                        <span className="inline-flex items-center gap-1">
                          {srcIp}:{f.src_port ?? f.source_port}
                          <CopyButton value={srcIp} />
                        </span>
                      </td>
                      <td className="font-mono text-[12px]">{dstIp}:{f.dst_port ?? f.destination_port}</td>
                      <td><span className="badge badge-info">{f.protocol}</span></td>
                      <td className="font-mono text-[12px] tabular-nums">{formatDuration(Number(f.duration_s || 0))}</td>
                      <td className="font-mono text-[12px] tabular-nums">{f.fwd_packets} / {f.bwd_packets}</td>
                      <td className="font-mono text-[12px] tabular-nums">{f.fwd_bytes} / {f.bwd_bytes}</td>
                      <td className="text-[12px]" style={{ color: 'var(--warning)' }}>{f.state || '—'}</td>
                      {filters.tab === 'history' && <td><Timestamp value={f.ended_at} withMs className="font-mono text-[11.5px] whitespace-nowrap" /></td>}
                      {filters.tab === 'history' && <td><DataSourceBadge source={f.data_source} /></td>}
                      {filters.tab === 'history' && (
                        <td className="text-right">
                          <button
                            type="button"
                            onClick={() => investigateFlow(f.flow_id)}
                            className="btn btn-ghost btn-xs"
                            style={{ color: 'var(--brand-peach)' }}
                          >
                            <SearchCode size={12} /> Investigate
                          </button>
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
