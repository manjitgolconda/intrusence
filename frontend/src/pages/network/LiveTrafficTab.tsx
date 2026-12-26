import { useState, useEffect, useCallback, useMemo } from 'react';
import { Pause, Play, ArrowUpRight, ArrowDownLeft, Columns3 } from 'lucide-react';
import client from '../../api/client';
import { CopyButton, EmptyState } from '../../components/shared';
import { wsHub } from '../../services/wsHub';
import { useSectionFilters, useTableState } from '../../hooks/useFilters';
import { useDebounce } from '../../hooks/useDebounce';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import DetailDrawer from '../../components/ui/DetailDrawer';
import { Timestamp } from '../../components/ui/DateTimeComponents';

interface PacketRow {
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  length: number;
  direction: string;
  flags: string;
  iface: string;
}

const COLUMNS = [
  { key: 'timestamp', label: 'Time' },
  { key: 'src_ip', label: 'Source IP' },
  { key: 'src_port', label: 'Src Port' },
  { key: 'dst_ip', label: 'Dest IP' },
  { key: 'dst_port', label: 'Dst Port' },
  { key: 'protocol', label: 'Protocol' },
  { key: 'length', label: 'Bytes' },
  { key: 'direction', label: 'Direction' },
  { key: 'flags', label: 'Flags' },
];

export default function LiveTrafficTab() {
  const { filters, setFilters, resetFilters } = useSectionFilters('liveTraffic');
  const { isColumnVisible, toggleColumn } = useTableState('live_traffic');
  const debouncedSearch = useDebounce(filters.search, 250);

  const [packets, setPackets] = useState<PacketRow[]>([]);
  const [captureState, setCaptureState] = useState('STOPPED');
  const [selectedPacket, setSelectedPacket] = useState<PacketRow | null>(null);
  const [colMenuOpen, setColMenuOpen] = useState(false);
  const [connected, setConnected] = useState(false);

  const fetchRest = useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await client.get('/traffic/live', {
        params: {
          limit: filters.limit,
          protocol: filters.protocol,
          direction: filters.direction,
          search: debouncedSearch || undefined,
        },
        signal,
      });
      setPackets(res.data.packets || []);
      setCaptureState(res.data.capture_state || 'STOPPED');
    } catch {
      // keep existing buffer on transient error
    }
  }, [filters.limit, filters.protocol, filters.direction, debouncedSearch]);

  useEffect(() => {
    const controller = new AbortController();
    fetchRest(controller.signal);
    if (filters.paused) return () => controller.abort();
    const id = window.setInterval(() => fetchRest(), 3500);
    return () => {
      controller.abort();
      window.clearInterval(id);
    };
  }, [fetchRest, filters.paused]);

  // Append incoming WebSocket packets directly so rapid frames are never dropped
  useEffect(() => {
    if (filters.paused) {
      setConnected(false);
      return;
    }
    const pktKey = (p: PacketRow) =>
      `${p.timestamp}|${p.src_ip}|${p.src_port}|${p.dst_ip}|${p.dst_port}|${p.length}|${p.flags}`;
    const unsubscribe = wsHub.subscribe<{ packets: PacketRow[] }>(
      'traffic',
      (payload) => {
        if (!payload?.packets?.length) return;
        setPackets((prev) => {
          const seen = new Set(prev.map(pktKey));
          const fresh = payload.packets.filter((p) => !seen.has(pktKey(p)));
          if (fresh.length === 0) return prev;
          return [...fresh, ...prev].slice(0, filters.limit);
        });
      },
      (isConnected) => setConnected(isConnected)
    );
    return () => unsubscribe();
  }, [filters.paused, filters.limit]);

  const filtered = useMemo(() => {
    return packets.filter((p) => {
      if (filters.protocol !== 'ALL' && p.protocol !== filters.protocol) return false;
      if (filters.direction !== 'ALL' && p.direction !== filters.direction) return false;
      if (filters.port && String(p.src_port) !== filters.port && String(p.dst_port) !== filters.port) {
        return false;
      }
      if (filters.search) {
        const s = filters.search.toLowerCase();
        return (
          p.src_ip.toLowerCase().includes(s) ||
          p.dst_ip.toLowerCase().includes(s) ||
          String(p.dst_port).includes(s) ||
          String(p.src_port).includes(s)
        );
      }
      return true;
    });
  }, [packets, filters]);

  const chips = useMemo<FilterChip[]>(() => {
    const list: FilterChip[] = [];
    if (filters.search) list.push({ key: 'search', label: `Search: ${filters.search}`, onRemove: () => setFilters({ search: '' }) });
    if (filters.port) list.push({ key: 'port', label: `Port: ${filters.port}`, onRemove: () => setFilters({ port: '' }) });
    if (filters.protocol !== 'ALL') list.push({ key: 'protocol', label: filters.protocol, onRemove: () => setFilters({ protocol: 'ALL' }) });
    if (filters.direction !== 'ALL') list.push({ key: 'direction', label: filters.direction, onRemove: () => setFilters({ direction: 'ALL' }) });
    return list;
  }, [filters, setFilters]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className={`badge ${connected ? 'badge-success' : 'badge-low'}`}>
            {connected ? 'Stream Active' : 'Polling'} · {captureState}
          </span>
          <span className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
            Privacy-preserving metadata only (no packet payloads stored)
          </span>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative">
            <button
              type="button"
              onClick={() => setColMenuOpen((o) => !o)}
              className="btn btn-ghost btn-sm"
            >
              <Columns3 size={13} /> Columns
            </button>
            {colMenuOpen && (
              <div className="absolute right-0 mt-1.5 w-44 surface-elevated p-2 z-30 space-y-1">
                {COLUMNS.map((c) => (
                  <label key={c.key} className="flex items-center gap-2 px-2 py-1 rounded hover:bg-[#301B20] text-[12px] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={isColumnVisible(c.key)}
                      onChange={() => toggleColumn(c.key)}
                    />
                    <span>{c.label}</span>
                  </label>
                ))}
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setFilters({ paused: !filters.paused })}
            className={`btn btn-sm ${filters.paused ? 'btn-coral' : 'btn-ghost'}`}
          >
            {filters.paused ? <><Play size={13} /> Resume View</> : <><Pause size={13} /> Pause View</>}
          </button>
        </div>
      </div>

      <FilterToolbar
        search={filters.search}
        onSearchChange={(val) => setFilters({ search: val })}
        searchPlaceholder="Search IP address or port…"
        chips={chips}
        onReset={resetFilters}
        onRefresh={() => fetchRest()}
        matchCount={filtered.length}
        matchLabel="packets"
        advancedContent={
          <div className="space-y-2.5">
            <div>
              <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>Specific Port</label>
              <input
                type="text"
                value={filters.port}
                onChange={(e) => setFilters({ port: e.target.value })}
                placeholder="e.g. 443"
                className="form-input form-input-sm"
              />
            </div>
          </div>
        }
      >
        <select
          aria-label="Protocol filter"
          value={filters.protocol}
          onChange={(e) => setFilters({ protocol: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[125px]"
        >
          {['ALL', 'TCP', 'UDP', 'ICMP', 'ICMPv6'].map((p) => (
            <option key={p} value={p}>{p === 'ALL' ? 'All Protocols' : p}</option>
          ))}
        </select>
        <select
          aria-label="Direction filter"
          value={filters.direction}
          onChange={(e) => setFilters({ direction: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[128px]"
        >
          {['ALL', 'inbound', 'outbound', 'internal', 'external'].map((d) => (
            <option key={d} value={d}>{d === 'ALL' ? 'All Directions' : d.charAt(0).toUpperCase() + d.slice(1)}</option>
          ))}
        </select>
        <select
          aria-label="Max displayed rows"
          value={filters.limit}
          onChange={(e) => setFilters({ limit: Number(e.target.value) })}
          className="form-input form-input-sm form-select w-auto min-w-[118px]"
        >
          {[50, 100, 250, 500].map((n) => (
            <option key={n} value={n}>Max {n} rows</option>
          ))}
        </select>
      </FilterToolbar>

      <div className="surface-card overflow-hidden">
        <div className="overflow-x-auto max-h-[62vh]">
          <table className="data-table">
            <thead>
              <tr>
                {isColumnVisible('timestamp') && <th>Captured Time</th>}
                {isColumnVisible('src_ip') && <th>Source IP</th>}
                {isColumnVisible('src_port') && <th>Src Port</th>}
                {isColumnVisible('dst_ip') && <th>Dest IP</th>}
                {isColumnVisible('dst_port') && <th>Dst Port</th>}
                {isColumnVisible('protocol') && <th>Protocol</th>}
                {isColumnVisible('length') && <th>Bytes</th>}
                {isColumnVisible('direction') && <th>Direction</th>}
                {isColumnVisible('flags') && <th>Flags</th>}
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <EmptyState message="No packet metadata matches your filters. Start Live Monitoring under Capture Setup if capture is stopped." />
              ) : (
                filtered.map((p, idx) => (
                  <tr
                    key={`${p.timestamp}-${p.src_ip}-${p.src_port}-${idx}`}
                    onClick={() => setSelectedPacket(p)}
                    className="cursor-pointer"
                  >
                    {isColumnVisible('timestamp') && (
                      <td><Timestamp value={p.timestamp} withMs className="font-mono text-[12px] whitespace-nowrap" /></td>
                    )}
                    {isColumnVisible('src_ip') && (
                      <td className="font-mono text-[12.5px]">
                        <span className="inline-flex items-center gap-1">
                          {p.src_ip}
                          <CopyButton value={p.src_ip} />
                        </span>
                      </td>
                    )}
                    {isColumnVisible('src_port') && <td className="font-mono text-[12px]" style={{ color: 'var(--text-muted)' }}>{p.src_port}</td>}
                    {isColumnVisible('dst_ip') && (
                      <td className="font-mono text-[12.5px]">
                        <span className="inline-flex items-center gap-1">
                          {p.dst_ip}
                          <CopyButton value={p.dst_ip} />
                        </span>
                      </td>
                    )}
                    {isColumnVisible('dst_port') && <td className="font-mono text-[12px]" style={{ color: 'var(--text-muted)' }}>{p.dst_port}</td>}
                    {isColumnVisible('protocol') && (
                      <td>
                        <span className={`badge ${p.protocol === 'TCP' ? 'badge-info' : p.protocol === 'UDP' ? 'badge-brand' : 'badge-low'}`}>
                          {p.protocol}
                        </span>
                      </td>
                    )}
                    {isColumnVisible('length') && <td className="font-mono tabular-nums text-[12.5px]">{p.length}</td>}
                    {isColumnVisible('direction') && (
                      <td className="text-[12px] capitalize" style={{ color: 'var(--text-secondary)' }}>
                        <span className="inline-flex items-center gap-1">
                          {p.direction === 'outbound' ? (
                            <ArrowUpRight size={13} style={{ color: 'var(--brand-coral)' }} />
                          ) : (
                            <ArrowDownLeft size={13} style={{ color: 'var(--information)' }} />
                          )}
                          {p.direction}
                        </span>
                      </td>
                    )}
                    {isColumnVisible('flags') && <td className="font-mono text-[12px]" style={{ color: 'var(--warning)' }}>{p.flags || '—'}</td>}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <DetailDrawer
        open={!!selectedPacket}
        onClose={() => setSelectedPacket(null)}
        title="Packet Metadata"
        subtitle={selectedPacket ? `${selectedPacket.src_ip}:${selectedPacket.src_port} → ${selectedPacket.dst_ip}:${selectedPacket.dst_port}` : ''}
        widthClass="max-w-md"
      >
        {selectedPacket && (
          <div className="space-y-3 text-[13px]">
            {[
              { l: 'Captured Time', v: <Timestamp value={selectedPacket.timestamp} withMs /> },
              { l: 'Interface', v: selectedPacket.iface || '—' },
              { l: 'Protocol', v: selectedPacket.protocol },
              { l: 'Direction', v: selectedPacket.direction },
              { l: 'Source Endpoint', v: `${selectedPacket.src_ip}:${selectedPacket.src_port}`, mono: true },
              { l: 'Destination Endpoint', v: `${selectedPacket.dst_ip}:${selectedPacket.dst_port}`, mono: true },
              { l: 'Packet Size', v: `${selectedPacket.length} bytes`, mono: true },
              { l: 'TCP Flags', v: selectedPacket.flags || 'None', mono: true },
            ].map((row) => (
              <div
                key={row.l}
                className="flex justify-between gap-3 py-2"
                style={{ borderBottom: '1px solid rgba(60,39,45,0.55)' }}
              >
                <span style={{ color: 'var(--text-muted)' }}>{row.l}</span>
                <span className={row.mono ? 'font-mono' : ''} style={{ color: 'var(--text-primary)' }}>
                  {row.v}
                </span>
              </div>
            ))}
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
