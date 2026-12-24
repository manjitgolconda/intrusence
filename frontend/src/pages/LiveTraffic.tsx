import { useState, useEffect, useCallback } from 'react';
import { Radio, Pause, Play, RefreshCw, Search } from 'lucide-react';
import client from '../api/client';
import { PageHeader, EmptyState } from '../components/shared';
import { useWebSocket } from '../hooks/useWebSocket';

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

export default function LiveTrafficPage() {
  const [packets, setPackets] = useState<PacketRow[]>([]);
  const [captureState, setCaptureState] = useState('STOPPED');
  const [paused, setPaused] = useState(false);
  const [protocol, setProtocol] = useState('ALL');
  const [direction, setDirection] = useState('ALL');
  const [search, setSearch] = useState('');
  const [limit, setLimit] = useState(100);

  const { data: wsData, connected } = useWebSocket<{ packets: PacketRow[] }>('traffic', !paused);

  const fetchRest = useCallback(async () => {
    try {
      const res = await client.get('/traffic/live', { params: { limit, protocol, direction, search: search || undefined } });
      setPackets(res.data.packets || []);
      setCaptureState(res.data.capture_state || 'STOPPED');
    } catch {
      // keep existing
    }
  }, [limit, protocol, direction, search]);

  useEffect(() => {
    fetchRest();
    if (paused) return;
    const id = setInterval(fetchRest, 3000);
    return () => clearInterval(id);
  }, [fetchRest, paused]);

  useEffect(() => {
    if (!paused && wsData?.packets?.length) {
      const pktKey = (p: PacketRow) =>
        `${p.timestamp}|${p.src_ip}|${p.src_port}|${p.dst_ip}|${p.dst_port}|${p.length}|${p.flags}`;
      setPackets(prev => {
        const seen = new Set(prev.map(pktKey));
        const fresh = wsData.packets.filter(p => !seen.has(pktKey(p)));
        if (fresh.length === 0) return prev;
        return [...fresh, ...prev].slice(0, limit);
      });
    }
  }, [wsData, paused, limit]);

  const filtered = packets.filter(p => {
    if (protocol !== 'ALL' && p.protocol !== protocol) return false;
    if (direction !== 'ALL' && p.direction !== direction) return false;
    if (search) {
      const s = search.toLowerCase();
      return p.src_ip.toLowerCase().includes(s) || p.dst_ip.toLowerCase().includes(s) || String(p.dst_port).includes(s);
    }
    return true;
  });

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Live Traffic Monitor" subtitle="Bounded privacy-preserving packet metadata stream (no payloads stored)">
        <span className={`badge ${connected ? 'badge-live' : 'badge-low'}`}>
          {connected ? 'WS LIVE' : 'REST POLL'} · {captureState}
        </span>
        <button onClick={() => setPaused(p => !p)} className="btn btn-ghost btn-sm">
          {paused ? <><Play size={13} /> Resume View</> : <><Pause size={13} /> Pause View</>}
        </button>
        <button onClick={fetchRest} className="btn btn-ghost btn-sm"><RefreshCw size={13} /></button>
      </PageHeader>

      <div className="glass-panel p-4 mb-5 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[200px]">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#888888]" />
          <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Filter IP or port..." className="form-input pl-9 py-2 text-sm" />
        </div>
        <select value={protocol} onChange={e => setProtocol(e.target.value)} className="form-input form-select py-2 text-sm w-auto">
          {['ALL', 'TCP', 'UDP', 'ICMP', 'ICMPv6'].map(p => <option key={p} value={p}>{p === 'ALL' ? 'All Protocols' : p}</option>)}
        </select>
        <select value={direction} onChange={e => setDirection(e.target.value)} className="form-input form-select py-2 text-sm w-auto">
          {['ALL', 'inbound', 'outbound', 'internal', 'external'].map(d => <option key={d} value={d}>{d === 'ALL' ? 'All Directions' : d}</option>)}
        </select>
        <select value={limit} onChange={e => setLimit(Number(e.target.value))} className="form-input form-select py-2 text-sm w-auto">
          {[50, 100, 250, 500].map(n => <option key={n} value={n}>Max {n} rows</option>)}
        </select>
      </div>

      <div className="glass-panel overflow-hidden">
        <div className="px-5 py-3 border-b border-[#262626] flex items-center justify-between text-xs text-[#888888]">
          <span className="flex items-center gap-2"><Radio size={12} className="text-[#FF3131]" /> Showing {filtered.length} metadata records</span>
          <span>Start Live Monitoring on Network Interfaces if empty</span>
        </div>
        <div className="overflow-x-auto max-h-[65vh]">
          <table className="data-table">
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>Source IP</th>
                <th>Src Port</th>
                <th>Destination IP</th>
                <th>Dst Port</th>
                <th>Protocol</th>
                <th>Bytes</th>
                <th>Direction</th>
                <th>Flags</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? <EmptyState message="No live packets captured yet. Start live monitoring on Network Interfaces." /> : filtered.map((p, idx) => (
                <tr key={`${p.timestamp}-${idx}`}>
                  <td className="font-mono text-xs text-[#888888]">{p.timestamp}</td>
                  <td className="font-mono text-xs text-[#F5F5F5]">{p.src_ip}</td>
                  <td className="font-mono text-xs text-[#888888]">{p.src_port}</td>
                  <td className="font-mono text-xs text-[#F5F5F5]">{p.dst_ip}</td>
                  <td className="font-mono text-xs text-[#888888]">{p.dst_port}</td>
                  <td><span className="badge badge-low">{p.protocol}</span></td>
                  <td className="font-mono text-xs">{p.length}</td>
                  <td className="text-xs capitalize text-[#888888]">{p.direction}</td>
                  <td className="font-mono text-xs text-[#FFB000]">{p.flags || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
