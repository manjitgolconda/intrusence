import { useState, useEffect } from 'react';
import { Share2, RefreshCw, Info } from 'lucide-react';
import client from '../api/client';
import { PageHeader, SeverityBadge, Spinner } from '../components/shared';

export default function NetworkTopologyPage() {
  const [data, setData] = useState<any>(null);
  const [selected, setSelected] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [hours, setHours] = useState(24);
  const [protocol, setProtocol] = useState('ALL');
  const [minRisk, setMinRisk] = useState(0);
  const [source, setSource] = useState('all');

  const load = async () => {
    setLoading(true);
    try {
      const r = await client.get('/topology', { params: { hours, protocol, min_risk: minRisk, data_source: source } });
      setData(r.data);
      setError(null);
    } catch (e: any) {
      setError(e.response?.data?.detail || 'Failed to load passive network topology.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, [hours, protocol, minRisk, source]);

  const inspectAsset = async (ip: string) => {
    try {
      const r = await client.get(`/topology/asset/${encodeURIComponent(ip)}`);
      setSelected(r.data);
      setError(null);
    } catch (e: any) {
      setError(e.response?.data?.detail || `Failed to load history for ${ip}.`);
    }
  };

  // Layout nodes in two clean concentric columns/circles (internal left/inner, external right/outer)
  const nodes: any[] = data?.nodes || [];
  const edges: any[] = data?.edges || [];
  const internals = nodes.filter(n => n.type === 'internal');
  const externals = nodes.filter(n => n.type !== 'internal');
  const pos: Record<string, { x: number; y: number }> = {};
  const W = 780, H = 460;
  internals.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(internals.length, 1);
    pos[n.id] = { x: 240 + Math.cos(angle) * Math.min(140, 30 * internals.length), y: H / 2 + Math.sin(angle) * Math.min(165, 32 * internals.length) };
  });
  externals.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(externals.length, 1);
    pos[n.id] = { x: 560 + Math.cos(angle) * Math.min(150, 30 * externals.length), y: H / 2 + Math.sin(angle) * Math.min(175, 32 * externals.length) };
  });

  const nodeColor = (risk: string) =>
    risk === 'CRITICAL' ? '#FF3131' : risk === 'HIGH' ? '#FF6B00' : risk === 'MEDIUM' ? '#FFB000' : '#3B82F6';

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Passive Network Topology" subtitle="Observed authorised communication graph (no active scanning)">
        <select value={hours} onChange={e => setHours(Number(e.target.value))} className="form-input form-select py-1.5 text-xs w-auto">
          <option value={1}>Last 1h</option>
          <option value={6}>Last 6h</option>
          <option value={24}>Last 24h</option>
          <option value={168}>Last 7d</option>
        </select>
        <select value={protocol} onChange={e => setProtocol(e.target.value)} className="form-input form-select py-1.5 text-xs w-auto">
          <option value="ALL">All Protocols</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="ICMP">ICMP</option>
        </select>
        <select value={minRisk} onChange={e => setMinRisk(Number(e.target.value))} className="form-input form-select py-1.5 text-xs w-auto">
          <option value={0}>Any Risk</option>
          <option value={25}>Risk ≥ 25</option>
          <option value={50}>Risk ≥ 50</option>
          <option value={75}>Risk ≥ 75</option>
        </select>
        <select value={source} onChange={e => setSource(e.target.value)} className="form-input form-select py-1.5 text-xs w-auto">
          <option value="all">All Sources</option>
          <option value="live">LIVE</option>
          <option value="pcap">PCAP</option>
          <option value="demo">DEMO</option>
        </select>
        <button onClick={load} className="btn btn-ghost btn-sm"><RefreshCw size={13} /></button>
      </PageHeader>

      <div className="flex items-center gap-2 p-3 rounded-xl mb-5 text-xs bg-[#111111] border border-[#262626] text-[#888888]">
        <Info size={14} className="text-[#FF6B00] flex-shrink-0" />
        <span>{data?.disclaimer || 'Passively observed authorised network metadata only. Does not represent unobserved devices.'}</span>
      </div>

      {error && (
        <div className="p-4 rounded-xl mb-5 text-sm bg-[#181818] border border-red-500/40 text-[#FF3131]">
          {typeof error === 'string' ? error : JSON.stringify(error)}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 glass-panel p-5">
          {loading ? (
            <div className="flex justify-center py-24"><Spinner size={28} /></div>
          ) : nodes.length === 0 ? (
            <div className="text-center py-24 text-sm text-[#888888]">No observed network communications match the current filters.</div>
          ) : (
            <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-[460px] rounded-xl bg-[#080808] border border-[#262626]">
              <text x="240" y="26" textAnchor="middle" fill="#888888" fontSize="11">Observed Internal Hosts ({internals.length})</text>
              <text x="560" y="26" textAnchor="middle" fill="#888888" fontSize="11">External Endpoints ({externals.length})</text>
              {edges.map((e, i) => {
                if (e.source === e.target) return null;
                const a = pos[e.source], b = pos[e.target];
                if (!a || !b) return null;
                return (
                  <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y}
                    stroke={e.max_risk_score >= 50 ? '#FF3131' : e.max_risk_score >= 25 ? '#FFB000' : '#334155'}
                    strokeOpacity={0.55}
                    strokeWidth={Math.min(4, 1 + Math.log10(e.connection_count + 1))} />
                );
              })}
              {nodes.map(n => {
                const p = pos[n.id];
                if (!p) return null;
                const r = Math.min(20, 8 + Math.log2(n.flow_count + 1) * 2);
                return (
                  <g key={n.id} onClick={() => inspectAsset(n.id)} style={{ cursor: 'pointer' }}>
                    <title>{`${n.id} (${n.type}) · ${n.risk_level} risk (${n.max_risk_score}) · ${n.flow_count} flows`}</title>
                    <circle cx={p.x} cy={p.y} r={r} fill={nodeColor(n.risk_level)} fillOpacity={0.85} stroke="#050505" strokeWidth={2} />
                    <text x={p.x} y={p.y + r + 12} textAnchor="middle" fill="#E5E7EB" fontSize="8.5" fontFamily="monospace">{n.id}</text>
                  </g>
                );
              })}
            </svg>
          )}
        </div>

        <div className="glass-panel p-5 max-h-[500px] overflow-y-auto">
          <h3 className="text-sm font-semibold text-[#F5F5F5] mb-3 flex items-center gap-2"><Share2 size={14} className="text-[#FF3131]" /> Host Communication History</h3>
          {!selected ? (
            <p className="text-xs text-[#888888] py-10 text-center">Click any node in the graph to inspect its observed peers and incidents.</p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="p-3 rounded-xl bg-[#111111] border border-[#262626]">
                <div className="font-mono font-bold text-[#F5F5F5]">{selected.ip_address}</div>
                <div className="flex items-center gap-2 mt-1">
                  <span className="text-[#888888] capitalize">{selected.type}</span>
                  <SeverityBadge severity={selected.risk_level} />
                  <span className="font-mono text-[#888888]">Max Risk {selected.max_risk_score}</span>
                </div>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase text-[#888888] mb-1.5">Top Peers ({selected.peers?.length || 0})</p>
                <div className="space-y-1">
                  {(selected.peers || []).slice(0, 10).map((p: any) => (
                    <div key={p.ip} className="flex justify-between font-mono text-[11px] bg-[#111111] px-2.5 py-1.5 rounded-lg">
                      <span>{p.ip}</span>
                      <span className="text-[#888888]">{p.count} flows · {p.protocols.join('/')}</span>
                    </div>
                  ))}
                </div>
              </div>
              {selected.incidents?.length > 0 && (
                <div>
                  <p className="text-[10px] font-semibold uppercase text-[#888888] mb-1.5">Associated Incidents</p>
                  <div className="space-y-1">
                    {selected.incidents.map((inc: any) => (
                      <div key={inc.id} className="p-2 rounded-lg bg-[#111111] border border-[#262626]">
                        <div className="font-medium text-[#F5F5F5]">#{inc.id} {inc.title}</div>
                        <div className="text-[10px] text-[#888888]">{inc.status} · Risk {inc.highest_risk_score}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
