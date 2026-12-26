import { useState, useEffect, useMemo, useRef } from 'react';
import {
  Share2, Info, ZoomIn, ZoomOut, Maximize2, Minimize2, RotateCcw,
  List, Network, Layers
} from 'lucide-react';
import client from '../../api/client';
import { SeverityBadge, Spinner, CopyButton } from '../../components/shared';
import { useSectionFilters } from '../../hooks/useFilters';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import DetailDrawer from '../../components/ui/DetailDrawer';
import { TIME_RANGE_HOURS } from '../../utils/terminology';
import type { TimeRangeFilter } from '../../store/useAppStore';

interface PositionedNode {
  id: string;
  type: string;
  risk_level: string;
  max_risk_score: number;
  flow_count: number;
  isCluster?: boolean;
  members?: any[];
  x: number;
  y: number;
  r: number;
}

const W = 920;
const H = 520;

function computeCollisionFreeLayout(
  rawNodes: any[],
  clusterExternal: boolean
): { nodes: PositionedNode[]; edgesMap: (id: string) => string } {
  const internals = rawNodes.filter((n) => n.type === 'internal');
  const externalsRaw = rawNodes.filter((n) => n.type !== 'internal');

  const clusterMap = new Map<string, string>();
  let externals: any[] = externalsRaw;

  // Cluster external endpoints by /16 or /24 prefix when dense
  if (clusterExternal && externalsRaw.length > 12) {
    const groups = new Map<string, any[]>();
    externalsRaw.forEach((n) => {
      const parts = String(n.id).split('.');
      const prefix = parts.length === 4 ? `${parts[0]}.${parts[1]}.*.*` : 'External';
      const arr = groups.get(prefix) || [];
      arr.push(n);
      groups.set(prefix, arr);
    });
    externals = [];
    groups.forEach((members, prefix) => {
      if (members.length === 1) {
        externals.push(members[0]);
      } else {
        const clusterId = `cluster:${prefix}`;
        members.forEach((m) => clusterMap.set(m.id, clusterId));
        const maxScore = Math.max(...members.map((m) => Number(m.max_risk_score || 0)));
        const riskLevel = maxScore >= 75 ? 'CRITICAL' : maxScore >= 50 ? 'HIGH' : maxScore >= 25 ? 'MEDIUM' : 'LOW';
        externals.push({
          id: clusterId,
          label: `${prefix} (${members.length})`,
          type: 'external',
          risk_level: riskLevel,
          max_risk_score: maxScore,
          flow_count: members.reduce((s, m) => s + Number(m.flow_count || 0), 0),
          isCluster: true,
          members,
        });
      }
    });
  }

  const placed: PositionedNode[] = [];

  const placeZone = (list: any[], cx: number, rx: number, ry: number) => {
    const n = list.length;
    if (n === 0) return;
    list.forEach((item, i) => {
      const ring = Math.floor(i / 8);
      const idxInRing = i % 8;
      const countInRing = Math.min(8, n - ring * 8);
      const angle = (2 * Math.PI * idxInRing) / Math.max(countInRing, 1) - Math.PI / 2;
      const scale = ring === 0 ? (n === 1 ? 0 : 0.72) : 1.0 + (ring - 1) * 0.25;
      const r = Math.min(24, Math.max(10, 9 + Math.log2(Number(item.flow_count || 1) + 1) * 2.4));
      placed.push({
        id: item.label || item.id,
        type: item.type,
        risk_level: item.risk_level || 'LOW',
        max_risk_score: Number(item.max_risk_score || 0),
        flow_count: Number(item.flow_count || 0),
        isCluster: item.isCluster,
        members: item.members,
        x: cx + Math.cos(angle) * rx * scale,
        y: H / 2 + Math.sin(angle) * ry * scale,
        r,
      });
      if (item.label) clusterMap.set(item.id, item.label);
    });
  };

  placeZone(internals, 250, 155, 165);
  placeZone(externals, 665, 175, 175);

  // Iterative collision repulsion to avoid overlapping circles & labels
  for (let iter = 0; iter < 50; iter++) {
    for (let i = 0; i < placed.length; i++) {
      for (let j = i + 1; j < placed.length; j++) {
        const a = placed[i];
        const b = placed[j];
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.hypot(dx, dy) || 0.1;
        const minDist = a.r + b.r + 38;
        if (dist < minDist) {
          const push = (minDist - dist) * 0.5;
          const nx = dx / dist;
          const ny = dy / dist;
          a.x -= nx * push;
          a.y -= ny * push;
          b.x += nx * push;
          b.y += ny * push;
        }
      }
      // Keep within canvas margins
      placed[i].x = Math.max(55, Math.min(W - 55, placed[i].x));
      placed[i].y = Math.max(60, Math.min(H - 45, placed[i].y));
    }
  }

  return {
    nodes: placed,
    edgesMap: (rawId: string) => clusterMap.get(rawId) || rawId,
  };
}

export default function NetworkMapTab() {
  const { filters, setFilters, resetFilters } = useSectionFilters('networkMap');

  const [data, setData] = useState<any>(null);
  const [selectedAsset, setSelectedAsset] = useState<any>(null);
  const [selectedCluster, setSelectedCluster] = useState<PositionedNode | null>(null);
  const [hovered, setHovered] = useState<PositionedNode | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [fullscreen, setFullscreen] = useState(false);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null);

  const hours = TIME_RANGE_HOURS[filters.timeRange] ?? 24;
  const minRisk =
    filters.riskLevel === 'CRITICAL' ? 75 : filters.riskLevel === 'HIGH' ? 50 : filters.riskLevel === 'MEDIUM' ? 25 : 0;

  const load = async () => {
    setLoading(true);
    try {
      const r = await client.get('/topology', {
        params: {
          hours,
          protocol: filters.protocol,
          min_risk: minRisk,
          data_source: filters.dataSource,
        },
      });
      setData(r.data);
      setError(null);
    } catch (e: any) {
      setError(e.response?.data?.detail || 'Failed to load passive network map.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [hours, filters.protocol, minRisk, filters.dataSource]);

  const inspectNode = async (node: PositionedNode) => {
    if (node.isCluster) {
      setSelectedAsset(null);
      setSelectedCluster(node);
      setFilters({ selectedHost: node.id });
      return;
    }
    setSelectedCluster(null);
    setFilters({ selectedHost: node.id });
    try {
      const r = await client.get(`/topology/asset/${encodeURIComponent(node.id)}`);
      setSelectedAsset(r.data);
      setError(null);
    } catch (e: any) {
      setError(e.response?.data?.detail || `Failed to load history for ${node.id}.`);
    }
  };

  const rawNodes: any[] = data?.nodes || [];
  const rawEdges: any[] = data?.edges || [];

  const filteredRawNodes = useMemo(() => {
    const q = filters.search.trim().toLowerCase();
    if (!q) return rawNodes;
    return rawNodes.filter((n) => String(n.id).toLowerCase().includes(q) || String(n.type).toLowerCase().includes(q));
  }, [rawNodes, filters.search]);

  const { nodes, edgesMap } = useMemo(
    () => computeCollisionFreeLayout(filteredRawNodes, filters.clusterExternal),
    [filteredRawNodes, filters.clusterExternal]
  );

  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  const edges = useMemo(() => {
    const agg = new Map<string, { source: string; target: string; count: number; maxRisk: number }>();
    rawEdges.forEach((e) => {
      const s = edgesMap(e.source);
      const t = edgesMap(e.target);
      if (s === t || !nodeById.has(s) || !nodeById.has(t)) return;
      const key = `${s}|${t}`;
      const existing = agg.get(key);
      if (existing) {
        existing.count += Number(e.connection_count || 1);
        existing.maxRisk = Math.max(existing.maxRisk, Number(e.max_risk_score || 0));
      } else {
        agg.set(key, {
          source: s,
          target: t,
          count: Number(e.connection_count || 1),
          maxRisk: Number(e.max_risk_score || 0),
        });
      }
    });
    return Array.from(agg.values());
  }, [rawEdges, edgesMap, nodeById]);

  const activeHost = filters.selectedHost || hovered?.id || null;
  const connectedSet = useMemo(() => {
    const s = new Set<string>();
    if (!activeHost) return s;
    s.add(activeHost);
    edges.forEach((e) => {
      if (e.source === activeHost) s.add(e.target);
      if (e.target === activeHost) s.add(e.source);
    });
    return s;
  }, [activeHost, edges]);

  const nodeColor = (risk: string, type: string) => {
    if (risk === 'CRITICAL') return '#FF626B';
    if (risk === 'HIGH') return '#FB923C';
    if (risk === 'MEDIUM') return '#FBBF24';
    return type === 'internal' ? '#7DD3FC' : '#FF806A';
  };

  const resetView = () => {
    setFilters({ zoom: 1 });
    setPan({ x: 0, y: 0 });
  };

  const onPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if ((e.target as HTMLElement).closest('g[data-node]')) return;
    dragRef.current = { startX: e.clientX, startY: e.clientY, origX: pan.x, origY: pan.y };
  };
  const onPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!dragRef.current) return;
    setPan({
      x: dragRef.current.origX + (e.clientX - dragRef.current.startX),
      y: dragRef.current.origY + (e.clientY - dragRef.current.startY),
    });
  };
  const onPointerUp = () => {
    dragRef.current = null;
  };

  const chips = useMemo<FilterChip[]>(() => {
    const list: FilterChip[] = [];
    if (filters.search) list.push({ key: 'q', label: `Host: ${filters.search}`, onRemove: () => setFilters({ search: '' }) });
    if (filters.protocol !== 'ALL') list.push({ key: 'p', label: filters.protocol, onRemove: () => setFilters({ protocol: 'ALL' }) });
    if (filters.riskLevel !== 'ALL') list.push({ key: 'r', label: `Risk: ${filters.riskLevel}`, onRemove: () => setFilters({ riskLevel: 'ALL' }) });
    if (filters.dataSource !== 'all') list.push({ key: 'ds', label: filters.dataSource.toUpperCase(), onRemove: () => setFilters({ dataSource: 'all' }) });
    return list;
  }, [filters, setFilters]);

  const showLabel = (n: PositionedNode) => {
    if (nodes.length <= 16) return true;
    if (activeHost && connectedSet.has(n.id)) return true;
    return filters.zoom >= 1.25 || n.max_risk_score >= 50 || n.isCluster;
  };

  return (
    <div className="space-y-4">
      <FilterToolbar
        search={filters.search}
        onSearchChange={(val) => setFilters({ search: val })}
        searchPlaceholder="Find IP address…"
        chips={chips}
        onReset={resetFilters}
        onRefresh={load}
        loading={loading}
        matchCount={rawNodes.length}
        matchLabel="hosts"
        extraActions={
          <div className="inline-flex rounded-lg overflow-hidden" style={{ border: '1px solid var(--border-default)' }}>
            <button
              type="button"
              onClick={() => setFilters({ viewMode: 'graph' })}
              className={`px-2.5 h-[32px] text-[12px] inline-flex items-center gap-1 ${filters.viewMode === 'graph' ? 'bg-[#351016] text-[#FFE5DE]' : 'text-[#B99DA2]'}`}
              title="Graph view"
            >
              <Network size={13} /> Map
            </button>
            <button
              type="button"
              onClick={() => setFilters({ viewMode: 'list' })}
              className={`px-2.5 h-[32px] text-[12px] inline-flex items-center gap-1 ${filters.viewMode === 'list' ? 'bg-[#351016] text-[#FFE5DE]' : 'text-[#B99DA2]'}`}
              title="Accessible list view"
            >
              <List size={13} /> List
            </button>
          </div>
        }
      >
        <select
          aria-label="Time range"
          value={filters.timeRange}
          onChange={(e) => setFilters({ timeRange: e.target.value as TimeRangeFilter })}
          className="form-input form-input-sm form-select w-auto min-w-[105px]"
        >
          <option value="1h">Last 1h</option>
          <option value="6h">Last 6h</option>
          <option value="24h">Last 24h</option>
          <option value="7d">Last 7d</option>
        </select>
        <select
          aria-label="Protocol filter"
          value={filters.protocol}
          onChange={(e) => setFilters({ protocol: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[120px]"
        >
          <option value="ALL">All Protocols</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="ICMP">ICMP</option>
        </select>
        <select
          aria-label="Risk level filter"
          value={filters.riskLevel}
          onChange={(e) => setFilters({ riskLevel: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[115px]"
        >
          <option value="ALL">Any Risk</option>
          <option value="MEDIUM">Medium+ (≥25)</option>
          <option value="HIGH">High+ (≥50)</option>
          <option value="CRITICAL">Critical (≥75)</option>
        </select>
        <select
          aria-label="Data source filter"
          value={filters.dataSource}
          onChange={(e) => setFilters({ dataSource: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[120px]"
        >
          <option value="all">All Sources</option>
          <option value="live">Live</option>
          <option value="pcap">PCAP</option>
          <option value="demo">Demo</option>
        </select>
      </FilterToolbar>

      <div className="flex items-center gap-2 px-3.5 py-2.5 rounded-xl text-[12px]" style={{ background: 'var(--bg-card)', border: '1px solid var(--border-default)', color: 'var(--text-muted)' }}>
        <Info size={14} style={{ color: 'var(--brand-peach)' }} className="flex-shrink-0" />
        <span>
          {data?.disclaimer || 'Passive observation of authorised network metadata only. No active scanning is performed, and unobserved devices are not shown.'}
        </span>
      </div>

      {error && (
        <div className="p-3.5 rounded-xl text-[13px]" style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}>
          {typeof error === 'string' ? error : JSON.stringify(error)}
        </div>
      )}

      {filters.viewMode === 'list' ? (
        <div className="surface-card overflow-hidden">
          <table className="data-table">
            <thead>
              <tr>
                <th>IP Address</th>
                <th>Zone</th>
                <th>Risk Level</th>
                <th>Max Risk</th>
                <th>Flows</th>
                <th className="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {nodes.length === 0 ? (
                <tr><td colSpan={6} className="text-center py-10" style={{ color: 'var(--text-muted)' }}>No observed hosts match your filters.</td></tr>
              ) : (
                nodes.map((n) => (
                  <tr key={n.id}>
                    <td className="font-mono text-[12.5px]">
                      <span className="inline-flex items-center gap-1">{n.id} {!n.isCluster && <CopyButton value={n.id} />}</span>
                    </td>
                    <td className="capitalize text-[12.5px]">{n.type}</td>
                    <td><SeverityBadge severity={n.risk_level} /></td>
                    <td className="font-mono">{n.max_risk_score}</td>
                    <td className="font-mono">{n.flow_count}</td>
                    <td className="text-right">
                      <button type="button" onClick={() => inspectNode(n)} className="btn btn-ghost btn-xs" style={{ color: 'var(--brand-peach)' }}>
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      ) : (
        <div
          className={
            fullscreen
              ? 'fixed inset-4 z-50 surface-elevated p-4 flex flex-col'
              : 'surface-card p-4 relative'
          }
        >
          {/* Graph Controls Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div className="flex items-center gap-4 text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full" style={{ background: '#7DD3FC' }} /> Internal</span>
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full" style={{ background: '#FF806A' }} /> External</span>
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full" style={{ background: '#FB923C' }} /> High Risk</span>
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full" style={{ background: '#FF626B' }} /> Critical</span>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setFilters({ clusterExternal: !filters.clusterExternal })}
                className={`btn btn-xs ${filters.clusterExternal ? 'btn-primary' : 'btn-ghost'}`}
                title="Group dense external endpoints by subnet"
              >
                <Layers size={12} /> Cluster
              </button>
              <button type="button" onClick={() => setFilters({ zoom: Math.min(2.6, Number((filters.zoom + 0.25).toFixed(2))) })} className="btn btn-ghost btn-xs" aria-label="Zoom in">
                <ZoomIn size={13} />
              </button>
              <button type="button" onClick={() => setFilters({ zoom: Math.max(0.5, Number((filters.zoom - 0.25).toFixed(2))) })} className="btn btn-ghost btn-xs" aria-label="Zoom out">
                <ZoomOut size={13} />
              </button>
              <button type="button" onClick={resetView} className="btn btn-ghost btn-xs" aria-label="Fit to screen" title="Fit to screen">
                <RotateCcw size={12} />
              </button>
              <button type="button" onClick={() => setFullscreen((f) => !f)} className="btn btn-ghost btn-xs" aria-label={fullscreen ? 'Exit fullscreen' : 'Fullscreen'}>
                {fullscreen ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
              </button>
            </div>
          </div>

          {loading ? (
            <div className="flex justify-center py-28"><Spinner size={28} /></div>
          ) : nodes.length === 0 ? (
            <div className="text-center py-28 text-[13px]" style={{ color: 'var(--text-muted)' }}>
              No observed network communications match the selected filters.
            </div>
          ) : (
            <div className={`relative rounded-xl overflow-hidden ${fullscreen ? 'flex-1' : 'h-[500px]'}`} style={{ background: 'var(--bg-app)', border: '1px solid var(--border-default)' }}>
              <svg
                viewBox={`0 0 ${W} ${H}`}
                className="w-full h-full select-none cursor-grab active:cursor-grabbing"
                onPointerDown={onPointerDown}
                onPointerMove={onPointerMove}
                onPointerUp={onPointerUp}
                onPointerLeave={onPointerUp}
                onWheel={(e) => {
                  e.preventDefault();
                  const delta = e.deltaY < 0 ? 0.12 : -0.12;
                  setFilters({ zoom: Math.max(0.5, Math.min(2.6, Number((filters.zoom + delta).toFixed(2)))) });
                }}
              >
                <g transform={`translate(${W / 2 + pan.x}, ${H / 2 + pan.y}) scale(${filters.zoom}) translate(${-W / 2}, ${-H / 2})`}>
                  <text x="250" y="28" textAnchor="middle" fill="#B99DA2" fontSize="11.5" fontWeight="600">
                    Internal Hosts ({nodes.filter((n) => n.type === 'internal').length})
                  </text>
                  <text x="665" y="28" textAnchor="middle" fill="#B99DA2" fontSize="11.5" fontWeight="600">
                    External Endpoints ({nodes.filter((n) => n.type !== 'internal').length})
                  </text>
                  <line x1="460" y1="42" x2="460" y2={H - 22} stroke="#3C272D" strokeDasharray="4 4" />

                  {edges.map((e, i) => {
                    const a = nodeById.get(e.source);
                    const b = nodeById.get(e.target);
                    if (!a || !b) return null;
                    const highlighted = activeHost && (e.source === activeHost || e.target === activeHost);
                    const dimmed = activeHost && !highlighted;
                    return (
                      <line
                        key={i}
                        x1={a.x}
                        y1={a.y}
                        x2={b.x}
                        y2={b.y}
                        stroke={e.maxRisk >= 75 ? '#FF626B' : e.maxRisk >= 50 ? '#FB923C' : highlighted ? '#FFB29D' : '#69363F'}
                        strokeOpacity={dimmed ? 0.14 : highlighted ? 0.92 : 0.45}
                        strokeWidth={highlighted ? 2.4 : Math.min(3.5, 1 + Math.log10(e.count + 1))}
                      />
                    );
                  })}

                  {nodes.map((n) => {
                    const isSelected = filters.selectedHost === n.id;
                    const dimmed = activeHost && !connectedSet.has(n.id);
                    const color = nodeColor(n.risk_level, n.type);
                    return (
                      <g
                        key={n.id}
                        data-node="true"
                        opacity={dimmed ? 0.25 : 1}
                        onClick={() => inspectNode(n)}
                        onMouseEnter={() => setHovered(n)}
                        onMouseLeave={() => setHovered(null)}
                        style={{ cursor: 'pointer' }}
                      >
                        <title>{`${n.id} · ${n.risk_level} risk (${n.max_risk_score}) · ${n.flow_count} flows`}</title>
                        <circle
                          cx={n.x}
                          cy={n.y}
                          r={isSelected ? n.r + 4 : n.r}
                          fill={color}
                          fillOpacity={n.isCluster ? 0.3 : 0.85}
                          stroke={isSelected ? '#FFE5DE' : color}
                          strokeWidth={isSelected ? 2.5 : n.isCluster ? 2 : 1.5}
                          strokeDasharray={n.isCluster ? '3 2' : undefined}
                        />
                        {showLabel(n) && (
                          <g pointerEvents="none">
                            <rect
                              x={n.x - Math.min(68, n.id.length * 3.3 + 6)}
                              y={n.y + n.r + 4}
                              width={Math.min(136, n.id.length * 6.6 + 12)}
                              height={16}
                              rx={4}
                              fill="#170E11"
                              fillOpacity="0.9"
                            />
                            <text
                              x={n.x}
                              y={n.y + n.r + 15}
                              textAnchor="middle"
                              fill="#FFF4F1"
                              fontSize="9.5"
                              fontFamily="JetBrains Mono, monospace"
                            >
                              {n.id.length > 20 ? `${n.id.slice(0, 19)}…` : n.id}
                            </text>
                          </g>
                        )}
                      </g>
                    );
                  })}
                </g>
              </svg>

              {/* Floating Hover Card */}
              {hovered && (
                <div
                  className="pointer-events-none absolute top-3 left-3 surface-elevated px-3 py-2 text-[12px] space-y-0.5"
                  style={{ maxWidth: '240px' }}
                >
                  <div className="font-mono font-semibold" style={{ color: 'var(--text-primary)' }}>{hovered.id}</div>
                  <div style={{ color: 'var(--text-muted)' }}>
                    {hovered.type} · {hovered.flow_count} flows · Risk {hovered.max_risk_score}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Host / Cluster Slide-Over Details Drawer */}
      <DetailDrawer
        open={Boolean(selectedAsset || selectedCluster)}
        onClose={() => {
          setSelectedAsset(null);
          setSelectedCluster(null);
          setFilters({ selectedHost: null });
        }}
        title={selectedCluster ? `Cluster ${selectedCluster.id}` : selectedAsset?.ip_address || 'Host Details'}
        subtitle={selectedCluster ? `${selectedCluster.members?.length || 0} grouped external endpoints` : selectedAsset?.type}
        widthClass="max-w-md"
      >
        {selectedCluster && (
          <div className="space-y-2 text-[12.5px]">
            <p style={{ color: 'var(--text-muted)' }}>Click any grouped IP below to inspect its communication history:</p>
            {(selectedCluster.members || []).map((m: any) => (
              <button
                key={m.id}
                type="button"
                onClick={() => inspectNode({ id: m.id, type: m.type, risk_level: m.risk_level, max_risk_score: m.max_risk_score, flow_count: m.flow_count, x: 0, y: 0, r: 10 })}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg hover:bg-[#301B20]"
                style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}
              >
                <span className="font-mono">{m.id}</span>
                <SeverityBadge severity={m.risk_level} />
              </button>
            ))}
          </div>
        )}

        {selectedAsset && (
          <div className="space-y-4 text-[12.5px]">
            <div className="p-3.5 rounded-xl flex items-center justify-between" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div className="flex items-center gap-2">
                <Share2 size={14} style={{ color: 'var(--brand-coral)' }} />
                <span className="font-mono font-semibold">{selectedAsset.ip_address}</span>
                <CopyButton value={selectedAsset.ip_address} />
              </div>
              <SeverityBadge severity={selectedAsset.risk_level} />
            </div>
            <div>
              <h4 className="text-[11px] font-semibold uppercase tracking-wider mb-2" style={{ color: 'var(--text-muted)' }}>
                Top Observed Peers ({selectedAsset.peers?.length || 0})
              </h4>
              <div className="space-y-1.5">
                {(selectedAsset.peers || []).slice(0, 12).map((p: any) => (
                  <div key={p.ip} className="flex justify-between px-3 py-2 rounded-lg font-mono text-[11.5px]" style={{ background: 'var(--bg-input)' }}>
                    <span>{p.ip}</span>
                    <span style={{ color: 'var(--text-muted)' }}>{p.count} flows · {p.protocols.join('/')}</span>
                  </div>
                ))}
              </div>
            </div>
            {selectedAsset.incidents?.length > 0 && (
              <div>
                <h4 className="text-[11px] font-semibold uppercase tracking-wider mb-2" style={{ color: 'var(--text-muted)' }}>
                  Associated Incidents
                </h4>
                <div className="space-y-1.5">
                  {selectedAsset.incidents.map((inc: any) => (
                    <div key={inc.id} className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                      <div className="font-medium">#{inc.id} {inc.title}</div>
                      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>{inc.status} · Risk {inc.highest_risk_score}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
