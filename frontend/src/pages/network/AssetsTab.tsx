import { useState, useEffect, useMemo, useCallback } from 'react';
import {
  Server, Plus, Trash2, AlertCircle, Activity, ShieldAlert,
  History, RotateCcw, CheckCircle2, Ban, RefreshCw, Eye
} from 'lucide-react';
import client from '../../api/client';
import { EmptyState, CopyButton, Spinner } from '../../components/shared';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import DetailDrawer from '../../components/ui/DetailDrawer';
import ConfirmDialog from '../../components/ui/ConfirmDialog';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { useToast } from '../../components/ui/ToastContext';
import { useAuth } from '../../context/AuthContext';
import { useUserPreferences } from '../../hooks/useFilters';
import { term } from '../../utils/terminology';

const MATURITY_BADGE: Record<string, string> = {
  ESTABLISHED: 'badge-success',
  LEARNING: 'badge-info',
  INSUFFICIENT_HISTORY: 'badge-low',
  DRIFT_DETECTED: 'badge-high',
  STALE: 'badge-medium',
  DISABLED: 'badge-low',
};

const CONF_BADGE: Record<string, string> = {
  HIGH: 'badge-success',
  MODERATE: 'badge-info',
  LOW: 'badge-medium',
  INSUFFICIENT: 'badge-low',
};

const IDENTITY_LABEL: Record<string, string> = {
  HIGH_MAC_IP: 'High (MAC + IP)',
  MEDIUM_STATIC_IP: 'Medium (IP only)',
  UNCERTAIN_DHCP: 'Uncertain (DHCP change)',
  UNCERTAIN_NAT: 'Uncertain (NAT / shared MAC)',
  UNCERTAIN_IPV6_PRIVACY: 'Uncertain (IPv6 privacy)',
  EXTERNAL_IP: 'External endpoint',
};

export default function AssetsTab() {
  const { user } = useAuth();
  const { notify } = useToast();
  const { displayMode } = useUserPreferences();

  const [viewMode, setViewMode] = useState<'behaviour' | 'inventory'>('behaviour');

  // Registered inventory state (preserved 100%)
  const [assets, setAssets] = useState<any[]>([]);
  const [categories, setCategories] = useState<Record<string, { label: string; criticality: number }>>({});
  const [search, setSearch] = useState('');
  const [catFilter, setCatFilter] = useState('ALL');
  const [addOpen, setAddOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<any | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ip, setIp] = useState('');
  const [hostname, setHostname] = useState('');
  const [category, setCategory] = useState('general_workstation');
  const [owner, setOwner] = useState('');

  // Adaptive Behaviour Intelligence state
  const [behSummary, setBehSummary] = useState<any>(null);
  const [behItems, setBehItems] = useState<any[]>([]);
  const [behLoading, setBehLoading] = useState(true);
  const [behStatusFilter, setBehStatusFilter] = useState('ALL');
  const [behRoleFilter, setBehRoleFilter] = useState('ALL');
  const [behProvFilter, setBehProvFilter] = useState('live');
  const [behSearch, setBehSearch] = useState('');
  const [bootstrapping, setBootstrapping] = useState(false);

  // Asset Investigation Drawer state
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [reviewBusy, setReviewBusy] = useState(false);

  const loadInventory = useCallback(async () => {
    try {
      const res = await client.get('/assets');
      setAssets(res.data.assets || []);
      setCategories(res.data.categories || {});
      setError(null);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to load asset inventory.');
    }
  }, []);

  const loadBehaviour = useCallback(async () => {
    setBehLoading(true);
    try {
      const res = await client.get('/assets/behaviour', {
        params: {
          provenance: behProvFilter,
          status: behStatusFilter !== 'ALL' ? behStatusFilter : undefined,
          role: behRoleFilter !== 'ALL' ? behRoleFilter : undefined,
          search: behSearch || undefined,
          limit: 200,
        },
      });
      setBehSummary(res.data.summary || null);
      setBehItems(res.data.items || []);
      setError(null);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to load asset behaviour profiles.');
    } finally {
      setBehLoading(false);
    }
  }, [behProvFilter, behStatusFilter, behRoleFilter, behSearch]);

  const openDetail = useCallback(async (assetIp: string) => {
    setSelectedIp(assetIp);
    setDetailLoading(true);
    try {
      const res = await client.get(`/assets/behaviour/${encodeURIComponent(assetIp)}`, {
        params: { provenance: behProvFilter === 'all' ? 'live' : behProvFilter },
      });
      setDetail(res.data);
    } catch (err: any) {
      notify(err.response?.data?.detail || 'Failed to load asset details.', 'error');
      setDetail(null);
    } finally {
      setDetailLoading(false);
    }
  }, [behProvFilter, notify]);

  useEffect(() => {
    loadInventory();
  }, [loadInventory]);

  useEffect(() => {
    loadBehaviour();
  }, [loadBehaviour]);

  const handleBootstrap = async () => {
    setBootstrapping(true);
    try {
      const r = await client.post('/assets/behaviour/bootstrap', { provenance: 'live', max_flows: 3000 });
      notify(`Bootstrapped baselines from ${r.data.admitted} corroborated benign flows (${r.data.quarantined} quarantined).`, 'success');
      await loadBehaviour();
    } catch (err: any) {
      notify(err.response?.data?.detail || 'Bootstrap requires admin role.', 'error');
    } finally {
      setBootstrapping(false);
    }
  };

  const handleReviewAction = async (action: string, targetVersion?: number) => {
    if (!selectedIp) return;
    setReviewBusy(true);
    try {
      await client.post(`/assets/behaviour/${encodeURIComponent(selectedIp)}/review`, {
        action,
        provenance: detail?.profile?.provenance || 'live',
        target_version: targetVersion,
      });
      notify(`Baseline action '${action}' applied to ${selectedIp}.`, 'success');
      await openDetail(selectedIp);
      await loadBehaviour();
    } catch (err: any) {
      notify(err.response?.data?.detail || 'Review action requires analyst or admin role.', 'error');
    } finally {
      setReviewBusy(false);
    }
  };

  const addAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await client.post('/assets', { ip_address: ip, hostname: hostname || undefined, category, owner: owner || undefined });
      notify(`Added device ${ip}`, 'success');
      setIp('');
      setHostname('');
      setOwner('');
      setAddOpen(false);
      await loadInventory();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to add asset.');
    } finally {
      setBusy(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    try {
      await client.delete(`/assets/${deleteTarget.id}`);
      notify(`Removed device ${deleteTarget.ip_address}`, 'success');
      setDeleteTarget(null);
      await loadInventory();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Deleting assets requires an administrator role.');
      setDeleteTarget(null);
    } finally {
      setBusy(false);
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return assets.filter((a) => {
      if (catFilter !== 'ALL' && a.category !== catFilter) return false;
      if (!q) return true;
      return (
        a.ip_address?.toLowerCase().includes(q) ||
        a.hostname?.toLowerCase().includes(q) ||
        a.owner?.toLowerCase().includes(q)
      );
    });
  }, [assets, search, catFilter]);

  const chips: FilterChip[] = [];
  if (search) chips.push({ key: 'q', label: `Search: ${search}`, onRemove: () => setSearch('') });
  if (catFilter !== 'ALL') chips.push({ key: 'cat', label: categories[catFilter]?.label || catFilter, onRemove: () => setCatFilter('ALL') });

  const behChips: FilterChip[] = [];
  if (behSearch) behChips.push({ key: 'bq', label: `Search: ${behSearch}`, onRemove: () => setBehSearch('') });
  if (behStatusFilter !== 'ALL') behChips.push({ key: 'bst', label: `Status: ${behStatusFilter}`, onRemove: () => setBehStatusFilter('ALL') });
  if (behRoleFilter !== 'ALL') behChips.push({ key: 'brl', label: `Role: ${behRoleFilter}`, onRemove: () => setBehRoleFilter('ALL') });

  return (
    <div className="space-y-4">
      {error && (
        <div
          className="flex items-center gap-2 px-4 py-3 rounded-xl text-[13px]"
          style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}
        >
          <AlertCircle size={15} /> <span>{error}</span>
        </div>
      )}

      {/* Sub-view Switcher inside Existing Assets Tab (No extra sidebar item) */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl p-1" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
          <button
            type="button"
            onClick={() => setViewMode('behaviour')}
            className={`px-3.5 py-1.5 rounded-lg text-[12.5px] font-medium transition-colors ${viewMode === 'behaviour' ? 'text-[#FFE5DE]' : ''}`}
            style={{
              background: viewMode === 'behaviour' ? '#A52E36' : 'transparent',
              color: viewMode === 'behaviour' ? '#FFE5DE' : 'var(--text-secondary)',
            }}
          >
            <span className="inline-flex items-center gap-1.5"><Activity size={13} /> Behaviour Intelligence</span>
          </button>
          <button
            type="button"
            onClick={() => setViewMode('inventory')}
            className={`px-3.5 py-1.5 rounded-lg text-[12.5px] font-medium transition-colors`}
            style={{
              background: viewMode === 'inventory' ? '#A52E36' : 'transparent',
              color: viewMode === 'inventory' ? '#FFE5DE' : 'var(--text-secondary)',
            }}
          >
            <span className="inline-flex items-center gap-1.5"><Server size={13} /> Registered Inventory ({assets.length})</span>
          </button>
        </div>

        {viewMode === 'behaviour' && user?.role === 'admin' && (
          <button type="button" onClick={handleBootstrap} disabled={bootstrapping} className="btn btn-ghost btn-sm">
            <RefreshCw size={13} className={bootstrapping ? 'animate-spin' : ''} />
            {bootstrapping ? 'Building Baselines…' : 'Bootstrap from Benign History'}
          </button>
        )}
      </div>

      {viewMode === 'behaviour' ? (
        <div className="space-y-4">
          {/* KPI Summary Row */}
          <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
            {[
              { label: 'Observed Assets', val: behSummary?.profiled_assets ?? 0, color: '#FFE5DE' },
              { label: 'Established Baselines', val: behSummary?.established_baselines ?? 0, color: 'var(--success)' },
              { label: 'Learning / Insufficient', val: `${behSummary?.learning_baselines ?? 0} / ${behSummary?.insufficient_history ?? 0}`, color: '#FFB29D' },
              { label: 'Drift Detected', val: behSummary?.drift_detected ?? 0, color: '#FF806A' },
              { label: 'Active Deviations', val: behSummary?.total_deviations ?? 0, color: '#E25454' },
              { label: 'Quarantined (Safe)', val: behSummary?.total_quarantined ?? 0, color: 'var(--warning)' },
            ].map((k) => (
              <div key={k.label} className="surface-card p-3.5">
                <div className="text-[11px] mb-1" style={{ color: 'var(--text-muted)' }}>{k.label}</div>
                <div className="text-[20px] font-bold font-mono tabular-nums" style={{ color: k.color }}>{k.val}</div>
              </div>
            ))}
          </div>

          <FilterToolbar
            search={behSearch}
            onSearchChange={setBehSearch}
            searchPlaceholder="Search IP, hostname, or MAC…"
            chips={behChips}
            onReset={() => { setBehSearch(''); setBehStatusFilter('ALL'); setBehRoleFilter('ALL'); setBehProvFilter('live'); }}
            onRefresh={loadBehaviour}
            matchCount={behItems.length}
            matchLabel="observed assets"
          >
            <select aria-label="Provenance" value={behProvFilter} onChange={(e) => setBehProvFilter(e.target.value)} className="form-input form-input-sm form-select w-auto">
              <option value="live">Live Traffic</option>
              <option value="pcap">Offline PCAP</option>
              <option value="all">All Provenance</option>
            </select>
            <select aria-label="Baseline Maturity" value={behStatusFilter} onChange={(e) => setBehStatusFilter(e.target.value)} className="form-input form-input-sm form-select w-auto">
              <option value="ALL">All Baselines</option>
              {['ESTABLISHED', 'LEARNING', 'INSUFFICIENT_HISTORY', 'DRIFT_DETECTED', 'STALE', 'DISABLED'].map((st) => (
                <option key={st} value={st}>{st}</option>
              ))}
            </select>
            <select aria-label="Network Role" value={behRoleFilter} onChange={(e) => setBehRoleFilter(e.target.value)} className="form-input form-input-sm form-select w-auto">
              <option value="ALL">All Roles</option>
              {['INTERNAL', 'EXTERNAL', 'LOCAL_LINK', 'MULTICAST'].map((rl) => (
                <option key={rl} value={rl}>{rl}</option>
              ))}
            </select>
          </FilterToolbar>

          <div className="surface-card overflow-hidden">
            <div className="overflow-x-auto">
              {behLoading && behItems.length === 0 ? (
                <div className="flex justify-center py-14"><Spinner size={24} /></div>
              ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Asset / Identity</th>
                      <th>Role</th>
                      <th>Baseline Maturity</th>
                      <th>Obs / Min</th>
                      <th>Peers &amp; Flows</th>
                      <th>Deviations / Drift</th>
                      <th>Alerts / Quar</th>
                      <th className="text-right">Inspect</th>
                    </tr>
                  </thead>
                  <tbody>
                    {behItems.length === 0 ? (
                      <EmptyState
                        message="No passive asset profiles recorded yet. Run authorized live capture or click 'Bootstrap from Benign History' (admin)."
                      />
                    ) : (
                      behItems.map((row) => (
                        <tr key={row.asset_key}>
                          <td>
                            <div className="font-mono text-[12.5px] inline-flex items-center gap-1.5" style={{ color: '#FFE5DE' }}>
                              {row.ip_address}
                              <CopyButton value={row.ip_address} />
                            </div>
                            <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                              {row.hostname || IDENTITY_LABEL[row.identity_confidence] || row.identity_confidence}
                              {row.mac_address ? ` · ${row.mac_address}` : ''}
                            </div>
                          </td>
                          <td><span className="badge badge-low">{row.network_role}</span></td>
                          <td>
                            <span className={`badge ${MATURITY_BADGE[row.baseline_status] || 'badge-low'}`}>
                              {row.baseline_status}
                            </span>
                            {row.baseline_version && (
                              <span className="ml-1.5 font-mono text-[10.5px]" style={{ color: 'var(--text-muted)' }}>v{row.baseline_version}</span>
                            )}
                          </td>
                          <td className="font-mono text-[12px]">{row.observation_count} / {row.min_observations}</td>
                          <td className="font-mono text-[12px]">{row.unique_peers_count} peers · {row.total_flows} flows</td>
                          <td className="font-mono text-[12px]">
                            <span style={{ color: row.deviations_count > 0 ? '#FF806A' : 'var(--text-secondary)' }}>{row.deviations_count} dev</span>
                            {' · '}
                            <span style={{ color: row.drift_score >= 0.45 ? '#E25454' : 'var(--text-muted)' }}>{row.drift_score}</span>
                          </td>
                          <td className="font-mono text-[12px]">{row.alerts_count} al · {row.quarantined_count} q</td>
                          <td className="text-right">
                            <button type="button" onClick={() => openDetail(row.ip_address)} className="btn btn-ghost btn-xs">
                              <Eye size={12} /> Inspect
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      ) : (
        /* Preserved Registered Asset Inventory View */
        <div className="space-y-4">
          <FilterToolbar
            search={search}
            onSearchChange={setSearch}
            searchPlaceholder="Search IP, hostname, or owner…"
            chips={chips}
            onReset={() => { setSearch(''); setCatFilter('ALL'); }}
            onRefresh={loadInventory}
            matchCount={filtered.length}
            matchLabel="devices"
            extraActions={
              <button type="button" onClick={() => setAddOpen(true)} className="btn btn-primary btn-sm">
                <Plus size={14} /> Add Asset
              </button>
            }
          >
            <select
              aria-label="Filter by category"
              value={catFilter}
              onChange={(e) => setCatFilter(e.target.value)}
              className="form-input form-input-sm form-select w-auto min-w-[160px]"
            >
              <option value="ALL">All Categories</option>
              {Object.entries(categories).map(([k, v]) => (
                <option key={k} value={k}>{v.label}</option>
              ))}
            </select>
          </FilterToolbar>

          <div className="surface-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>IP Address</th>
                    <th>Hostname</th>
                    <th>Category</th>
                    <th>{term('deviceImportance', displayMode)} (1–5)</th>
                    <th>Owner</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.length === 0 ? (
                    <EmptyState
                      message="No devices registered yet. Default importance (3.0) applies to unlisted hosts."
                      action={
                        <button type="button" onClick={() => setAddOpen(true)} className="btn btn-primary btn-sm">
                          <Plus size={14} /> Add First Asset
                        </button>
                      }
                    />
                  ) : (
                    filtered.map((a) => (
                      <tr key={a.id}>
                        <td className="font-mono text-[12.5px]">
                          <span className="inline-flex items-center gap-2">
                            <Server size={13} style={{ color: 'var(--brand-coral)' }} />
                            {a.ip_address}
                            <CopyButton value={a.ip_address} />
                          </span>
                        </td>
                        <td className="text-[12.5px]">{a.hostname || '—'}</td>
                        <td><span className="badge badge-brand">{categories[a.category]?.label || a.category}</span></td>
                        <td>
                          <div className="flex items-center gap-2.5">
                            <div className="w-20 h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--bg-input)' }}>
                              <div
                                className="h-full rounded-full"
                                style={{
                                  width: `${Math.min(100, (Number(a.criticality || 0) / 5) * 100)}%`,
                                  background: a.criticality >= 4 ? 'var(--brand-crimson)' : a.criticality >= 3 ? 'var(--brand-coral)' : 'var(--brand-peach)',
                                }}
                              />
                            </div>
                            <span className="font-mono text-[12px]">{a.criticality} / 5.0</span>
                          </div>
                        </td>
                        <td className="text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>{a.owner || '—'}</td>
                        <td className="text-right">
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(a)}
                            aria-label={`Remove asset ${a.ip_address}`}
                            className="btn btn-ghost btn-xs"
                            style={{ color: 'var(--danger)' }}
                          >
                            <Trash2 size={13} />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Asset Investigation Drawer */}
      <DetailDrawer
        open={!!selectedIp}
        onClose={() => { setSelectedIp(null); setDetail(null); }}
        title={`Asset Profile — ${selectedIp || ''}`}
        subtitle={detail?.profile ? `${detail.profile.network_role} · ${IDENTITY_LABEL[detail.profile.identity_confidence] || detail.profile.identity_confidence}` : 'Passive behaviour intelligence'}
        widthClass="max-w-2xl"
      >
        {detailLoading || !detail ? (
          <div className="flex justify-center py-16"><Spinner size={24} /></div>
        ) : (
          <div className="space-y-5 text-[12.5px]">
            {/* Identity & Provenance */}
            <div className="surface-card p-3.5 space-y-1.5">
              <div className="font-semibold text-[13px]" style={{ color: '#FFE5DE' }}>Identity &amp; Provenance</div>
              <div className="grid grid-cols-2 gap-2 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                <div>IP: <span className="font-mono">{detail.profile.ip_address}</span></div>
                <div>MAC: <span className="font-mono">{detail.profile.mac_address || 'Not visible'}</span></div>
                <div>Hostname: <span className="font-mono">{detail.profile.hostname || 'Not observed'}</span></div>
                <div>Criticality: <span className="font-mono">{detail.profile.criticality} / 5.0</span></div>
                <div>First Seen: {detail.profile.first_observed ? <Timestamp value={detail.profile.first_observed} className="font-mono text-[11px]" /> : '—'}</div>
                <div>Last Seen: {detail.profile.last_observed ? <Timestamp value={detail.profile.last_observed} className="font-mono text-[11px]" /> : '—'}</div>
              </div>
              {detail.profile.identity_notes && (
                <p className="text-[11px]" style={{ color: '#FFB29D' }}>{detail.profile.identity_notes}</p>
              )}
              {detail.profile.previous_ips?.length > 0 && (
                <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  Previous IPs (DHCP): <span className="font-mono">{detail.profile.previous_ips.join(', ')}</span>
                </div>
              )}
            </div>

            {/* Baseline Maturity & Analyst Controls */}
            <div className="surface-card p-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-semibold text-[13px] mr-2" style={{ color: '#FFE5DE' }}>Baseline Status</span>
                  <span className={`badge ${MATURITY_BADGE[detail.baseline?.status || 'INSUFFICIENT_HISTORY'] || 'badge-low'}`}>
                    {detail.baseline?.status || 'INSUFFICIENT_HISTORY'}
                  </span>
                  {detail.baseline?.version && (
                    <span className="ml-2 font-mono text-[11px]" style={{ color: 'var(--text-muted)' }}>
                      v{detail.baseline.version} · {detail.baseline.observation_count}/{detail.baseline.min_observations} obs
                    </span>
                  )}
                </div>
                {(user?.role === 'admin' || user?.role === 'analyst') && detail.baseline && (
                  <div className="flex flex-wrap gap-1.5">
                    <button type="button" disabled={reviewBusy} onClick={() => handleReviewAction('approve')} className="btn btn-ghost btn-xs">
                      <CheckCircle2 size={11} /> Approve
                    </button>
                    {detail.baseline.status === 'DISABLED' ? (
                      <button type="button" disabled={reviewBusy} onClick={() => handleReviewAction('enable')} className="btn btn-ghost btn-xs">Enable</button>
                    ) : (
                      <button type="button" disabled={reviewBusy} onClick={() => handleReviewAction('disable')} className="btn btn-ghost btn-xs">
                        <Ban size={11} /> Disable
                      </button>
                    )}
                    <button type="button" disabled={reviewBusy} onClick={() => handleReviewAction('reset')} className="btn btn-ghost btn-xs" style={{ color: 'var(--danger)' }}>
                      Reset
                    </button>
                  </div>
                )}
              </div>

              {/* Robust Current vs Expected (Short vs Long Window) */}
              {detail.baseline?.long_window_stats && (
                <div className="grid grid-cols-2 gap-2 text-[11px]">
                  {(['upload_bytes', 'download_bytes', 'byte_rate', 'pkt_rate', 'flow_duration_s', 'outbound_ratio'] as const).map((mk) => {
                    const ls = detail.baseline.long_window_stats[mk];
                    const ss = detail.baseline.short_window_stats?.[mk];
                    if (!ls || !ls.n) return null;
                    return (
                      <div key={mk} className="rounded-lg p-2" style={{ background: 'rgba(53,16,22,0.55)', border: '1px solid var(--border-default)' }}>
                        <div className="font-mono text-[10.5px]" style={{ color: '#FFB29D' }}>{mk}</div>
                        <div className="font-mono mt-0.5" style={{ color: '#FFE5DE' }}>
                          24h med: {ss?.median ?? '—'} · 14d med: {ls.median}
                        </div>
                        <div className="text-[10px]" style={{ color: 'var(--text-muted)' }}>
                          IQR: {ls.iqr} · MAD: {ls.mad} · P95: {ls.p95} (n={ls.n})
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Protocol & Frequent Peers */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                <div>
                  <div className="text-[11px] font-medium mb-1" style={{ color: 'var(--text-muted)' }}>Protocol Distribution</div>
                  <div className="flex flex-wrap gap-1">
                    {Object.entries(detail.baseline?.common_protocols || {}).map(([pr, cnt]) => (
                      <span key={pr} className="badge badge-brand font-mono text-[10.5px]">{pr}: {String(cnt)}</span>
                    ))}
                    {Object.keys(detail.baseline?.common_protocols || {}).length === 0 && (
                      <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>No established protocols yet</span>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] font-medium mb-1" style={{ color: 'var(--text-muted)' }}>Frequent Communication Peers</div>
                  <div className="flex flex-wrap gap-1">
                    {(detail.profile.top_peers || []).slice(0, 6).map((p: any) => (
                      <span key={p.peer_ip} className="badge badge-low font-mono text-[10.5px]">{p.peer_ip} ({p.flows})</span>
                    ))}
                    {(detail.profile.top_peers || []).length === 0 && (
                      <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>None observed</span>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Behaviour Deviations */}
            <div className="surface-card p-3.5 space-y-2">
              <div className="font-semibold text-[13px] flex items-center gap-1.5" style={{ color: '#FFE5DE' }}>
                <ShieldAlert size={13} style={{ color: '#FF806A' }} /> Behaviour Deviations ({detail.deviations.length})
              </div>
              {detail.deviations.length === 0 ? (
                <p className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                  No behavioural deviations recorded. Deviation alone never confirms an attack.
                </p>
              ) : (
                <div className="space-y-2 max-h-48 overflow-y-auto">
                  {detail.deviations.map((d: any) => (
                    <div key={d.id} className="rounded-lg p-2.5 text-[11.5px]" style={{ background: 'rgba(165,46,54,0.14)', border: '1px solid rgba(226,84,84,0.3)' }}>
                      <div className="flex items-center justify-between gap-2">
                        <strong style={{ color: '#FF806A' }}>{d.deviation_type}</strong>
                        <span className={`badge ${CONF_BADGE[d.evidence_confidence] || 'badge-low'}`}>{d.evidence_confidence}</span>
                      </div>
                      <div className="font-mono text-[10.5px] mt-0.5" style={{ color: '#FFB29D' }}>
                        Observed: {d.observed_value} · Expected: {d.expected_range} · Mag: {d.deviation_magnitude} (n={d.sample_count})
                      </div>
                      <p className="mt-1 text-[11px]" style={{ color: 'var(--text-secondary)' }}>{d.explanation}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Version History & Rollback */}
            {detail.version_history?.length > 0 && (
              <div className="surface-card p-3.5 space-y-2">
                <div className="font-semibold text-[13px] flex items-center gap-1.5" style={{ color: '#FFE5DE' }}>
                  <History size={13} style={{ color: '#FFB29D' }} /> Baseline Version History
                </div>
                <div className="space-y-1 max-h-36 overflow-y-auto text-[11px]">
                  {detail.version_history.map((v: any) => (
                    <div key={v.id} className="flex items-center justify-between gap-2 py-1" style={{ borderBottom: '1px solid var(--border-default)' }}>
                      <span className="font-mono">
                        v{v.version} · {v.status} · {v.change_reason} ({v.actor})
                      </span>
                      {(user?.role === 'admin' || user?.role === 'analyst') && (
                        <button type="button" disabled={reviewBusy} onClick={() => handleReviewAction('rollback', v.version)} className="btn btn-ghost btn-xs">
                          <RotateCcw size={10} /> Rollback
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Related Alerts & Incidents */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="surface-card p-3">
                <div className="font-semibold text-[12px] mb-1.5" style={{ color: '#FFE5DE' }}>Related Alerts ({detail.alerts?.length || 0})</div>
                {(detail.alerts || []).slice(0, 5).map((a: any) => (
                  <div key={a.id} className="text-[11px] font-mono py-0.5 flex justify-between">
                    <span className="truncate">{a.attack_type || 'Alert'}</span>
                    <span style={{ color: '#FF806A' }}>{a.risk_score}</span>
                  </div>
                ))}
                {(detail.alerts || []).length === 0 && <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>None</div>}
              </div>
              <div className="surface-card p-3">
                <div className="font-semibold text-[12px] mb-1.5" style={{ color: '#FFE5DE' }}>Related Incidents ({detail.incidents?.length || 0})</div>
                {(detail.incidents || []).slice(0, 5).map((i: any) => (
                  <div key={i.id} className="text-[11px] font-mono py-0.5 flex justify-between">
                    <span className="truncate">#{i.id} {i.title}</span>
                    <span style={{ color: '#FFB29D' }}>{i.status}</span>
                  </div>
                ))}
                {(detail.incidents || []).length === 0 && <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>None</div>}
              </div>
            </div>
          </div>
        )}
      </DetailDrawer>

      {/* Add Asset Drawer (preserved) */}
      <DetailDrawer
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title="Add Network Asset"
        subtitle="Sets Device Importance (10% weight in Risk Score)"
        widthClass="max-w-md"
      >
        <form onSubmit={addAsset} className="space-y-4">
          <div>
            <label htmlFor="asset-ip" className="block text-[12px] font-medium mb-1.5" style={{ color: 'var(--text-secondary)' }}>
              IP Address *
            </label>
            <input id="asset-ip" value={ip} onChange={(e) => setIp(e.target.value)} required placeholder="10.0.0.5" className="form-input font-mono" />
          </div>
          <div>
            <label htmlFor="asset-host" className="block text-[12px] font-medium mb-1.5" style={{ color: 'var(--text-secondary)' }}>
              Hostname
            </label>
            <input id="asset-host" value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="db-prod-01" className="form-input" />
          </div>
          <div>
            <label htmlFor="asset-cat" className="block text-[12px] font-medium mb-1.5" style={{ color: 'var(--text-secondary)' }}>
              Device Category
            </label>
            <select id="asset-cat" value={category} onChange={(e) => setCategory(e.target.value)} className="form-input form-select">
              {Object.entries(categories).map(([k, v]) => (
                <option key={k} value={k}>{v.label} (importance {v.criticality}/5)</option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="asset-owner" className="block text-[12px] font-medium mb-1.5" style={{ color: 'var(--text-secondary)' }}>
              Owner / Team
            </label>
            <input id="asset-owner" value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="SOC / Infrastructure" className="form-input" />
          </div>
          <div className="flex justify-end gap-2 pt-3" style={{ borderTop: '1px solid var(--border-default)' }}>
            <button type="button" onClick={() => setAddOpen(false)} className="btn btn-ghost btn-sm">Cancel</button>
            <button type="submit" disabled={busy} className="btn btn-primary btn-sm">{busy ? 'Saving…' : 'Save Asset'}</button>
          </div>
        </form>
      </DetailDrawer>

      <ConfirmDialog
        open={!!deleteTarget}
        title="Remove asset?"
        message={`Remove ${deleteTarget?.ip_address} from the asset inventory? Default device importance (3.0) will apply to future events involving this IP.`}
        confirmLabel="Remove Asset"
        variant="danger"
        busy={busy}
        onConfirm={confirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
