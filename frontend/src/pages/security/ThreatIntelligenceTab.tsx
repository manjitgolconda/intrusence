import { useState, useEffect, useCallback } from 'react';
import {
  ShieldCheck, Database, Radar, RefreshCw, Upload, CheckCircle2,
  AlertCircle, Activity, Cpu, Lock
} from 'lucide-react';
import client from '../../api/client';
import { Spinner } from '../../components/shared';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../components/ui/ToastContext';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import InfoTooltip from '../../components/ui/InfoTooltip';
import { formatDecision } from '../../utils/terminology';
import { useUserPreferences } from '../../hooks/useFilters';
import { wsHub } from '../../services/wsHub';

const STATUS_BADGE: Record<string, string> = {
  READY: 'badge-success',
  READY_ANONYMOUS: 'badge-success',
  READY_AUTHENTICATED: 'badge-success',
  LIVE_RUNNING: 'badge-success',
  LOG_TAILING: 'badge-success',
  INSTALLED: 'badge-info',
  OFFLINE_PCAP: 'badge-info',
  READY_OFFLINE_PCAP: 'badge-info',
  CACHE_ONLY: 'badge-medium',
  UNCONFIGURED: 'badge-low',
  UNAVAILABLE: 'badge-low',
  DISABLED: 'badge-low',
  UNAVAILABLE_ERR: 'badge-critical',
  CIRCUIT_OPEN: 'badge-high',
  RATE_LIMITED: 'badge-medium',
  OPTIONAL_NOT_INSTALLED: 'badge-low',
};

export default function ThreatIntelligenceTab() {
  const { user } = useAuth();
  const { notify } = useToast();
  const { displayMode } = useUserPreferences();

  const [stats, setStats] = useState<any>(null);
  const [indicators, setIndicators] = useState<any[]>([]);
  const [sensorDetails, setSensorDetails] = useState<any>(null);
  const [sensorAlerts, setSensorAlerts] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [importText, setImportText] = useState('');
  const [feedVer, setFeedVer] = useState('manual-v1');
  const [importing, setImporting] = useState(false);
  const [testingProvider, setTestingProvider] = useState<string | null>(null);
  const [syncingThreatFox, setSyncingThreatFox] = useState(false);
  const [togglingWorker, setTogglingWorker] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [sRes, iRes, senRes, alRes] = await Promise.allSettled([
        client.get('/intelligence/statistics', { timeout: 35000 }),
        client.get('/intelligence/indicators', {
          params: { indicator_type: typeFilter, search: search || undefined, limit: 100 },
          timeout: 15000,
        }),
        client.get('/intelligence/sensors/status', { timeout: 35000 }),
        client.get('/intelligence/sensors/alerts', { params: { limit: 20 }, timeout: 15000 }),
      ]);
      if (sRes.status === 'fulfilled') {
        setStats(sRes.value.data);
        setError(null);
      } else {
        setError((sRes.reason as any)?.response?.data?.detail || 'Failed to load threat intelligence statistics (check backend/WSL2 latency).');
      }
      if (iRes.status === 'fulfilled') {
        setIndicators(iRes.value.data?.items || []);
      }
      if (senRes.status === 'fulfilled') {
        setSensorDetails(senRes.value.data);
      }
      if (alRes.status === 'fulfilled') {
        setSensorAlerts(alRes.value.data?.items || []);
      }
    } finally {
      setLoading(false);
    }
  }, [typeFilter, search]);

  const handleToggleSensorWorker = async (action: 'start' | 'stop') => {
    setTogglingWorker(true);
    try {
      await client.post(`/intelligence/sensors/worker/${action}`);
      notify(`Sensor ingestion worker ${action === 'start' ? 'started' : 'stopped'}.`, 'success');
      await loadAll();
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Sensor worker control requires admin role.', 'error');
    } finally {
      setTogglingWorker(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  // Real-time refresh when background enrichment worker finishes an event
  useEffect(() => {
    const unsub = wsHub.subscribe('enrichment', () => {
      loadAll();
    });
    return () => {
      unsub();
    };
  }, [loadAll]);

  const handleSyncThreatFox = async () => {
    setSyncingThreatFox(true);
    try {
      const r = await client.post('/intelligence/providers/threatfox/sync', null, {
        params: { days: 1, limit: 250 },
      });
      if (r.data?.ok) {
        notify(
          `ThreatFox sync: ${r.data.inserted} new, ${r.data.updated} updated (${r.data.total_available} available).`,
          'success'
        );
      } else {
        notify(`ThreatFox sync failed: ${r.data?.error || r.data?.status}`, 'error');
      }
      await loadAll();
    } catch (e: any) {
      notify(e.response?.data?.detail || 'ThreatFox sync requires analyst or admin role.', 'error');
    } finally {
      setSyncingThreatFox(false);
    }
  };

  const handleTest = async (name: string) => {
    setTestingProvider(name);
    try {
      const r = await client.post(`/intelligence/providers/${name}/test`);
      const extra = [
        r.data.response_status ? `HTTP ${r.data.response_status}` : null,
        r.data.daily_budget_remaining != null ? `budget ${r.data.daily_budget_remaining}/${r.data.daily_budget}` : null,
      ].filter(Boolean).join(', ');
      notify(`${name}: ${r.data.message}${extra ? ` (${extra})` : ''}`, r.data.ok ? 'success' : 'info');
      await loadAll();
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Connectivity test requires admin role.', 'error');
    } finally {
      setTestingProvider(null);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importText.trim()) return;
    setImporting(true);
    try {
      const trimmed = importText.trim();
      let payload: any;
      if (trimmed.startsWith('[')) {
        payload = { records: JSON.parse(trimmed), feed_version: feedVer || 'json-import' };
      } else {
        payload = { csv_text: trimmed, feed_version: feedVer || 'csv-import' };
      }
      const r = await client.post('/intelligence/indicators/import', payload);
      notify(`Imported ${r.data.inserted} new, ${r.data.updated} updated (${r.data.rejected} rejected).`, 'success');
      setImportText('');
      await loadAll();
    } catch (err: any) {
      notify(err.response?.data?.detail || 'Invalid JSON/CSV format or insufficient role.', 'error');
    } finally {
      setImporting(false);
    }
  };

  if (loading && !stats) return <div className="flex justify-center py-20"><Spinner size={28} /></div>;

  const providers: any[] = stats?.providers || [];
  const cache = stats?.cache || {};
  const worker = stats?.worker || {};
  const sensors = stats?.sensors || {};

  return (
    <div className="space-y-5">
      {error && (
        <div className="flex items-center gap-2 p-3.5 rounded-xl text-[13px]" style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}>
          <AlertCircle size={15} /> {error}
        </div>
      )}

      {/* KPI Summary Row (Real Backend Data Only) */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-7 gap-3">
        <KpiCard label="Configured Providers" value={`${stats?.providers_configured ?? 0} / ${stats?.providers_total ?? 0}`} icon={<ShieldCheck size={15} />} />
        <KpiCard label="Available Providers" value={String(stats?.providers_available ?? 0)} icon={<CheckCircle2 size={15} style={{ color: 'var(--success)' }} />} />
        <KpiCard label="Active Local IOCs" value={String(stats?.active_iocs ?? 0)} icon={<Database size={15} />} />
        <KpiCard label="IOC / Rep Matches" value={String(stats?.actual_ioc_matches ?? 0)} icon={<CheckCircle2 size={15} style={{ color: 'var(--brand-peach)' }} />} />
        <KpiCard label="Enriched Events" value={String(stats?.enriched_events ?? 0)} icon={<Activity size={15} />} />
        <KpiCard label="TI/Sig Detections" value={String(stats?.intelligence_supported_detections ?? 0)} icon={<Radar size={15} style={{ color: 'var(--brand-coral)' }} />} />
        <KpiCard label="Remaining Unknown" value={String(stats?.remaining_unknown_anomalies ?? 0)} icon={<Cpu size={15} style={{ color: 'var(--warning)' }} />} />
      </div>

      {/* Mode & Cache Status Bar */}
      <div className="surface-card px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-[12.5px]">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <Lock size={13} style={{ color: stats?.local_only ? 'var(--warning)' : 'var(--success)' }} />
            Mode:{' '}
            <strong style={{ color: 'var(--text-primary)' }}>
              {stats?.local_only ? 'Local-Only (No External Lookups)' : 'Local + Eligible Public Lookups'}
            </strong>
            <InfoTooltip text="Private IPs, loopback, link-local, multicast, internal hostnames, and payloads are strictly blocked from external APIs." />
          </span>
          <span style={{ color: 'var(--text-muted)' }}>
            Cache: <strong className="font-mono" style={{ color: 'var(--brand-peach)' }}>{cache.hit_rate_pct ?? 0}%</strong> hit ({cache.entries ?? 0} entries, {cache.hits ?? 0} hits / {cache.misses ?? 0} misses)
          </span>
          <span style={{ color: 'var(--text-muted)' }}>
            Worker Queue: <strong className="font-mono" style={{ color: 'var(--text-primary)' }}>{worker.queue_depth ?? 0}</strong> · Processed: <strong className="font-mono">{stats?.observability?.processed_jobs_total ?? worker.processed_total ?? 0}</strong>
          </span>
        </div>
        <button type="button" onClick={loadAll} className="btn btn-ghost btn-xs">
          <RefreshCw size={12} /> Refresh
        </button>
      </div>

      {/* Pipeline Observability Breakdown (Genuine Backend Counters) */}
      {stats?.observability && (
        <div className="surface-card p-4 space-y-3 text-[12px]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[13.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
              <Activity size={14} style={{ color: 'var(--brand-coral)' }} /> Intelligence Pipeline Observability
            </h3>
            <span className="text-[11px] font-mono" style={{ color: 'var(--text-muted)' }}>
              DB Jobs Avg Latency: {stats.observability.jobs_db?.avg_latency_ms ?? 0} ms · Conflicting: {stats.observability.conflicting_evidence ?? 0}
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2.5">
            {[
              { label: 'Eligible Flows', val: stats.observability.eligible_observations ?? 0 },
              { label: 'Pending / Queued', val: `${stats.observability.pending_enrichment ?? 0} / ${stats.observability.queued_jobs ?? 0}` },
              { label: 'Jobs (Sess / DB)', val: `${stats.observability.processed_jobs_session ?? 0} / ${stats.observability.processed_jobs_total ?? 0}` },
              { label: 'Traffic Lookups', val: `${stats.observability.traffic_lookups_ok ?? 0} / ${stats.observability.traffic_lookups_failed ?? 0}` },
              { label: 'Conn Tests', val: stats.observability.connectivity_tests_total ?? 0 },
              { label: 'Skipped Lookups', val: stats.observability.skipped_lookups ?? 0 },
              { label: 'IOCs (Act / Exp)', val: `${stats.observability.active_iocs ?? 0} / ${stats.observability.expired_iocs ?? 0}` },
              { label: 'Matched / Conflict', val: `${stats.observability.matched_evidence ?? 0} / ${stats.observability.conflicting_evidence ?? 0}` },
            ].map((item) => (
              <div key={item.label} className="rounded-lg px-2.5 py-2" style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border-default)' }}>
                <div className="text-[10.5px] truncate" style={{ color: 'var(--text-muted)' }}>{item.label}</div>
                <div className="text-[13.5px] font-mono font-semibold tabular-nums mt-0.5" style={{ color: 'var(--text-primary)' }}>{item.val}</div>
              </div>
            ))}
          </div>
          {Object.keys(stats.observability.skipped_reasons || {}).length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>Skip reasons:</span>
              {Object.entries(stats.observability.skipped_reasons).map(([reason, cnt]) => (
                <span key={reason} className="badge badge-low font-mono text-[10.5px]">
                  {reason}: {String(cnt)}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Provider Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {providers.map((p) => (
          <div key={p.name} className="surface-card p-4 space-y-2.5 text-[12.5px]">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>{p.display_name}</h3>
                <div className="text-[11px] font-mono" style={{ color: 'var(--text-muted)' }}>
                  {p.supported_types.join(', ')} · lineage: {p.feed_lineage}
                </div>
              </div>
              <span className={`badge ${STATUS_BADGE[p.status] || 'badge-low'}`}>{p.status}</span>
            </div>
            <div className="text-[11.5px] space-y-0.5" style={{ color: 'var(--text-secondary)' }}>
              {p.access_mode_label && (
                <div>Access Mode: <span className="font-mono" style={{ color: 'var(--brand-peach)' }}>{p.access_mode_label}</span></div>
              )}
              <div>
                API Key:{' '}
                {p.access_mode === 'ANONYMOUS_COMMUNITY'
                  ? 'Not required'
                  : p.requires_api_key || p.api_key_required
                    ? (p.configured || p.api_key_configured ? 'Configured (hidden)' : 'Not configured')
                    : 'Not required (local)'}
              </div>
              <div>Last Successful Lookup: {p.last_lookup ? <Timestamp value={p.last_lookup} className="font-mono text-[11px]" /> : '—'}</div>
              <div>Last Traffic Lookup: {p.last_traffic_lookup ? <Timestamp value={p.last_traffic_lookup} className="font-mono text-[11px]" /> : '—'}</div>
              <div>Last Conn Test: {p.last_connectivity_test ? <Timestamp value={p.last_connectivity_test} className="font-mono text-[11px]" /> : '—'}</div>
              <div>Last Sync: {p.last_sync ? <Timestamp value={p.last_sync} className="font-mono text-[11px]" /> : '—'}</div>
              {(p.traffic_lookups_ok > 0 || p.traffic_lookups_failed > 0 || p.skipped_lookups > 0 || p.avg_latency_ms > 0) && (
                <div className="font-mono text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  Traffic OK/Fail/Skip: {p.traffic_lookups_ok ?? 0}/{p.traffic_lookups_failed ?? 0}/{p.skipped_lookups ?? 0} · Lat: {p.avg_latency_ms ?? 0} ms
                </div>
              )}
              {p.daily_budget != null && p.daily_budget > 0 && (
                <div>Daily Budget: <span className="font-mono">{p.daily_budget_remaining ?? p.daily_budget} / {p.daily_budget}</span></div>
              )}
              {p.cache_enabled != null && (
                <div>Cache: <span className="font-mono">{p.cache_enabled ? 'Enabled' : 'Disabled'}</span></div>
              )}
              {p.quota_remaining != null && <div>Quota Remaining: <span className="font-mono">{p.quota_remaining}</span></div>}
              {p.last_error && <div className="truncate" style={{ color: 'var(--danger)' }}>Last Error: {p.last_error}</div>}
            </div>
            {(user?.role === 'admin' || (p.name === 'threatfox' && p.configured && user?.role === 'analyst')) && (
              <div className="pt-1 flex flex-wrap gap-2">
                {user?.role === 'admin' && (
                  <button type="button" disabled={testingProvider === p.name} onClick={() => handleTest(p.name)} className="btn btn-ghost btn-xs">
                    {testingProvider === p.name ? 'Testing…' : 'Test Connectivity'}
                  </button>
                )}
                {p.name === 'threatfox' && p.configured && (user?.role === 'admin' || user?.role === 'analyst') && (
                  <button type="button" disabled={syncingThreatFox} onClick={handleSyncThreatFox} className="btn btn-primary btn-xs">
                    {syncingThreatFox ? 'Syncing…' : 'Sync ThreatFox IOCs'}
                  </button>
                )}
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Network Security Sensors (Suricata & Zeek Passive IDS) */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <Radar size={15} style={{ color: 'var(--brand-coral)' }} /> Network Security Sensors (Optional Passive IDS)
          </h3>
          {user?.role === 'admin' && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={togglingWorker || sensorDetails?.worker?.running}
                onClick={() => handleToggleSensorWorker('start')}
                className="btn btn-ghost btn-xs"
              >
                Start Log Tailer
              </button>
              <button
                type="button"
                disabled={togglingWorker || !sensorDetails?.worker?.running}
                onClick={() => handleToggleSensorWorker('stop')}
                className="btn btn-ghost btn-xs"
              >
                Stop Log Tailer
              </button>
            </div>
          )}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {['suricata', 'zeek'].map((sk) => {
            const s = sensorDetails?.sensors?.[sk] || sensors[sk] || {};
            return (
              <div key={sk} className="surface-card p-4 space-y-2 text-[12px]">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h4 className="text-[14px] font-semibold capitalize" style={{ color: 'var(--text-primary)' }}>
                      {sk} Passive Sensor
                    </h4>
                    <div className="text-[11px] font-mono" style={{ color: 'var(--text-muted)' }}>
                      Install: {s.install_mode || 'NOT_INSTALLED'} · Mode: {s.operating_mode || 'UNAVAILABLE'} · Scope: {s.monitoring_scope || 'UNAVAILABLE'}
                    </div>
                  </div>
                  <span className={`badge ${STATUS_BADGE[s.status] || 'badge-low'}`}>{s.status || 'OPTIONAL_NOT_INSTALLED'}</span>
                </div>
                <p className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>{s.note}</p>
                <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11.5px] pt-1" style={{ color: 'var(--text-secondary)', borderTop: '1px solid var(--border-default)' }}>
                  <div>Version: <span className="font-mono">{s.version || '—'}</span></div>
                  <div>Running: <span className="font-mono">{s.running_label || (s.running ? 'Yes (Log Tailing)' : 'No')}</span></div>
                  <div>Interface: <span className="font-mono">{s.monitoring_interface || '—'}</span></div>
                  <div>Ruleset: <span className="font-mono">{s.ruleset_version || '—'}</span></div>
                  {(s.wsl_distro || s.binary_path) && (
                    <div className="col-span-2 truncate" title={s.binary_path || ''}>
                      Runtime: <span className="font-mono">{s.wsl_distro ? `WSL2 ${s.wsl_distro}` : 'Native'}{s.binary_path ? ` · ${s.binary_path}` : ''}</span>
                    </div>
                  )}
                  <div>Correlated: <span className="font-mono" style={{ color: 'var(--success)' }}>{s.correlated_alerts ?? 0}</span></div>
                  <div>Unmatched: <span className="font-mono" style={{ color: 'var(--warning)' }}>{s.unmatched_alerts ?? 0}</span></div>
                  <div>Errors: <span className="font-mono" style={{ color: (s.processing_errors ?? 0) > 0 ? 'var(--danger)' : 'var(--text-secondary)' }}>{s.processing_errors ?? 0}</span></div>
                  <div>RSS / Lat: <span className="font-mono">{s.process_rss_mb ?? '—'} MB · {s.avg_ingest_latency_ms ?? 0} ms</span></div>
                  <div className="col-span-2">
                    Last Event: {s.last_event_at ? <Timestamp value={s.last_event_at} className="font-mono text-[11px]" /> : '—'}
                  </div>
                </div>
                {s.last_error && <div className="text-[11px] truncate" style={{ color: 'var(--danger)' }}>Error: {s.last_error}</div>}
              </div>
            );
          })}
        </div>

        {sensorAlerts.length > 0 && (
          <div className="surface-card overflow-hidden">
            <div className="px-4 py-2.5 text-[13px] font-semibold" style={{ borderBottom: '1px solid var(--border-default)', color: 'var(--text-primary)' }}>
              Recent Sensor Alerts &amp; Observations ({sensorAlerts.length})
            </div>
            <div className="overflow-x-auto max-h-64">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Sensor</th>
                    <th>Match</th>
                    <th>Endpoints</th>
                    <th>Signature / Observation</th>
                    <th>Severity</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {sensorAlerts.map((a) => (
                    <tr key={a.id}>
                      <td><span className="badge badge-brand capitalize">{a.sensor}</span></td>
                      <td>
                        <span className={`badge ${a.correlated ? 'badge-success' : 'badge-medium'}`}>
                          {a.correlated ? `Event #${a.event_id}` : 'Unmatched'}
                        </span>
                      </td>
                      <td className="font-mono text-[11.5px]">{a.src_ip}:{a.src_port ?? '*'} → {a.dst_ip}:{a.dst_port ?? '*'}</td>
                      <td className="text-[11.5px] max-w-xs truncate" title={a.signature_desc}>{a.signature_desc}</td>
                      <td><span className="badge badge-low">{a.severity}</span></td>
                      <td><Timestamp value={a.timestamp} className="font-mono text-[11px] whitespace-nowrap" /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Recent Intelligence / Signature Correlated Detections */}
      {stats?.recent_enriched?.length > 0 && (
        <div className="surface-card overflow-hidden">
          <div className="px-5 py-3.5" style={{ borderBottom: '1px solid var(--border-default)' }}>
            <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              Recent Intelligence-Supported Detections
            </h3>
          </div>
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Endpoints</th>
                  <th>Original ML</th>
                  <th>Enriched Decision</th>
                  <th>Evidence</th>
                  <th>Risk (Orig → Enh)</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {stats.recent_enriched.map((r: any) => (
                  <tr key={r.event_id}>
                    <td className="font-mono">#{r.event_id}</td>
                    <td className="font-mono text-[12px]">{r.source_ip} → {r.destination_ip}</td>
                    <td><span className="badge badge-low">{formatDecision(r.original_ml_decision, displayMode)}</span></td>
                    <td><span className="badge badge-brand">{formatDecision(r.enriched_decision, displayMode)}</span></td>
                    <td><span className="badge badge-medium">{r.evidence_strength}</span></td>
                    <td className="font-mono">{r.original_risk_score} → {r.enhanced_risk_score ?? r.original_risk_score}</td>
                    <td><Timestamp value={r.updated_at} className="font-mono text-[11.5px]" /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Local IOC Database Browser & Import */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 surface-card overflow-hidden">
          <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-2" style={{ borderBottom: '1px solid var(--border-default)' }}>
            <h3 className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              Local IOC Database ({indicators.length})
            </h3>
            <div className="flex items-center gap-2">
              <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="form-input form-input-sm form-select w-auto">
                {['ALL', 'ip', 'ip_port', 'domain', 'url', 'sha256', 'md5'].map((t) => (
                  <option key={t} value={t}>{t === 'ALL' ? 'All Types' : t}</option>
                ))}
              </select>
              <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search IOC…" className="form-input form-input-sm w-40" />
            </div>
          </div>
          <div className="overflow-x-auto max-h-80">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Indicator</th>
                  <th>Category</th>
                  <th>Provider</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {indicators.length === 0 ? (
                  <tr><td colSpan={5} className="text-center py-8 text-[12.5px]" style={{ color: 'var(--text-muted)' }}>No local IOCs imported yet.</td></tr>
                ) : (
                  indicators.map((i) => (
                    <tr key={i.id}>
                      <td><span className="badge badge-low">{i.indicator_type}</span></td>
                      <td className="font-mono text-[12px] break-all">{i.indicator_value}</td>
                      <td className="text-[12px]">{i.threat_category}{i.malware_family ? ` (${i.malware_family})` : ''}</td>
                      <td className="font-mono text-[11.5px]">{i.provider}</td>
                      <td><span className={`badge ${i.status === 'ACTIVE' ? 'badge-success' : 'badge-low'}`}>{i.status}</span></td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {(user?.role === 'admin' || user?.role === 'analyst') && (
          <form onSubmit={handleImport} className="lg:col-span-5 surface-card p-4 space-y-3 text-[12.5px]">
            <h3 className="text-[14px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
              <Upload size={14} style={{ color: 'var(--brand-coral)' }} /> Import Local IOC Feed
            </h3>
            <p className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
              Paste JSON array or CSV (`indicator_type,indicator_value,threat_category,malware_family,provider`). Works fully offline.
            </p>
            <input value={feedVer} onChange={(e) => setFeedVer(e.target.value)} placeholder="Feed version label" className="form-input form-input-sm" />
            <textarea
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              rows={7}
              placeholder='[{"indicator_type":"ip_port","indicator_value":"203.0.113.5:8443","threat_category":"botnet_cc","malware_family":"Example"}]'
              className="form-input font-mono text-[11.5px]"
            />
            <button type="submit" disabled={importing || !importText.trim()} className="btn btn-primary btn-sm">
              {importing ? 'Importing…' : 'Validate & Import IOCs'}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

function KpiCard({ label, value, icon }: { label: string; value: string; icon: React.ReactNode }) {
  return (
    <div className="surface-card p-3.5">
      <div className="flex items-center justify-between text-[11px] mb-1.5" style={{ color: 'var(--text-muted)' }}>
        <span className="truncate">{label}</span>
        <span style={{ color: 'var(--brand-peach)' }}>{icon}</span>
      </div>
      <div className="text-[20px] font-bold font-mono tabular-nums" style={{ color: 'var(--text-primary)' }}>{value}</div>
    </div>
  );
}
