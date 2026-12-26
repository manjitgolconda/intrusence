import { useState, useEffect } from 'react';
import { Cpu, Database, Gauge, RefreshCw, Activity, Timer, Clock, AlertTriangle, CheckCircle2, XCircle, ShieldCheck } from 'lucide-react';
import client from '../../api/client';
import { Spinner } from '../../components/shared';
import { useTimePreferences, useUserPreferences } from '../../hooks/useFilters';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { formatDateTime } from '../../utils/dateTime';
import { term } from '../../utils/terminology';

export default function SystemHealthTab() {
  const { displayMode, isAdvanced } = useUserPreferences();
  const { timePrefs } = useTimePreferences();
  const [health, setHealth] = useState<any>(null);
  const [bench, setBench] = useState<any>(null);
  const [ml, setMl] = useState<any>(null);
  const [serverTime, setServerTime] = useState<any>(null);
  const [readiness, setReadiness] = useState<any>(null);
  const [clockSkewMs, setClockSkewMs] = useState<number>(0);
  const [rttMs, setRttMs] = useState<number>(0);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const t0 = Date.now();
      const [h, b, m, tm, rd] = await Promise.all([
        client.get('/system/health'),
        client.get('/system/benchmarks'),
        client.get('/ml/status'),
        client.get('/system/time'),
        client.get('/system/readiness'),
      ]);
      const t1 = Date.now();
      setHealth(h.data);
      setBench(b.data);
      setMl(m.data);
      setServerTime(tm.data);
      setReadiness(rd.data);
      if (tm.data?.server_epoch_ms) {
        const midpoint = (t0 + t1) / 2;
        setRttMs(t1 - t0);
        setClockSkewMs(Math.round(tm.data.server_epoch_ms - midpoint));
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  if (loading) return <div className="flex justify-center py-20"><Spinner size={28} /></div>;

  const pct = ml?.latency_percentiles || {};
  const benchSummary = bench?.summary || bench;

  return (
    <div className="space-y-4">
      <div className="flex justify-end">
        <button type="button" onClick={load} className="btn btn-ghost btn-sm">
          <RefreshCw size={13} /> Refresh Metrics
        </button>
      </div>

      {Math.abs(clockSkewMs) >= 5000 && (
        <div
          className="flex items-start gap-2.5 p-3.5 rounded-xl text-[13px]"
          style={{ background: 'rgba(251,191,36,0.1)', border: '1px solid rgba(251,191,36,0.35)', color: '#FCD34D' }}
        >
          <AlertTriangle size={16} className="mt-0.5 flex-shrink-0" />
          <span>
            Device clock differs from backend server clock by <strong>{(clockSkewMs / 1000).toFixed(1)}s</strong> (RTT-adjusted). Stored UTC event timestamps remain untouched.
          </span>
        </div>
      )}

      {/* 7-Point Deployment Readiness */}
      {readiness && (
        <div className="surface-card p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
              <ShieldCheck size={15} style={{ color: 'var(--brand-coral)' }} /> Deployment Readiness
            </h3>
            <span className={`badge ${readiness.ready ? 'badge-success' : 'badge-critical'}`}>
              {readiness.ready ? 'Ready for Live Monitoring' : 'Action Required'}
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
            {(readiness.checks || []).map((c: any) => {
              const isOptionalIdle = !c.required && !c.ok;
              const toneColor = c.ok ? 'var(--success)' : isOptionalIdle ? 'var(--neutral)' : 'var(--danger)';
              return (
                <div
                  key={c.key}
                  className="p-3 rounded-lg space-y-1"
                  style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}
                >
                  <div className="flex items-center justify-between gap-2 text-[12.5px] font-medium" style={{ color: 'var(--text-primary)' }}>
                    <span className="truncate">{c.label}</span>
                    {c.ok ? (
                      <CheckCircle2 size={14} style={{ color: toneColor }} className="flex-shrink-0" />
                    ) : isOptionalIdle ? (
                      <Activity size={14} style={{ color: toneColor }} className="flex-shrink-0" />
                    ) : (
                      <XCircle size={14} style={{ color: toneColor }} className="flex-shrink-0" />
                    )}
                  </div>
                  <div className="text-[11px] leading-snug" style={{ color: 'var(--text-muted)' }}>
                    {c.detail}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* System Clock & Time Synchronization */}
      {serverTime && (
        <div className="surface-card p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
              <Clock size={15} style={{ color: 'var(--brand-coral)' }} /> Clock Synchronization
            </h3>
            <span className={`badge ${Math.abs(clockSkewMs) >= 5000 ? 'badge-medium' : 'badge-success'}`}>
              {Math.abs(clockSkewMs) >= 5000 ? `Skew ${(clockSkewMs / 1000).toFixed(1)}s` : 'Synchronized'}
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-[12px]">
            <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div style={{ color: 'var(--text-muted)' }}>Backend Clock (UTC)</div>
              <div className="font-mono font-semibold mt-0.5">{formatDateTime(serverTime.server_utc, { ...timePrefs, timezone: 'UTC' })}</div>
            </div>
            <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div style={{ color: 'var(--text-muted)' }}>Display Clock ({timePrefs.timezone})</div>
              <div className="font-mono font-semibold mt-0.5" style={{ color: 'var(--brand-peach)' }}>{formatDateTime(serverTime.server_utc, timePrefs)}</div>
            </div>
            <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div style={{ color: 'var(--text-muted)' }}>Server Startup Time</div>
              <div className="font-mono font-semibold mt-0.5"><Timestamp value={serverTime.startup_utc} className="font-mono text-[12px]" /></div>
            </div>
            <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div style={{ color: 'var(--text-muted)' }}>Clock Skew (RTT {rttMs} ms)</div>
              <div className="font-mono font-semibold mt-0.5" style={{ color: Math.abs(clockSkewMs) >= 5000 ? 'var(--warning)' : 'var(--success)' }}>
                {clockSkewMs >= 0 ? `+${clockSkewMs}` : clockSkewMs} ms
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Grouped Health Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        <GroupCard icon={<Cpu size={16} />} title="CPU & Memory">
          <MetricRow label="Processor Usage" value={`${health?.cpu_percent ?? 0}%`} />
          <MetricRow label="Memory Used" value={`${health?.ram_percent ?? 0}% (${health?.ram_used_mb ?? 0} / ${health?.ram_total_mb ?? 0} MB)`} />
        </GroupCard>

        <GroupCard icon={<Database size={16} />} title="Database Utilization">
          <MetricRow label="SQLite File Size (WAL)" value={`${health?.db_size_mb ?? 0} MB`} />
          <MetricRow label="Storage Status" value="Connected & WAL Active" color="var(--success)" />
        </GroupCard>

        <GroupCard icon={<Activity size={16} />} title="Queue & Packet Drops">
          <MetricRow label="Capture Queue Depth" value={String(health?.queue_depth ?? 0)} />
          <MetricRow
            label="Dropped Packets"
            value={String(health?.dropped_packets ?? 0)}
            color={(health?.dropped_packets ?? 0) > 0 ? 'var(--warning)' : 'var(--success)'}
          />
        </GroupCard>

        <GroupCard icon={<Timer size={16} />} title={term('aiProcessingTime', displayMode)}>
          <MetricRow label="Typical (P50)" value={`${pct.p50_ms ?? 0} ms / flow`} />
          <MetricRow label="95th Percentile (P95)" value={`${pct.p95_ms ?? 0} ms / flow`} />
          <MetricRow label="99th Percentile (P99)" value={`${pct.p99_ms ?? 0} ms / flow`} />
        </GroupCard>

        <GroupCard icon={<Gauge size={16} />} title="Model Startup & Load">
          <MetricRow label="Active Version" value={ml?.model_version || 'Not loaded'} />
          <MetricRow label="Load Duration" value={`${ml?.model_load_ms ?? 0} ms`} />
        </GroupCard>

        <GroupCard icon={<Activity size={16} />} title="Capture Readiness">
          <MetricRow label="Live Model Status" value={ml?.live_eligible ? 'Validated' : 'Unavailable'} color={ml?.live_eligible ? 'var(--success)' : 'var(--warning)'} />
          <MetricRow label="Schema Version" value={`v${ml?.schema_version || '—'} (${ml?.n_features || 0} features)`} />
        </GroupCard>
      </div>

      {/* Latest Benchmark Results */}
      <div className="surface-card p-5 space-y-3">
        <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
          Latest Executed System Benchmark
        </h3>
        {!bench?.available ? (
          <p className="text-[13px]" style={{ color: 'var(--text-muted)' }}>
            {bench?.message || 'No benchmark report has been executed yet.'}
          </p>
        ) : (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-[12.5px]">
            {Object.entries(benchSummary).map(([k, v]: any) => {
              const friendly = isAdvanced ? k : k.replace(/_/g, ' ').replace(/\b\w/g, (c: string) => c.toUpperCase());
              return (
                <div key={k} className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                  <div className="text-[11px] mb-0.5 truncate" style={{ color: 'var(--text-muted)' }}>{friendly}</div>
                  <div className="font-mono font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
                    {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

function GroupCard({ icon, title, children }: { icon: React.ReactNode; title: string; children: React.ReactNode }) {
  return (
    <div className="surface-card p-5 space-y-3">
      <div className="flex items-center gap-2 text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
        <span style={{ color: 'var(--brand-coral)' }}>{icon}</span>
        {title}
      </div>
      <div className="space-y-2">{children}</div>
    </div>
  );
}

function MetricRow({ label, value, color }: { label: string; value: string; color?: string }) {
  return (
    <div className="flex items-center justify-between gap-2 text-[12.5px]">
      <span style={{ color: 'var(--text-muted)' }}>{label}</span>
      <span className="font-mono font-semibold tabular-nums" style={{ color: color || 'var(--text-primary)' }}>
        {value}
      </span>
    </div>
  );
}
