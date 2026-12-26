import { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, ResponsiveContainer,
  BarChart, Bar, Cell, Tooltip
} from 'recharts';
import {
  Activity, AlertTriangle, Bell, ShieldCheck, RefreshCw,
  ArrowRight, AlertCircle, Radio, TrendingUp
} from 'lucide-react';
import client from '../api/client';
import { useWebSocket } from '../hooks/useWebSocket';
import { useGlobalFilters, useUserPreferences, useSectionFilters, useTimePreferences } from '../hooks/useFilters';
import {
  SeverityBadge, DataSourceBadge, RiskScore,
  getThreatColor, CHART_TOOLTIP_STYLE, PageHeader
} from '../components/shared';
import { PageSkeleton } from '../components/ui/Skeleton';
import InfoTooltip from '../components/ui/InfoTooltip';
import { Timestamp } from '../components/ui/DateTimeComponents';
import { formatChartTimestamp, formatTime, getDisplayTimezone } from '../utils/dateTime';
import { canonicalRiskColor, canonicalRiskLabel, term, termTip } from '../utils/terminology';

function RiskGauge({ score }: { score: number }) {
  const RADIUS = 66;
  const CIRC = 2 * Math.PI * RADIUS;
  const ARC = CIRC * 0.75;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = ARC - (clamped / 100) * ARC;
  const color = canonicalRiskColor(clamped);
  const label = canonicalRiskLabel(clamped);

  return (
    <div className="flex flex-col items-center">
      <div className="relative">
        <svg width="176" height="128" viewBox="0 0 176 128" aria-label={`Overall risk score ${Math.round(clamped)} out of 100, ${label}`}>
          <circle
            cx="88" cy="86" r={RADIUS}
            fill="none" stroke="#3C272D" strokeWidth="11"
            strokeDasharray={`${ARC} ${CIRC - ARC}`}
            strokeDashoffset={CIRC * 0.125}
            transform="rotate(-225 88 86)" strokeLinecap="round"
          />
          <circle
            cx="88" cy="86" r={RADIUS}
            fill="none" stroke={color} strokeWidth="11"
            strokeDasharray={`${ARC - offset} ${CIRC - (ARC - offset)}`}
            strokeDashoffset={CIRC * 0.125}
            transform="rotate(-225 88 86)" strokeLinecap="round"
            style={{ transition: 'stroke-dasharray 700ms ease, stroke 300ms ease' }}
          />
          <text x="88" y="82" textAnchor="middle" fill="#FFF4F1" fontSize="29" fontWeight="700" fontFamily="'JetBrains Mono', monospace">
            {Math.round(clamped)}
          </text>
          <text x="88" y="99" textAnchor="middle" fill="#B99DA2" fontSize="10" fontWeight="600" letterSpacing="1.6">
            / 100
          </text>
        </svg>
        <div className="absolute bottom-1 left-0 right-0 text-center">
          <span className="text-[11px] font-bold tracking-widest" style={{ color }}>
            {label}
          </span>
        </div>
      </div>
    </div>
  );
}

function RiskFactorBar({ label, value, color }: { label: string; value: number; color: string }) {
  return (
    <div className="space-y-1">
      <div className="flex justify-between text-[12px]">
        <span style={{ color: 'var(--text-secondary)' }}>{label}</span>
        <span className="font-mono font-semibold tabular-nums" style={{ color }}>
          {Math.round(value)}
        </span>
      </div>
      <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--bg-input)' }}>
        <div
          className="h-full rounded-full transition-all duration-500"
          style={{ width: `${Math.min(100, Math.max(0, value))}%`, background: color }}
        />
      </div>
    </div>
  );
}

export default function Dashboard() {
  const navigate = useNavigate();
  const { filters: globalFilters } = useGlobalFilters();
  const { displayMode } = useUserPreferences();
  const { timePrefs } = useTimePreferences();
  const { setFilters: setAlertFilters } = useSectionFilters('alerts');
  const { setFilters: setDetectionFilters } = useSectionFilters('detections');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [stats, setStats] = useState<any>(null);
  const [trend, setTrend] = useState<any[]>([]);
  const [threats, setThreats] = useState<any[]>([]);
  const [recentAlerts, setRecentAlerts] = useState<any[]>([]);
  const [sessionScope, setSessionScope] = useState<'all' | 'latest'>('latest');
  const [classView, setClassView] = useState<'effective' | 'original'>('effective');
  const [lastRefresh, setLastRefresh] = useState<Date>(new Date());

  const { data: wsLiveStats, connected: wsConnected } = useWebSocket<any>('statistics', true);

  const fetchData = useCallback(async (signal?: AbortSignal) => {
    try {
      const tz = getDisplayTimezone(timePrefs.timezone);
      const params: Record<string, string> = {
        data_source: globalFilters.dataSource,
        session_id: sessionScope,
        tz,
      };
      const threatParams: Record<string, string> = {
        ...params,
        classification_view: classView,
      };
      if (globalFilters.timeRange && globalFilters.timeRange !== 'all' && globalFilters.timeRange !== 'custom') {
        params.time_range = globalFilters.timeRange;
        threatParams.time_range = globalFilters.timeRange;
      }
      const alertParams: Record<string, string> = { tz };
      if (globalFilters.dataSource !== 'all') alertParams.data_source = globalFilters.dataSource;
      if (globalFilters.timeRange && globalFilters.timeRange !== 'all' && globalFilters.timeRange !== 'custom') {
        alertParams.time_range = globalFilters.timeRange;
      }
      const [s, t, th, al] = await Promise.all([
        client.get('/dashboard/stats', { params, signal }),
        client.get('/dashboard/trend', { params, signal }),
        client.get('/dashboard/threats', { params: threatParams, signal }),
        client.get('/alerts', { params: alertParams, signal }),
      ]);
      setStats(s.data);
      setTrend(Array.isArray(t.data) ? t.data : []);
      setThreats(Array.isArray(th.data) ? th.data : []);
      const alertList = Array.isArray(al.data) ? al.data : al.data?.items || [];
      setRecentAlerts(alertList.slice(0, 6));
      setError(null);
    } catch (err: any) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      const msg =
        err.response?.data?.detail?.error?.message ||
        err.response?.data?.detail ||
        'Unable to load dashboard summary from backend API.';
      setError(typeof msg === 'string' ? msg : 'Unable to load dashboard summary.');
    } finally {
      setLoading(false);
      setLastRefresh(new Date());
    }
  }, [globalFilters.dataSource, globalFilters.timeRange, sessionScope, classView, timePrefs.timezone]);

  useEffect(() => {
    const controller = new AbortController();
    fetchData(controller.signal);
    const interval = window.setInterval(() => fetchData(), 12000);
    return () => {
      controller.abort();
      window.clearInterval(interval);
    };
  }, [fetchData]);

  if (loading && !stats) return <PageSkeleton />;

  const score = stats?.currentRiskScore ?? 0;
  const live = wsLiveStats || stats?.live;
  const capState = live?.capture?.state || 'STOPPED';
  const isLiveRunning = capState === 'RUNNING';
  const lastPacketAt: string | null = live?.last_packet_at || live?.capture?.last_packet_at_utc || null;
  const openAlertCount = recentAlerts.filter((a) => a.status === 'NEW' || a.status === 'INVESTIGATING').length || stats?.activeThreats || 0;

  const riskFactors = stats?.riskComponents
    ? [
        { label: 'Severity (30%)', value: stats.riskComponents.attack_severity ?? 0, color: '#FF626B' },
        { label: 'Confidence (25%)', value: stats.riskComponents.model_confidence ?? 0, color: '#E25454' },
        { label: 'Anomaly Score (20%)', value: stats.riskComponents.anomaly_score ?? 0, color: '#FF806A' },
        { label: 'Frequency (15%)', value: stats.riskComponents.attack_frequency ?? 0, color: '#FFB29D' },
        { label: `${term('deviceImportance', displayMode)} (10%)`, value: stats.riskComponents.asset_criticality ?? 0, color: '#A89DA0' },
      ]
    : [];

  return (
    <div className="p-5 lg:p-6 max-w-[1600px] mx-auto space-y-5 fade-in">
      <PageHeader
        title="Security Command Center"
        subtitle={
          displayMode === 'standard'
            ? 'Live monitoring overview, unusual activity trends, and priority alerts'
            : 'Two-stage Isolation Forest + Random Forest pipeline telemetry & risk summary'
        }
      >
        <span className={`badge ${wsConnected ? 'badge-success' : 'badge-low'}`}>
          <span
            className="w-1.5 h-1.5 rounded-full"
            style={{ backgroundColor: wsConnected ? 'var(--success)' : 'var(--neutral)' }}
          />
          {wsConnected ? term('wsConnected', displayMode) : term('wsPolling', displayMode)}
        </span>
        <span className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
          Updated {formatTime(lastRefresh, timePrefs)}
        </span>
        <button type="button" onClick={() => fetchData()} className="btn btn-ghost btn-sm" aria-label="Refresh dashboard">
          <RefreshCw size={13} />
          Refresh
        </button>
      </PageHeader>

      {error && (
        <div
          className="flex items-center justify-between gap-3 px-4 py-3 rounded-xl text-[13px]"
          style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}
        >
          <div className="flex items-center gap-2">
            <AlertCircle size={15} />
            <span>{error}</span>
          </div>
          <button type="button" onClick={() => fetchData()} className="btn btn-ghost btn-sm">
            Retry
          </button>
        </div>
      )}

      {/* Row 1: Compact Monitoring Summary Strip */}
      <div className="surface-card px-4 py-3 flex flex-wrap items-center justify-between gap-x-6 gap-y-2 text-[12.5px]">
        <SummaryItem
          label="Interface"
          value={live?.capture?.interface || live?.interface || 'Not selected'}
          mono
        />
        <SummaryItem
          label="Capture"
          value={isLiveRunning ? 'Running' : capState === 'PAUSED' ? 'Paused' : 'Stopped'}
          color={isLiveRunning ? 'var(--success)' : capState === 'PAUSED' ? 'var(--warning)' : 'var(--neutral)'}
        />
        <SummaryItem label="Packets/sec" value={String(isLiveRunning ? (live?.packets_per_sec ?? 0) : 0)} mono />
        <SummaryItem label="Bandwidth" value={`${isLiveRunning ? ((live?.bytes_per_sec || 0) / 1024).toFixed(1) : '0.0'} KB/s`} mono />
        <SummaryItem label="Active Flows" value={String(live?.active_flows ?? 0)} mono />
        <SummaryItem label="Observed Hosts" value={String(live?.observed_devices ?? 0)} mono />
        <SummaryItem
          label="AI Models"
          value={live?.models_loaded ? 'Validated' : 'Unavailable'}
          color={live?.models_loaded ? 'var(--success)' : 'var(--warning)'}
        />
      </div>

      {/* Historical vs Live Clarification */}
      {!isLiveRunning && (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] px-1" style={{ color: 'var(--text-muted)' }}>
          <Radio size={13} style={{ color: 'var(--brand-peach)' }} />
          <span>
            Live capture is currently stopped. KPIs and charts below reflect stored records matching{' '}
            <strong style={{ color: 'var(--text-primary)' }}>
              {globalFilters.dataSource === 'all' ? 'All Data Sources' : globalFilters.dataSource.toUpperCase()}
            </strong>.
          </span>
          {lastPacketAt && (
            <span>
              Last captured: <Timestamp value={lastPacketAt} withMs className="font-mono text-[11.5px]" />
            </span>
          )}
        </div>
      )}

      {/* Row 2: Four Clickable Primary KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <button
          type="button"
          onClick={() => navigate('/network-monitor/flows')}
          className="stat-card stat-card-clickable"
        >
          <div className="flex items-center justify-between mb-3">
            <span className="text-[12px] font-medium" style={{ color: 'var(--text-muted)' }}>
              Total Network Flows
            </span>
            <Activity size={17} style={{ color: 'var(--information)' }} />
          </div>
          <div className="text-[29px] font-bold font-mono tabular-nums leading-none" style={{ color: 'var(--text-primary)' }}>
            {(stats?.totalTraffic ?? 0).toLocaleString()}
          </div>
          <div className="text-[12px] mt-2 flex items-center gap-1" style={{ color: 'var(--brand-peach)' }}>
            View network flows <ArrowRight size={12} />
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            setDetectionFilters({ dataSource: globalFilters.dataSource });
            navigate('/security-center/detections');
          }}
          className="stat-card stat-card-clickable"
        >
          <div className="flex items-center justify-between mb-3">
            <span className="text-[12px] font-medium flex items-center gap-1.5" style={{ color: 'var(--text-muted)' }}>
              {term('unusualActivity', displayMode)}
              <InfoTooltip text={termTip('unusualActivity')} />
            </span>
            <AlertTriangle size={17} style={{ color: 'var(--warning)' }} />
          </div>
          <div className="text-[29px] font-bold font-mono tabular-nums leading-none" style={{ color: 'var(--text-primary)' }}>
            {(stats?.anomaliesDetected ?? 0).toLocaleString()}
          </div>
          <div className="text-[12px] mt-2 flex items-center gap-1" style={{ color: 'var(--brand-peach)' }}>
            Inspect detections <ArrowRight size={12} />
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            setAlertFilters({ dataSource: globalFilters.dataSource, status: 'NEW' });
            navigate('/security-center/alerts');
          }}
          className={`stat-card stat-card-clickable ${openAlertCount > 0 ? 'alert-high' : ''}`}
        >
          <div className="flex items-center justify-between mb-3">
            <span className="text-[12px] font-medium" style={{ color: 'var(--text-muted)' }}>
              Open Security Alerts
            </span>
            <Bell size={17} style={{ color: 'var(--brand-coral)' }} />
          </div>
          <div className="text-[29px] font-bold font-mono tabular-nums leading-none" style={{ color: 'var(--text-primary)' }}>
            {(stats?.activeThreats ?? 0).toLocaleString()}
          </div>
          <div className="text-[12px] mt-2 flex items-center gap-1" style={{ color: 'var(--brand-peach)' }}>
            Triage alerts <ArrowRight size={12} />
          </div>
        </button>

        <button
          type="button"
          onClick={() => navigate('/analytics-reports/risk')}
          className={`stat-card stat-card-clickable ${score >= 75 ? 'alert-critical' : score >= 50 ? 'alert-high' : ''}`}
        >
          <div className="flex items-center justify-between mb-3">
            <span className="text-[12px] font-medium flex items-center gap-1.5" style={{ color: 'var(--text-muted)' }}>
              Overall Risk Score
              <InfoTooltip text={termTip('riskScore')} />
            </span>
            <ShieldCheck size={17} style={{ color: canonicalRiskColor(score) }} />
          </div>
          <div className="flex items-baseline gap-2.5">
            <span className="text-[29px] font-bold font-mono tabular-nums leading-none" style={{ color: canonicalRiskColor(score) }}>
              {Math.round(score)}
            </span>
            <span className="text-[12px] font-semibold" style={{ color: canonicalRiskColor(score) }}>
              {canonicalRiskLabel(score)}
            </span>
          </div>
          <div className="text-[12px] mt-2 flex items-center gap-1" style={{ color: 'var(--brand-peach)' }}>
            Risk breakdown <ArrowRight size={12} />
          </div>
        </button>
      </div>

      {/* Row 3: 65% Timeline + 35% Risk Gauge & 5 Factors */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-8 surface-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
            <div>
              <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                Traffic &amp; Anomaly Timeline
              </h3>
              <p className="text-[12px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
                Measured risk &amp; anomaly score trend over time (0–100 scale)
              </p>
            </div>
            <span className="badge badge-brand">{globalFilters.timeRange === 'all' ? 'All Time' : `Last ${globalFilters.timeRange}`}</span>
          </div>
          <div className="h-[250px]">
            {trend.length === 0 ? (
              <div className="h-full flex items-center justify-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
                No timeline records available for the selected data source.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trend} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="coralAreaGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#FF806A" stopOpacity={0.34} />
                      <stop offset="100%" stopColor="#A52E36" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#3C272D" vertical={false} />
                  <XAxis
                    dataKey="time"
                    stroke="#B99DA2"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                    tickFormatter={(v) => formatChartTimestamp(v, timePrefs, 'axis')}
                  />
                  <YAxis stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} domain={[0, 100]} />
                  <Tooltip
                    {...CHART_TOOLTIP_STYLE}
                    labelFormatter={(v) => formatChartTimestamp(String(v ?? ''), timePrefs, 'tooltip')}
                  />
                  <Area
                    type="monotone"
                    dataKey="score"
                    name="Risk Score"
                    stroke="#FF806A"
                    strokeWidth={2.2}
                    fill="url(#coralAreaGrad)"
                    dot={false}
                    activeDot={{ r: 5, fill: '#FFB29D', stroke: '#A52E36', strokeWidth: 2 }}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="lg:col-span-4 surface-card p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-2">
              <div className="flex items-center gap-2">
                <TrendingUp size={15} style={{ color: 'var(--brand-coral)' }} />
                <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                  Risk Score Breakdown
                </h3>
              </div>
            </div>
            <RiskGauge score={score} />
            <div className="space-y-2.5 mt-3">
              {riskFactors.length === 0 ? (
                <p className="text-[12px] text-center py-3" style={{ color: 'var(--text-muted)' }}>
                  No risk component data available yet.
                </p>
              ) : (
                riskFactors.map((rf) => (
                  <RiskFactorBar key={rf.label} label={rf.label} value={rf.value} color={rf.color} />
                ))
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={() => navigate('/analytics-reports/risk')}
            className="btn btn-ghost btn-sm w-full mt-4"
            style={{ color: 'var(--brand-peach)' }}
          >
            View detailed analysis <ArrowRight size={13} />
          </button>
        </div>
      </div>

      {/* Row 4: Top Threat Categories + Recent Priority Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 surface-card p-5">
          <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
            <div>
              <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                Top Threat Categories
              </h3>
              <p className="text-[12px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
                {sessionScope === 'latest' ? 'Latest Session' : 'All Sessions'} · {classView === 'effective' ? 'Effective (excl. benign anomalies)' : 'Original ML'}
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              <select
                aria-label="Dashboard session scope"
                value={sessionScope}
                onChange={(e) => setSessionScope(e.target.value as 'all' | 'latest')}
                className="form-input form-input-sm form-select w-auto text-[11px]"
              >
                <option value="latest">Latest Session</option>
                <option value="all">All Sessions</option>
              </select>
              <select
                aria-label="Dashboard classification view"
                value={classView}
                onChange={(e) => setClassView(e.target.value as 'effective' | 'original')}
                className="form-input form-input-sm form-select w-auto text-[11px]"
              >
                <option value="effective">Effective</option>
                <option value="original">Original ML</option>
              </select>
            </div>
          </div>
          <div className="h-[245px]">
            {threats.length === 0 ? (
              <div className="h-full flex items-center justify-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
                No threat categories recorded yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threats.slice(0, 7)} layout="vertical" margin={{ top: 0, right: 16, left: 4, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#3C272D" horizontal={false} />
                  <XAxis type="number" stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} />
                  <YAxis dataKey="name" type="category" stroke="#E2C8C5" fontSize={11} tickLine={false} axisLine={false} width={120} />
                  <Tooltip {...CHART_TOOLTIP_STYLE} />
                  <Bar dataKey="value" name="Detections" radius={[0, 5, 5, 0]}>
                    {threats.slice(0, 7).map((entry) => (
                      <Cell key={entry.name} fill={getThreatColor(entry.name)} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="lg:col-span-7 surface-card p-5 flex flex-col">
          <div className="flex items-center justify-between gap-2 mb-4">
            <div>
              <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                Recent Priority Alerts
              </h3>
              <p className="text-[12px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
                Latest correlated alerts awaiting analyst review
              </p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/security-center/alerts')}
              className="btn btn-ghost btn-sm"
            >
              View all <ArrowRight size={13} />
            </button>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Source IP</th>
                  <th>Activity</th>
                  <th>Source</th>
                  <th>Risk</th>
                  <th>Detected</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {recentAlerts.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="text-center py-8 text-[13px]" style={{ color: 'var(--text-muted)' }}>
                      No recent priority alerts for the selected source.
                    </td>
                  </tr>
                ) : (
                  recentAlerts.map((a: any) => (
                    <tr key={a.id}>
                      <td><SeverityBadge severity={a.severity} /></td>
                      <td className="font-mono text-[12.5px]">{a.source_ip}</td>
                      <td className="text-[12.5px] max-w-[160px] truncate" title={a.attack_type}>
                        {a.attack_type}
                      </td>
                      <td><DataSourceBadge source={a.data_source} /></td>
                      <td><RiskScore score={a.risk_score} /></td>
                      <td><Timestamp value={a.timestamp} className="font-mono text-[11.5px] whitespace-nowrap" /></td>
                      <td className="text-right">
                        <button
                          type="button"
                          onClick={() => {
                            setAlertFilters({ search: a.source_ip || '' });
                            navigate('/security-center/alerts');
                          }}
                          className="btn btn-ghost btn-xs"
                          style={{ color: 'var(--brand-peach)' }}
                        >
                          Investigate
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
    </div>
  );
}

function SummaryItem({
  label,
  value,
  mono = false,
  color,
}: {
  label: string;
  value: string;
  mono?: boolean;
  color?: string;
}) {
  return (
    <div className="flex items-center gap-2">
      <span style={{ color: 'var(--text-muted)' }}>{label}:</span>
      <span className={`font-semibold ${mono ? 'font-mono' : ''}`} style={{ color: color || 'var(--text-primary)' }}>
        {value}
      </span>
    </div>
  );
}
