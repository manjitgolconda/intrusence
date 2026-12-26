import { useState, useEffect, useCallback } from 'react';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  Cell, Legend
} from 'recharts';
import { AlertCircle, ShieldCheck, Activity, AlertTriangle, GitCompare } from 'lucide-react';
import client from '../../api/client';
import { getThreatColor, CHART_TOOLTIP_STYLE, Spinner, SeverityBadge } from '../../components/shared';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import { useSectionFilters, useTimePreferences } from '../../hooks/useFilters';
import { getDisplayTimezone } from '../../utils/dateTime';

const BUCKET_COLORS: Record<string, string> = {
  NORMAL_TRAFFIC: '#4ADE80',
  BENIGN_ANOMALY: '#7DD3FC',
  UNUSUAL_ACTIVITY: '#FBBF24',
  SUSPICIOUS_BEHAVIOUR: '#FB923C',
  KNOWN_ATTACK_PREDICTION: '#E25454',
  INTELLIGENCE_CORROBORATED_THREAT: '#FF806A',
  SIGNATURE_MATCHED_THREAT: '#FF626B',
  UNCLASSIFIED_ANOMALY: '#B99DA2',
  INSUFFICIENT_DATA: '#6B5D61',
};

export default function RiskAnalyticsTab() {
  const { filters, setFilters, resetFilters } = useSectionFilters('analytics');
  const { timePrefs } = useTimePreferences();
  const [overview, setOverview] = useState<any>(null);
  const [severityTrend, setSeverityTrend] = useState<any[]>([]);
  const [sessions, setSessions] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const sessionId = filters.sessionId || 'latest';
  const classView: 'effective' | 'original' = filters.classificationView === 'original' ? 'original' : 'effective';

  useEffect(() => {
    client.get('/analytics/sessions')
      .then((res) => setSessions(res.data?.sessions || []))
      .catch(() => setSessions([]));
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params: Record<string, string> = {
        data_source: filters.dataSource,
        session_id: sessionId,
        classification_view: classView,
        tz: getDisplayTimezone(timePrefs.timezone),
      };
      const [ov, sv] = await Promise.all([
        client.get('/analytics/classification-overview', { params }),
        client.get('/analytics/severity-trend', { params }),
      ]);
      setOverview(ov.data);
      setSeverityTrend(Array.isArray(sv.data) ? sv.data : []);
      setError(null);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Unable to load risk analytics.');
    } finally {
      setLoading(false);
    }
  }, [filters.dataSource, sessionId, classView, timePrefs.timezone]);

  useEffect(() => {
    load();
  }, [load]);

  const totalFlows = Number(overview?.total_eligible_flows || 0);
  const allDist: any[] = overview?.all_traffic_distribution || [];
  const allDistNonZero = allDist.filter((d) => Number(d.count || 0) > 0);
  const threatDist: any[] = overview?.threat_only_distribution || [];
  const threatTotal = Number(overview?.threat_only_total || 0);
  const threatPctAll = Number(overview?.threat_only_pct_of_all_flows || 0);
  const metrics = overview?.session_metrics || {};
  const comparison: any[] = (overview?.original_vs_effective || []).filter(
    (r: any) => r.original_count > 0 || r.effective_count > 0
  );

  const scopeLabel =
    sessionId === 'all'
      ? 'All Historical Sessions'
      : sessionId === 'latest'
        ? `Latest Session${overview?.session_id ? ` (#${overview.session_id})` : ''}`
        : `Session #${sessionId}`;
  const viewLabel = classView === 'effective' ? 'Latest Effective' : 'Original ML';

  const chips: FilterChip[] = [];
  if (filters.dataSource !== 'all') {
    chips.push({ key: 'ds', label: `Source: ${filters.dataSource.toUpperCase()}`, onRemove: () => setFilters({ dataSource: 'all' }) });
  }
  if (sessionId !== 'latest') {
    chips.push({ key: 'sid', label: scopeLabel, onRemove: () => setFilters({ sessionId: 'latest' }) });
  }
  if (classView !== 'effective') {
    chips.push({ key: 'cv', label: 'Original ML View', onRemove: () => setFilters({ classificationView: 'effective' }) });
  }

  if (loading && !overview) {
    return <div className="flex justify-center py-20"><Spinner size={28} /></div>;
  }

  const benignTotal =
    (allDist.find((d) => d.key === 'NORMAL_TRAFFIC')?.count || 0) +
    (allDist.find((d) => d.key === 'BENIGN_ANOMALY')?.count || 0);
  const benignPct = totalFlows > 0 ? ((benignTotal / totalFlows) * 100).toFixed(1) : '0.0';

  return (
    <div className="space-y-4">
      <FilterToolbar
        chips={chips}
        onReset={resetFilters}
        onRefresh={load}
        loading={loading}
        matchCount={totalFlows}
        matchLabel="eligible flows"
      >
        <select
          aria-label="Analytics data source"
          value={filters.dataSource}
          onChange={(e) => setFilters({ dataSource: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[135px]"
        >
          <option value="all">All Data Sources</option>
          <option value="live">Live Capture</option>
          <option value="pcap">PCAP File</option>
          <option value="demo">Demonstration</option>
          <option value="dataset">Dataset</option>
        </select>
        <select
          aria-label="Session scope"
          value={sessionId}
          onChange={(e) => setFilters({ sessionId: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[175px]"
        >
          <option value="latest">Latest Capture Session</option>
          <option value="all">All Historical Sessions</option>
          {sessions.slice(0, 15).map((s) => (
            <option key={s.id} value={String(s.id)}>
              Session #{s.id} · {s.interface_name} ({s.event_count})
            </option>
          ))}
        </select>
        <select
          aria-label="Classification view"
          value={classView}
          onChange={(e) => setFilters({ classificationView: e.target.value as 'effective' | 'original' })}
          className="form-input form-input-sm form-select w-auto min-w-[165px]"
        >
          <option value="effective">Latest Effective View</option>
          <option value="original">Original ML View</option>
        </select>
      </FilterToolbar>

      {error && (
        <div className="flex items-center gap-2 p-3.5 rounded-xl text-[13px]" style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}>
          <AlertCircle size={15} /> {error}
        </div>
      )}

      {/* Classification Overview KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="surface-card p-4">
          <div className="flex items-center justify-between text-[12px]" style={{ color: 'var(--text-muted)' }}>
            <span>Eligible Flows</span>
            <Activity size={14} style={{ color: 'var(--brand-peach)' }} />
          </div>
          <div className="text-[24px] font-bold font-mono tabular-nums mt-1" style={{ color: 'var(--text-primary)' }}>
            {totalFlows.toLocaleString()}
          </div>
          <div className="text-[11px] mt-0.5" style={{ color: 'var(--text-muted)' }}>{scopeLabel}</div>
        </div>

        <div className="surface-card p-4">
          <div className="flex items-center justify-between text-[12px]" style={{ color: 'var(--text-muted)' }}>
            <span>Normal &amp; Benign Anom.</span>
            <ShieldCheck size={14} style={{ color: 'var(--success)' }} />
          </div>
          <div className="text-[24px] font-bold font-mono tabular-nums mt-1" style={{ color: 'var(--success)' }}>
            {benignTotal.toLocaleString()}
          </div>
          <div className="text-[11px] mt-0.5 font-mono" style={{ color: 'var(--text-secondary)' }}>
            {benignPct}% of all eligible flows
          </div>
        </div>

        <div className="surface-card p-4">
          <div className="flex items-center justify-between text-[12px]" style={{ color: 'var(--text-muted)' }}>
            <span>Security Detections</span>
            <AlertTriangle size={14} style={{ color: threatTotal > 0 ? 'var(--brand-coral)' : 'var(--text-muted)' }} />
          </div>
          <div className="text-[24px] font-bold font-mono tabular-nums mt-1" style={{ color: threatTotal > 0 ? 'var(--brand-coral)' : 'var(--text-primary)' }}>
            {threatTotal.toLocaleString()}
          </div>
          <div className="text-[11px] mt-0.5 font-mono" style={{ color: 'var(--text-secondary)' }}>
            {threatPctAll.toFixed(2)}% of all eligible flows
          </div>
        </div>

        <div className="surface-card p-4">
          <div className="flex items-center justify-between text-[12px]" style={{ color: 'var(--text-muted)' }}>
            <span>IF Anomaly / Disagree</span>
            <GitCompare size={14} style={{ color: 'var(--warning)' }} />
          </div>
          <div className="text-[24px] font-bold font-mono tabular-nums mt-1" style={{ color: 'var(--brand-peach)' }}>
            {Number(metrics.if_anomaly_rate_pct || 0).toFixed(1)}%
          </div>
          <div className="text-[11px] mt-0.5 font-mono" style={{ color: 'var(--text-muted)' }}>
            Disagree: {Number(metrics.model_disagreement_count || 0)} ({Number(metrics.model_disagreement_rate_pct || 0).toFixed(1)}%)
          </div>
        </div>
      </div>

      {/* A. All-Traffic Classification & B. Observed Threat Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="surface-card p-5">
          <div className="mb-4">
            <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              All-Traffic Classification
            </h3>
            <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
              Mutually exclusive breakdown of all {totalFlows.toLocaleString()} eligible flows ({viewLabel})
            </p>
          </div>
          <div className="h-[270px]">
            {totalFlows === 0 ? (
              <div className="h-full flex items-center justify-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
                No eligible flows recorded for the selected scope.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={allDistNonZero} layout="vertical" margin={{ left: 10, right: 24, top: 4, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#3C272D" horizontal={false} />
                  <XAxis type="number" stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} />
                  <YAxis dataKey="label" type="category" stroke="#E2C8C5" fontSize={11} tickLine={false} axisLine={false} width={165} />
                  <Tooltip
                    {...CHART_TOOLTIP_STYLE}
                    formatter={(v: any, _n: any, item: any) => [
                      `${Number(v).toLocaleString()} flows (${item?.payload?.pct_of_all_flows ?? 0}% of all traffic)`,
                      'Count',
                    ]}
                  />
                  <Bar dataKey="count" name="Flows" radius={[0, 5, 5, 0]}>
                    {allDistNonZero.map((entry) => (
                      <Cell key={entry.key} fill={BUCKET_COLORS[entry.key] || '#FF806A'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* B. Observed Threat Distribution (no misleading donut or 1-axis radar!) */}
        <div className="surface-card p-5 flex flex-col">
          <div className="mb-4">
            <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              Observed Threat Distribution
            </h3>
            <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
              {threatTotal.toLocaleString()} security detection(s) ({threatPctAll.toFixed(2)}% of {totalFlows.toLocaleString()} eligible flows)
            </p>
          </div>
          <div className="flex-1 min-h-[270px] flex flex-col justify-center">
            {threatDist.length === 0 ? (
              <div className="text-center py-12 space-y-1.5">
                <ShieldCheck size={28} className="mx-auto" style={{ color: 'var(--success)' }} />
                <div className="text-[13.5px] font-medium" style={{ color: 'var(--text-primary)' }}>
                  No security detections observed
                </div>
                <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  0 of {totalFlows.toLocaleString()} eligible flows flagged in {scopeLabel}.
                </div>
              </div>
            ) : threatDist.length === 1 ? (
              <div className="space-y-3">
                <div
                  className="p-4 rounded-xl space-y-2.5"
                  style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                      {threatDist[0].name}
                    </span>
                    <SeverityBadge severity={threatDist[0].max_severity} />
                  </div>
                  <div className="grid grid-cols-3 gap-2 text-[12px] font-mono">
                    <div className="p-2 rounded-lg" style={{ background: 'var(--bg-card)' }}>
                      <div className="text-[10px] font-sans" style={{ color: 'var(--text-muted)' }}>Detections</div>
                      <div className="font-semibold text-[15px]" style={{ color: 'var(--brand-coral)' }}>
                        {threatDist[0].count}
                      </div>
                    </div>
                    <div className="p-2 rounded-lg" style={{ background: 'var(--bg-card)' }}>
                      <div className="text-[10px] font-sans" style={{ color: 'var(--text-muted)' }}>Within Detections</div>
                      <div className="font-semibold text-[15px]" style={{ color: 'var(--text-primary)' }}>
                        {threatDist[0].pct_of_threats}%
                      </div>
                    </div>
                    <div className="p-2 rounded-lg" style={{ background: 'var(--bg-card)' }}>
                      <div className="text-[10px] font-sans" style={{ color: 'var(--text-muted)' }}>Of All Flows</div>
                      <div className="font-semibold text-[15px]" style={{ color: 'var(--brand-peach)' }}>
                        {threatDist[0].pct_of_all_flows}%
                      </div>
                    </div>
                  </div>
                </div>
                <p className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                  Only 1 distinct threat category was observed in this scope; compact view avoids displaying a misleading 100% donut or single-axis radar chart.
                </p>
              </div>
            ) : (
              <div className="h-[270px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={threatDist.slice(0, 12)} layout="vertical" margin={{ left: 10, right: 24, top: 4, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#3C272D" horizontal={false} />
                    <XAxis type="number" stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} />
                    <YAxis dataKey="name" type="category" stroke="#E2C8C5" fontSize={11} tickLine={false} axisLine={false} width={155} />
                    <Tooltip
                      {...CHART_TOOLTIP_STYLE}
                      formatter={(v: any, _n: any, item: any) => [
                        `${Number(v).toLocaleString()} (${item?.payload?.pct_of_threats ?? 0}% of detections · ${item?.payload?.pct_of_all_flows ?? 0}% of all flows)`,
                        'Detections',
                      ]}
                    />
                    <Bar dataKey="count" name="Detections" radius={[0, 5, 5, 0]}>
                      {threatDist.slice(0, 12).map((entry) => (
                        <Cell key={entry.name} fill={getThreatColor(entry.name)} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Original ML vs Latest Effective Comparison Table */}
      <div className="surface-card p-5">
        <div className="mb-3">
          <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            Original ML vs Latest Effective Classification
          </h3>
          <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
            Reconciles immutable Stage 1/2/3 predictions against latest analyst &amp; enrichment outcomes ({totalFlows.toLocaleString()} unique events, zero double-counting)
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Classification Bucket</th>
                <th className="text-right">Original ML</th>
                <th className="text-right">Latest Effective</th>
                <th className="text-right">Delta</th>
              </tr>
            </thead>
            <tbody>
              {comparison.length === 0 ? (
                <tr>
                  <td colSpan={4} className="text-center py-6 text-[13px]" style={{ color: 'var(--text-muted)' }}>
                    No events in selected scope.
                  </td>
                </tr>
              ) : (
                comparison.map((row) => (
                  <tr key={row.key}>
                    <td className="flex items-center gap-2">
                      <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ background: BUCKET_COLORS[row.key] || '#FF806A' }} />
                      <span>{row.label}</span>
                    </td>
                    <td className="text-right font-mono">{Number(row.original_count).toLocaleString()}</td>
                    <td className="text-right font-mono font-semibold">{Number(row.effective_count).toLocaleString()}</td>
                    <td className="text-right font-mono" style={{ color: row.delta > 0 ? 'var(--brand-peach)' : row.delta < 0 ? 'var(--success)' : 'var(--text-muted)' }}>
                      {row.delta > 0 ? `+${row.delta}` : row.delta}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Severity Distribution Stacked Bar */}
      <div className="surface-card p-5">
        <div className="mb-4">
          <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            Severity Distribution Over Time
          </h3>
          <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
            Grouped by canonical Risk Score bands (0–24 Low, 25–49 Medium, 50–74 High, 75–100 Critical)
          </p>
        </div>
        <div className="h-[240px]">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={severityTrend} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#3C272D" vertical={false} />
              <XAxis dataKey="time" stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} />
              <YAxis stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} />
              <Tooltip {...CHART_TOOLTIP_STYLE} />
              <Legend wrapperStyle={{ fontSize: '12px', color: '#E2C8C5' }} />
              <Bar dataKey="critical" name="Critical (75–100)" stackId="a" fill="#FF626B" />
              <Bar dataKey="high" name="High (50–74)" stackId="a" fill="#FB923C" />
              <Bar dataKey="medium" name="Medium (25–49)" stackId="a" fill="#FBBF24" />
              <Bar dataKey="low" name="Low (0–24)" stackId="a" fill="#A89DA0" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
