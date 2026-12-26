import { useState, useEffect } from 'react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend
} from 'recharts';
import { AlertCircle } from 'lucide-react';
import client from '../../api/client';
import { CHART_TOOLTIP_STYLE, Spinner } from '../../components/shared';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import { useSectionFilters, useTimePreferences } from '../../hooks/useFilters';
import { formatChartTimestamp, getDisplayTimezone } from '../../utils/dateTime';

export default function TrafficAnalyticsTab() {
  const { filters, setFilters, resetFilters } = useSectionFilters('analytics');
  const { timePrefs } = useTimePreferences();
  const [hourly, setHourly] = useState<any[]>([]);
  const [trend, setTrend] = useState<any[]>([]);
  const [summary, setSummary] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const params = { data_source: filters.dataSource, tz: getDisplayTimezone(timePrefs.timezone) };
      const [hr, tr, sm] = await Promise.all([
        client.get('/analytics/hourly', { params }),
        client.get('/dashboard/trend', { params }),
        client.get('/analytics/summary', { params }),
      ]);
      setHourly(Array.isArray(hr.data) ? hr.data : []);
      setTrend(Array.isArray(tr.data) ? tr.data : []);
      setSummary(sm.data);
      setError(null);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Unable to load traffic analytics.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [filters.dataSource, timePrefs.timezone]);

  const chips: FilterChip[] = [];
  if (filters.dataSource !== 'all') {
    chips.push({ key: 'ds', label: `Source: ${filters.dataSource.toUpperCase()}`, onRemove: () => setFilters({ dataSource: 'all' }) });
  }

  if (loading && hourly.length === 0) {
    return <div className="flex justify-center py-20"><Spinner size={28} /></div>;
  }

  return (
    <div className="space-y-4">
      <FilterToolbar chips={chips} onReset={resetFilters} onRefresh={load} loading={loading}>
        <select
          aria-label="Traffic data source"
          value={filters.dataSource}
          onChange={(e) => setFilters({ dataSource: e.target.value })}
          className="form-input form-input-sm form-select w-auto min-w-[138px]"
        >
          <option value="all">All Data Sources</option>
          <option value="live">Live Capture</option>
          <option value="pcap">PCAP File</option>
          <option value="demo">Demonstration</option>
          <option value="dataset">Dataset</option>
        </select>
      </FilterToolbar>

      {error && (
        <div className="flex items-center gap-2 p-3.5 rounded-xl text-[13px]" style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}>
          <AlertCircle size={15} /> {error}
        </div>
      )}

      {summary && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            { l: 'Total Events', v: Number(summary.total_events ?? summary.total ?? 0).toLocaleString() },
            { l: 'Benign Flows', v: Number(summary.benign_count ?? summary.benign ?? 0).toLocaleString(), c: 'var(--success)' },
            { l: 'Suspicious / Malicious', v: Number(summary.malicious_count ?? summary.malicious ?? 0).toLocaleString(), c: 'var(--brand-coral)' },
            { l: 'Average Risk Score', v: summary.avg_risk_score != null ? Number(summary.avg_risk_score).toFixed(1) : '—', c: 'var(--brand-peach)' },
          ].map((k) => (
            <div key={k.l} className="surface-card p-4">
              <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>{k.l}</div>
              <div className="text-[24px] font-bold font-mono tabular-nums mt-1" style={{ color: k.c || 'var(--text-primary)' }}>
                {k.v}
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="surface-card p-5">
        <div className="mb-4">
          <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            Normal vs Suspicious Traffic (24 Hours)
          </h3>
          <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>Hourly comparison of benign and flagged flows</p>
        </div>
        <div className="h-[270px]">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={hourly} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
              <defs>
                <linearGradient id="taBenign" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#FFB29D" stopOpacity={0.28} />
                  <stop offset="100%" stopColor="#FFB29D" stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="taMalicious" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#E25454" stopOpacity={0.42} />
                  <stop offset="100%" stopColor="#E25454" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#3C272D" vertical={false} />
              <XAxis dataKey="hour" stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} />
              <YAxis stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} />
              <Tooltip {...CHART_TOOLTIP_STYLE} />
              <Legend wrapperStyle={{ fontSize: '12px', color: '#E2C8C5' }} />
              <Area type="monotone" dataKey="benign" name="Normal (Benign)" stroke="#FFB29D" strokeWidth={2} fill="url(#taBenign)" dot={false} />
              <Area type="monotone" dataKey="malicious" name="Suspicious / Malicious" stroke="#E25454" strokeWidth={2.2} fill="url(#taMalicious)" dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="surface-card p-5">
        <div className="mb-4">
          <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            Risk Score Trend Over Time
          </h3>
          <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>Measured 0–100 anomaly/risk score series</p>
        </div>
        <div className="h-[220px]">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={trend} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
              <defs>
                <linearGradient id="taRisk" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#FF806A" stopOpacity={0.35} />
                  <stop offset="100%" stopColor="#A52E36" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#3C272D" vertical={false} />
              <XAxis dataKey="time" stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} tickFormatter={(v) => formatChartTimestamp(v, timePrefs, 'axis')} />
              <YAxis stroke="#B99DA2" fontSize={11} tickLine={false} axisLine={false} domain={[0, 100]} />
              <Tooltip {...CHART_TOOLTIP_STYLE} labelFormatter={(v) => formatChartTimestamp(String(v ?? ''), timePrefs, 'tooltip')} />
              <Area type="monotone" dataKey="score" name="Risk Score" stroke="#FF806A" strokeWidth={2.2} fill="url(#taRisk)" dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
