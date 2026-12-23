import { useState, useEffect } from 'react';
import { Gauge, RefreshCw } from 'lucide-react';
import client from '../api/client';
import { PageHeader, Spinner } from '../components/shared';

export default function SystemPerformancePage() {
  const [health, setHealth] = useState<any>(null);
  const [bench, setBench] = useState<any>(null);
  const [ml, setMl] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [h, b, m] = await Promise.all([
        client.get('/system/health'),
        client.get('/system/benchmarks'),
        client.get('/ml/status'),
      ]);
      setHealth(h.data);
      setBench(b.data);
      setMl(m.data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  if (loading) return <div className="flex justify-center py-20"><Spinner size={30} /></div>;

  const pct = ml?.latency_percentiles || {};

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="System Performance" subtitle="Live CPU, RAM, queue depth, inference latency percentiles, and benchmark reports">
        <button onClick={load} className="btn btn-ghost btn-sm"><RefreshCw size={13} /> Refresh</button>
      </PageHeader>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
        {[
          { l: 'CPU Utilisation', v: `${health?.cpu_percent ?? 0}%` },
          { l: 'RAM Usage', v: `${health?.ram_percent ?? 0}%`, sub: `${health?.ram_used_mb ?? 0} / ${health?.ram_total_mb ?? 0} MB` },
          { l: 'DB Size (WAL)', v: `${health?.db_size_mb ?? 0} MB` },
          { l: 'Capture Queue / Drops', v: `${health?.queue_depth ?? 0} / ${health?.dropped_packets ?? 0}` },
          { l: 'Model Load Time', v: `${ml?.model_load_ms ?? 0} ms` },
          { l: 'Inference P50', v: `${pct.p50_ms ?? 0} ms/flow` },
          { l: 'Inference P95', v: `${pct.p95_ms ?? 0} ms/flow` },
          { l: 'Inference P99', v: `${pct.p99_ms ?? 0} ms/flow` },
        ].map(c => (
          <div key={c.l} className="glass-panel p-5">
            <div className="text-xs text-[#888888] flex items-center gap-1.5 mb-1"><Gauge size={12} className="text-[#FF3131]" /> {c.l}</div>
            <div className="text-xl font-bold font-mono text-[#F5F5F5]">{c.v}</div>
            {c.sub && <div className="text-[11px] text-[#888888] mt-1">{c.sub}</div>}
          </div>
        ))}
      </div>

      <div className="glass-panel p-6">
        <h3 className="text-sm font-semibold text-[#F5F5F5] mb-3">Latest Executed Benchmark</h3>
        {!bench?.available ? (
          <p className="text-xs text-[#888888]">{bench?.message || 'No benchmark recorded yet.'}</p>
        ) : (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            {Object.entries(bench.summary || bench).map(([k, v]: any) => (
              <div key={k} className="p-3 rounded-xl bg-[#111111] border border-[#262626]">
                <div className="text-[#888888] mb-0.5">{k.replace(/_/g, ' ')}</div>
                <div className="font-mono font-semibold text-[#F5F5F5]">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
