import { useState, useEffect } from 'react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { Cpu, RefreshCw, AlertTriangle, RotateCcw, Activity } from 'lucide-react';
import client from '../api/client';
import { CHART_TOOLTIP_STYLE, PageHeader, Spinner } from '../components/shared';

export default function MLAnalyticsPage() {
  const [status, setStatus] = useState<any>(null);
  const [versions, setVersions] = useState<any>(null);
  const [drift, setDrift] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [reloading, setReloading] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const [s, v, d] = await Promise.all([
        client.get('/ml/status'),
        client.get('/ml/versions'),
        client.get('/ml/drift'),
      ]);
      setStatus(s.data);
      setVersions(v.data);
      setDrift(d.data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const reloadModels = async () => {
    setReloading(true);
    try {
      const r = await client.post('/ml/reload');
      setMsg(r.data.message);
      await load();
    } finally {
      setReloading(false);
    }
  };

  const handleRollback = async () => {
    try {
      const r = await client.post('/ml/rollback');
      setMsg(r.data.message);
      await load();
    } catch (e: any) {
      setMsg(e.response?.data?.detail || 'Rollback unavailable.');
    }
  };

  if (loading) return <div className="flex justify-center py-20"><Spinner size={32} /></div>;

  const s1 = status?.metrics?.stage1_isolation_forest;
  const s2 = status?.metrics?.stage2_random_forest;
  const comb = status?.metrics?.combined_system;
  const perClass = s2?.per_class_f1 ? Object.entries(s2.per_class_f1).map(([name, f1]) => ({ name, f1: Number(f1) })) : [];
  const topFeats = s2?.top_feature_importances || [];

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="ML Model Analytics" subtitle="Offline CIC-IDS2017 benchmark evaluation, version history, and live drift monitoring">
        <button onClick={handleRollback} className="btn btn-ghost btn-sm"><RotateCcw size={13} /> Rollback</button>
        <button onClick={reloadModels} disabled={reloading} className="btn btn-ghost btn-sm">
          {reloading ? <Spinner size={13} /> : <RefreshCw size={13} />} Reload Models
        </button>
      </PageHeader>

      {msg && <div className="mb-4 p-3 rounded-xl text-xs bg-[#181818] border border-[#262626] text-[#F5F5F5]">{msg}</div>}

      <div className="flex items-start gap-3 p-4 rounded-xl mb-5 text-xs bg-[#111111] border border-[#262626] text-[#888888]">
        <AlertTriangle size={15} className="text-[#FFB000] flex-shrink-0 mt-0.5" />
        <div>
          <strong className="text-[#F5F5F5]">Benchmark vs Live Accuracy Notice:</strong> Metrics below are measured on the untouched deduplicated CIC-IDS2017 offline test split and MUST NOT be interpreted as live network detection accuracy.
          {status?.dataset_warning && <span className="text-[#FFB000] block mt-1">{status.dataset_warning}</span>}
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
        {[
          { label: 'Model Version', value: status?.model_version || 'Not loaded', sub: `Schema v${status?.schema_version || '—'} (${status?.n_features || 0} features) · ${status?.live_eligible ? 'LIVE ELIGIBLE' : 'BLOCKED IN LIVE'}` },
          { label: 'Stage 1 (IF) F1 / AUC', value: s1 ? `${s1.f1_score} / ${s1.roc_auc ?? '—'}` : '—', sub: s1 ? `FPR ${s1.false_positive_rate} · Thresh ${s1.threshold_score ?? '—'}` : '' },
          { label: 'Stage 2 (RF) Acc / Macro F1', value: s2 ? `${(s2.accuracy * 100).toFixed(2)}% / ${s2.macro_f1}` : '—', sub: s2 ? `Wt F1 ${s2.weighted_f1} · ${s2.inference_ms_per_flow} ms/flow` : '' },
          { label: 'Hybrid OR F1 / Recall', value: comb ? `${comb.combined_binary_f1} / ${comb.combined_binary_recall}` : '—', sub: comb ? `FPR ${comb.combined_fpr}` : '' },
        ].map(c => (
          <div key={c.label} className="glass-panel p-5">
            <div className="flex items-center gap-2 text-xs text-[#888888] mb-1"><Cpu size={13} className="text-[#FF3131]" /> {c.label}</div>
            <div className="text-lg font-bold font-mono text-[#F5F5F5]">{c.value}</div>
            <div className="text-[11px] text-[#888888] mt-1">{c.sub}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 mb-6">
        <div className="glass-panel p-6">
          <h3 className="text-base font-semibold text-[#F5F5F5] mb-1">Per-Class Test F1 Score</h3>
          <p className="text-xs text-[#888888] mb-4">Evaluated on untouched deduplicated test split</p>
          <div className="h-[320px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={perClass} layout="vertical" margin={{ left: 20, right: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#262626" horizontal={false} />
                <XAxis type="number" domain={[0, 1]} stroke="#888888" fontSize={10} />
                <YAxis type="category" dataKey="name" stroke="#888888" fontSize={10} width={140} />
                <Tooltip {...CHART_TOOLTIP_STYLE} />
                <Bar dataKey="f1" fill="#E50914" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-panel p-6">
          <h3 className="text-base font-semibold text-[#F5F5F5] mb-1">Global Random Forest Feature Importances</h3>
          <p className="text-xs text-[#888888] mb-4">Top measured flow features driving multiclass classification</p>
          <div className="h-[320px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={topFeats.slice(0, 15)} layout="vertical" margin={{ left: 20, right: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#262626" horizontal={false} />
                <XAxis type="number" stroke="#888888" fontSize={10} />
                <YAxis type="category" dataKey="feature" stroke="#888888" fontSize={10} width={160} />
                <Tooltip {...CHART_TOOLTIP_STYLE} />
                <Bar dataKey="importance" fill="#FF6B00" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="glass-panel p-6 overflow-x-auto">
          <h3 className="text-sm font-semibold text-[#F5F5F5] mb-3">Registered Model Versions</h3>
          <table className="data-table text-xs">
            <thead>
              <tr><th>Version</th><th>Dataset</th><th>Status</th><th>Live Eligible</th></tr>
            </thead>
            <tbody>
              {(versions?.versions || []).map((v: any) => (
                <tr key={v.version}>
                  <td className="font-mono text-[#F5F5F5]">{v.version}</td>
                  <td className="text-[#888888]">{v.dataset_type}</td>
                  <td><span className={`badge ${v.status === 'validated' ? 'badge-low' : 'badge-medium'}`}>{v.status}</span></td>
                  <td className="font-mono">{v.promoted_for_live ? 'ACTIVE' : 'NO'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="glass-panel p-6">
          <h3 className="text-sm font-semibold text-[#F5F5F5] mb-3 flex items-center gap-2">
            <Activity size={14} className="text-[#FF3131]" /> Live Model Drift Monitoring
          </h3>
          <div className="grid grid-cols-3 gap-3 text-xs mb-3">
            <div className="p-3 rounded-lg bg-[#111111] border border-[#262626]">
              <div className="text-[#888888]">Status</div>
              <div className="font-mono font-bold text-[#F5F5F5]">{drift?.status || '—'}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#111111] border border-[#262626]">
              <div className="text-[#888888]">Live Window</div>
              <div className="font-mono font-bold text-[#F5F5F5]">{drift?.window_flows ?? 0} flows</div>
            </div>
            <div className="p-3 rounded-lg bg-[#111111] border border-[#262626]">
              <div className="text-[#888888]">Max PSI / FP Rate</div>
              <div className="font-mono font-bold text-[#F5F5F5]">{drift?.max_psi ?? 0} / {((drift?.analyst_false_positive_rate ?? 0)*100).toFixed(1)}%</div>
            </div>
          </div>
          <p className="text-[11px] text-[#888888]">{drift?.retrain_policy}</p>
        </div>
      </div>
    </div>
  );
}
