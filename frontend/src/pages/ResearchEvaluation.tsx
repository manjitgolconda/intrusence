import { useState, useEffect } from 'react';
import { BarChart2, AlertCircle } from 'lucide-react';
import client from '../api/client';
import { PageHeader, Spinner } from '../components/shared';

export default function ResearchEvaluationPage() {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [selectedGraph, setSelectedGraph] = useState<string | null>(null);
  const [graphUrl, setGraphUrl] = useState<string | null>(null);
  const [graphError, setGraphError] = useState<string | null>(null);

  useEffect(() => {
    client.get('/research/summary').then(r => {
      setData(r.data);
      if (r.data?.graphs?.length) setSelectedGraph(r.data.graphs[0]);
    }).finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!selectedGraph) return;
    let active = true;
    let objectUrl: string | null = null;
    setGraphError(null);
    client.get(`/research/graph/${selectedGraph}`, { responseType: 'blob' })
      .then(res => {
        if (!active) return;
        objectUrl = URL.createObjectURL(res.data);
        setGraphUrl(objectUrl);
      })
      .catch(() => {
        if (!active) return;
        setGraphUrl(null);
        setGraphError('Unable to load graph image.');
      });
    return () => {
      active = false;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [selectedGraph]);

  if (loading) return <div className="flex justify-center py-20"><Spinner size={30} /></div>;
  if (!data?.available) {
    return (
      <div className="p-8 max-w-screen-2xl mx-auto">
        <PageHeader title="Research Evaluation" subtitle="Reproducible CIC-IDS2017 experimental evidence (Experiments 1–7)" />
        <div className="glass-panel p-10 text-center text-sm text-[#888888]">
          <AlertCircle size={28} className="mx-auto mb-3 text-[#FFB000]" />
          {data?.message || 'Research artifacts not generated yet.'}
        </div>
      </div>
    );
  }

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Research Evaluation" subtitle={`Untouched deduplicated test set (N = ${Number(data.test_set_size).toLocaleString()} flows) · ${data.model_version}`} />

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
        {[
          { l: 'Exp 1 · IF Only (AUC / F1)', v: `${data.exp1_isolation_forest.roc_auc} / ${data.exp1_isolation_forest.f1_score}` },
          { l: 'Exp 2 · RF Only (Acc / Macro F1)', v: `${(data.exp2_random_forest_multiclass.accuracy*100).toFixed(2)}% / ${data.exp2_random_forest_multiclass.macro_f1}` },
          { l: 'Exp 3 · Hybrid OR (Recall / FPR)', v: `${data.exp3_hybrid_if_rf.recall} / ${(data.exp3_hybrid_if_rf.fpr*100).toFixed(2)}%` },
          { l: 'Exp 5 · Alert Reduction', v: `${data.exp5_correlation_aggregation.alert_reduction_pct}%` },
        ].map(c => (
          <div key={c.l} className="glass-panel p-5">
            <div className="text-xs text-[#888888] mb-1">{c.l}</div>
            <div className="text-lg font-bold font-mono text-[#F5F5F5]">{c.v}</div>
          </div>
        ))}
      </div>

      <div className="glass-panel p-6 mb-6">
        <h3 className="text-sm font-semibold text-[#F5F5F5] mb-3 flex items-center gap-2">
          <BarChart2 size={14} className="text-[#FF3131]" /> Publication Graph Gallery ({data.graphs.length} charts · PNG / SVG / PDF)
        </h3>
        <div className="flex flex-wrap gap-2 mb-4">
          {data.graphs.map((g: string) => (
            <button key={g} onClick={() => setSelectedGraph(g)}
              className={`px-3 py-1 rounded-lg text-xs border transition-colors ${selectedGraph === g ? 'bg-[#E50914]/20 border-[#E50914] text-[#F5F5F5]' : 'bg-[#111111] border-[#262626] text-[#888888] hover:text-[#F5F5F5]'}`}>
              {g.replace(/_/g, ' ')}
            </button>
          ))}
        </div>
        {selectedGraph && (
          <div className="rounded-xl bg-white p-3 flex justify-center min-h-[240px] items-center">
            {graphError ? (
              <span className="text-xs text-red-600">{graphError}</span>
            ) : graphUrl ? (
              <img src={graphUrl} alt={selectedGraph} className="max-h-[520px] object-contain" />
            ) : (
              <Spinner size={24} />
            )}
          </div>
        )}
      </div>

      <div className="glass-panel p-6 overflow-x-auto">
        <h3 className="text-sm font-semibold text-[#F5F5F5] mb-3">Exp 6 · Unseen Attack-Class Evaluation (Leave-One-Class-Out)</h3>
        <table className="data-table text-xs">
          <thead>
            <tr><th>Held-Out Class</th><th className="text-right">Samples</th><th className="text-right">Blind RF %</th><th className="text-right">IF Anomaly %</th><th className="text-right">Hybrid Catch %</th><th>Top Misclassification</th></tr>
          </thead>
          <tbody>
            {(data.exp6_unseen_attack_classes || []).map((r: any) => (
              <tr key={r.held_out_class}>
                <td className="font-mono text-[#F5F5F5]">{r.held_out_class}</td>
                <td className="text-right font-mono">{r.held_out_test_samples.toLocaleString()}</td>
                <td className="text-right font-mono">{r.blind_rf_detected_as_malicious_pct}%</td>
                <td className="text-right font-mono text-[#FFB000]">{r.stage1_if_anomaly_catch_pct}%</td>
                <td className="text-right font-mono text-emerald-400">{r.hybrid_catch_pct}%</td>
                <td className="font-mono text-[#888888]">{r.top_blind_rf_misclassification}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
