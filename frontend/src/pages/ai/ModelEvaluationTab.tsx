import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { AlertTriangle, ArrowRight } from 'lucide-react';
import client from '../../api/client';
import { CHART_TOOLTIP_STYLE, Spinner } from '../../components/shared';

export default function ModelEvaluationTab() {
  const navigate = useNavigate();
  const [status, setStatus] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    client.get('/ml/status').then((r) => setStatus(r.data)).finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="flex justify-center py-20"><Spinner size={28} /></div>;

  const s1 = status?.metrics?.stage1_isolation_forest;
  const s2 = status?.metrics?.stage2_random_forest;
  const comb = status?.metrics?.combined_system;
  const perClass = s2?.per_class_f1
    ? Object.entries(s2.per_class_f1).map(([name, f1]) => ({ name, f1: Number(f1) }))
    : [];
  const topFeats = s2?.top_feature_importances || [];

  return (
    <div className="space-y-4">
      {/* Mandatory Offline Benchmark Disclaimer */}
      <div
        className="flex items-start gap-3 p-4 rounded-xl text-[12.5px]"
        style={{ background: 'rgba(251,191,36,0.08)', border: '1px solid rgba(251,191,36,0.32)', color: 'var(--text-secondary)' }}
      >
        <AlertTriangle size={16} style={{ color: 'var(--warning)' }} className="flex-shrink-0 mt-0.5" />
        <div>
          <strong style={{ color: 'var(--text-primary)' }}>Offline CIC-IDS2017 Benchmark Evaluation:</strong>{' '}
          All scores below are measured on the untouched, deduplicated offline test split. They are <strong>not</strong> live network detection accuracy.
          {status?.dataset_warning && <span className="block mt-1" style={{ color: 'var(--warning)' }}>{status.dataset_warning}</span>}
        </div>
      </div>

      {/* Key Metrics */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { l: 'RF Accuracy', v: s2 ? `${(s2.accuracy * 100).toFixed(2)}%` : '—', sub: `Weighted F1: ${s2?.weighted_f1 ?? '—'}` },
          { l: 'RF Macro F1', v: s2?.macro_f1 ?? '—', sub: `Precision / Recall weighted across 15 classes` },
          { l: 'Stage 1 (IF) ROC-AUC / F1', v: s1 ? `${s1.roc_auc ?? '—'} / ${s1.f1_score}` : '—', sub: `FPR: ${s1?.false_positive_rate ?? '—'} · Thresh: ${s1?.threshold_score ?? '—'}` },
          { l: 'Hybrid OR Recall / FPR', v: comb ? `${comb.combined_binary_recall} / ${comb.combined_fpr}` : '—', sub: `Combined F1: ${comb?.combined_binary_f1 ?? '—'}` },
        ].map((k) => (
          <div key={k.l} className="surface-card p-4">
            <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>{k.l}</div>
            <div className="text-[20px] font-bold font-mono tabular-nums mt-1" style={{ color: 'var(--text-primary)' }}>{k.v}</div>
            <div className="text-[11.5px] mt-1" style={{ color: 'var(--text-muted)' }}>{k.sub}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="surface-card p-5">
          <div className="flex justify-between items-center mb-4">
            <div>
              <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>Per-Class Test F1 Score</h3>
              <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>Deduplicated CIC-IDS2017 test split</p>
            </div>
            <button type="button" onClick={() => navigate('/ai-research/research')} className="btn btn-ghost btn-xs" style={{ color: 'var(--brand-peach)' }}>
              Confusion Matrix <ArrowRight size={12} />
            </button>
          </div>
          <div className="h-[340px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={perClass} layout="vertical" margin={{ left: 16, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#3C272D" horizontal={false} />
                <XAxis type="number" domain={[0, 1]} stroke="#B99DA2" fontSize={11} />
                <YAxis type="category" dataKey="name" stroke="#E2C8C5" fontSize={11} width={145} />
                <Tooltip {...CHART_TOOLTIP_STYLE} />
                <Bar dataKey="f1" name="F1 Score" fill="#E25454" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="surface-card p-5">
          <div className="mb-4">
            <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>Top Random Forest Feature Importances</h3>
            <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>Primary flow features driving multiclass decisions</p>
          </div>
          <div className="h-[340px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={topFeats.slice(0, 15)} layout="vertical" margin={{ left: 16, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#3C272D" horizontal={false} />
                <XAxis type="number" stroke="#B99DA2" fontSize={11} />
                <YAxis type="category" dataKey="feature" stroke="#E2C8C5" fontSize={11} width={165} />
                <Tooltip {...CHART_TOOLTIP_STYLE} />
                <Bar dataKey="importance" name="Importance" fill="#FF806A" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}
