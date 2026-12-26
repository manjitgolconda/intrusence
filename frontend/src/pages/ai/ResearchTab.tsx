import { useState, useEffect, useMemo } from 'react';
import {
  ChevronLeft, ChevronRight, Download, Maximize2, Minimize2, AlertCircle, Search
} from 'lucide-react';
import client from '../../api/client';
import { Spinner } from '../../components/shared';
import { useSectionFilters } from '../../hooks/useFilters';
import { useToast } from '../../components/ui/ToastContext';

const GRAPH_CATEGORIES = [
  'All',
  'Dataset Analysis',
  'Feature Analysis',
  'Model Evaluation',
  'Detection Performance',
  'Risk and Alert Analysis',
  'System Performance',
  'Model Drift',
];

function categorizeGraph(name: string): string {
  if (name.startsWith('01_') || name.startsWith('02_')) return 'Dataset Analysis';
  if (name.startsWith('03_') || name.startsWith('04_')) return 'Feature Analysis';
  if (name.startsWith('05_') || name.startsWith('06_') || name.startsWith('07_') || name.startsWith('08_') || name.startsWith('09_')) {
    return 'Model Evaluation';
  }
  if (name.startsWith('10_') || name.startsWith('11_') || name.startsWith('12_')) return 'Detection Performance';
  if (name.startsWith('13_') || name.startsWith('14_') || name.startsWith('15_')) return 'Risk and Alert Analysis';
  if (name.startsWith('16_') || name.startsWith('17_') || name.startsWith('18_') || name.startsWith('19_')) return 'System Performance';
  if (name.startsWith('20_')) return 'Model Drift';
  return 'Model Evaluation';
}

function prettyGraphName(name: string): string {
  return name.replace(/^\d+_/, '').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export default function ResearchTab() {
  const { notify } = useToast();
  const { filters, setFilters } = useSectionFilters('research');

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [graphUrl, setGraphUrl] = useState<string | null>(null);
  const [graphError, setGraphError] = useState<string | null>(null);
  const [fullscreen, setFullscreen] = useState(false);

  useEffect(() => {
    client
      .get('/research/summary')
      .then((r) => {
        setData(r.data);
        if (r.data?.graphs?.length && !filters.selectedGraph) {
          setFilters({ selectedGraph: r.data.graphs[0] });
        }
      })
      .finally(() => setLoading(false));
  }, []);

  const allGraphs: string[] = data?.graphs || [];

  const filteredGraphs = useMemo(() => {
    const q = filters.search.trim().toLowerCase();
    return allGraphs.filter((g) => {
      const cat = categorizeGraph(g);
      if (filters.category !== 'All' && cat !== filters.category) return false;
      if (!q) return true;
      return g.toLowerCase().includes(q) || prettyGraphName(g).toLowerCase().includes(q) || cat.toLowerCase().includes(q);
    });
  }, [allGraphs, filters.category, filters.search]);

  const activeGraph =
    filters.selectedGraph && filteredGraphs.includes(filters.selectedGraph)
      ? filters.selectedGraph
      : filteredGraphs[0] || null;

  useEffect(() => {
    if (!activeGraph) {
      setGraphUrl(null);
      return;
    }
    let active = true;
    let objectUrl: string | null = null;
    setGraphError(null);
    client
      .get(`/research/graph/${activeGraph}`, { params: { format: 'png' }, responseType: 'blob' })
      .then((res) => {
        if (!active) return;
        objectUrl = URL.createObjectURL(res.data);
        setGraphUrl(objectUrl);
      })
      .catch(() => {
        if (!active) return;
        setGraphUrl(null);
        setGraphError('Unable to load publication chart image.');
      });
    return () => {
      active = false;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [activeGraph]);

  const downloadFormat = async (fmt: 'png' | 'svg' | 'pdf') => {
    if (!activeGraph) return;
    try {
      const res = await client.get(`/research/graph/${activeGraph}`, {
        params: { format: fmt },
        responseType: 'blob',
      });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${activeGraph}.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
      notify(`Downloaded ${activeGraph}.${fmt}`, 'success');
    } catch {
      notify(`Unable to export ${fmt.toUpperCase()} for this chart.`, 'error');
    }
  };

  const activeIdx = activeGraph ? filteredGraphs.indexOf(activeGraph) : -1;
  const goPrev = () => {
    if (activeIdx > 0) setFilters({ selectedGraph: filteredGraphs[activeIdx - 1] });
  };
  const goNext = () => {
    if (activeIdx >= 0 && activeIdx < filteredGraphs.length - 1) {
      setFilters({ selectedGraph: filteredGraphs[activeIdx + 1] });
    }
  };

  if (loading) return <div className="flex justify-center py-20"><Spinner size={28} /></div>;
  if (!data?.available) {
    return (
      <div className="surface-card p-10 text-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
        <AlertCircle size={26} className="mx-auto mb-3" style={{ color: 'var(--warning)' }} />
        {data?.message || 'Research artifacts have not been generated yet.'}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { l: 'Exp 1 · IF Only (AUC / F1)', v: `${data.exp1_isolation_forest.roc_auc} / ${data.exp1_isolation_forest.f1_score}` },
          { l: 'Exp 2 · RF Only (Acc / Macro F1)', v: `${(data.exp2_random_forest_multiclass.accuracy * 100).toFixed(2)}% / ${data.exp2_random_forest_multiclass.macro_f1}` },
          { l: 'Exp 3 · Hybrid OR (Recall / FPR)', v: `${data.exp3_hybrid_if_rf.recall} / ${(data.exp3_hybrid_if_rf.fpr * 100).toFixed(2)}%` },
          { l: 'Exp 5 · Alert Reduction', v: `${data.exp5_correlation_aggregation.alert_reduction_pct}%` },
        ].map((c) => (
          <div key={c.l} className="surface-card p-4">
            <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>{c.l}</div>
            <div className="text-[19px] font-bold font-mono tabular-nums mt-1" style={{ color: 'var(--text-primary)' }}>{c.v}</div>
          </div>
        ))}
      </div>

      {/* Categorized Searchable Graph Browser */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-4 surface-card p-4 space-y-3 max-h-[640px] flex flex-col">
          <div>
            <h3 className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              Publication Charts ({filteredGraphs.length} / {allGraphs.length})
            </h3>
            <p className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
              Untouched test set (N = {Number(data.test_set_size).toLocaleString()} flows)
            </p>
          </div>

          <div className="relative">
            <Search size={13} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-muted)' }} />
            <input
              value={filters.search}
              onChange={(e) => setFilters({ search: e.target.value })}
              placeholder="Search charts…"
              className="form-input form-input-sm form-input-with-icon"
            />
          </div>

          <select
            aria-label="Filter charts by category"
            value={filters.category}
            onChange={(e) => setFilters({ category: e.target.value })}
            className="form-input form-input-sm form-select"
          >
            {GRAPH_CATEGORIES.map((c) => (
              <option key={c} value={c}>{c === 'All' ? 'All 7 Categories' : c}</option>
            ))}
          </select>

          <div className="flex-1 overflow-y-auto space-y-1.5 pr-1">
            {filteredGraphs.map((g) => {
              const selected = activeGraph === g;
              return (
                <button
                  key={g}
                  type="button"
                  onClick={() => setFilters({ selectedGraph: g })}
                  className="w-full text-left px-3 py-2 rounded-lg transition-colors"
                  style={{
                    background: selected ? 'var(--bg-selected)' : 'var(--bg-input)',
                    border: `1px solid ${selected ? 'var(--brand-wine)' : 'transparent'}`,
                  }}
                >
                  <div className="text-[12.5px] font-medium truncate" style={{ color: selected ? 'var(--brand-blush)' : 'var(--text-primary)' }}>
                    {prettyGraphName(g)}
                  </div>
                  <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                    {categorizeGraph(g)}
                  </div>
                </button>
              );
            })}
            {filteredGraphs.length === 0 && (
              <p className="text-center py-8 text-[12px]" style={{ color: 'var(--text-muted)' }}>
                No charts match your filter.
              </p>
            )}
          </div>
        </div>

        {/* Chart Preview Panel */}
        <div className={fullscreen ? 'fixed inset-4 z-50 surface-elevated p-5 flex flex-col' : 'lg:col-span-8 surface-card p-5 flex flex-col'}>
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div className="min-w-0">
              <div className="text-[15px] font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
                {activeGraph ? prettyGraphName(activeGraph) : 'Select a chart'}
              </div>
              {activeGraph && (
                <div className="text-[11.5px]" style={{ color: 'var(--brand-peach)' }}>
                  {categorizeGraph(activeGraph)} · {activeIdx + 1} of {filteredGraphs.length}
                </div>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <button type="button" onClick={goPrev} disabled={activeIdx <= 0} className="btn btn-ghost btn-xs" aria-label="Previous chart">
                <ChevronLeft size={13} /> Prev
              </button>
              <button type="button" onClick={goNext} disabled={activeIdx < 0 || activeIdx >= filteredGraphs.length - 1} className="btn btn-ghost btn-xs" aria-label="Next chart">
                Next <ChevronRight size={13} />
              </button>
              {activeGraph && (
                <>
                  <button type="button" onClick={() => downloadFormat('png')} className="btn btn-ghost btn-xs">
                    <Download size={12} /> PNG
                  </button>
                  <button type="button" onClick={() => downloadFormat('svg')} className="btn btn-ghost btn-xs">
                    SVG
                  </button>
                  <button type="button" onClick={() => downloadFormat('pdf')} className="btn btn-ghost btn-xs">
                    PDF
                  </button>
                </>
              )}
              <button type="button" onClick={() => setFullscreen((f) => !f)} className="btn btn-ghost btn-xs" aria-label="Toggle fullscreen preview">
                {fullscreen ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
              </button>
            </div>
          </div>

          <div className={`rounded-xl bg-white p-3 flex items-center justify-center ${fullscreen ? 'flex-1 overflow-auto' : 'min-h-[420px]'}`}>
            {graphError ? (
              <span className="text-[13px] text-red-700">{graphError}</span>
            ) : graphUrl ? (
              <img src={graphUrl} alt={activeGraph ? prettyGraphName(activeGraph) : 'Research chart'} className="max-h-[540px] max-w-full object-contain" />
            ) : (
              <Spinner size={24} />
            )}
          </div>
        </div>
      </div>

      {/* Exp 6 Leave-One-Class-Out Table */}
      <div className="surface-card overflow-hidden">
        <div className="px-5 py-3.5" style={{ borderBottom: '1px solid var(--border-default)' }}>
          <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            Experiment 6 · Unseen Attack-Class Evaluation (Leave-One-Class-Out)
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Held-Out Class</th>
                <th className="text-right">Samples</th>
                <th className="text-right">Blind RF %</th>
                <th className="text-right">IF Anomaly %</th>
                <th className="text-right">Hybrid Catch %</th>
                <th>Top Misclassification</th>
              </tr>
            </thead>
            <tbody>
              {(data.exp6_unseen_attack_classes || []).map((r: any) => (
                <tr key={r.held_out_class}>
                  <td className="font-mono text-[12.5px]">{r.held_out_class}</td>
                  <td className="text-right font-mono">{r.held_out_test_samples.toLocaleString()}</td>
                  <td className="text-right font-mono">{r.blind_rf_detected_as_malicious_pct}%</td>
                  <td className="text-right font-mono" style={{ color: 'var(--warning)' }}>{r.stage1_if_anomaly_catch_pct}%</td>
                  <td className="text-right font-mono" style={{ color: 'var(--success)' }}>{r.hybrid_catch_pct}%</td>
                  <td className="font-mono text-[12px]" style={{ color: 'var(--text-muted)' }}>{r.top_blind_rf_misclassification}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
