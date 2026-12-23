import { useState, useEffect } from 'react';
import { Database, CheckCircle2, Search } from 'lucide-react';
import client from '../api/client';
import { PageHeader, Spinner } from '../components/shared';

export default function DatasetManagementPage() {
  const [inv, setInv] = useState<any>(null);
  const [compat, setCompat] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');

  useEffect(() => {
    Promise.all([
      client.get('/datasets/inventory'),
      client.get('/datasets/compatibility'),
    ]).then(([a, b]) => {
      setInv(a.data);
      setCompat(b.data);
    }).finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="flex justify-center py-20"><Spinner size={30} /></div>;

  const feats = (compat?.features || []).filter((f: any) =>
    !search || f.cicids2017_column.toLowerCase().includes(search.toLowerCase()) || f.status.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Dataset Management" subtitle="Official CIC-IDS2017 provenance, cleaning audit, and feature compatibility matrix" />

      {inv?.available && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          {[
            { l: 'Raw Records', v: Number(inv.manifest.total_raw_rows).toLocaleString() },
            { l: 'Cleaned Unique', v: Number(inv.manifest.total_cleaned_rows).toLocaleString() },
            { l: 'Exact Dups Removed', v: Number(inv.manifest.exact_duplicates_removed).toLocaleString() },
            { l: 'Classes / Features', v: `${inv.manifest.n_classes} / ${compat?.schema?.n_features || inv.manifest.n_features}` },
          ].map(c => (
            <div key={c.l} className="glass-panel p-5">
              <div className="text-xs text-[#888888] mb-1 flex items-center gap-1.5"><Database size={12} className="text-[#FF3131]" /> {c.l}</div>
              <div className="text-xl font-bold font-mono text-[#F5F5F5]">{c.v}</div>
            </div>
          ))}
        </div>
      )}

      {inv?.class_distribution?.length > 0 && (
        <div className="glass-panel p-6 mb-6 overflow-x-auto">
          <h3 className="text-sm font-semibold text-[#F5F5F5] mb-3">Class Distribution (Raw vs Cleaned)</h3>
          <table className="data-table text-xs">
            <thead>
              <tr><th>Class</th><th className="text-right">Raw</th><th className="text-right">Raw %</th><th className="text-right">Cleaned</th><th className="text-right">Dups Removed</th><th className="text-right">Conflicts</th></tr>
            </thead>
            <tbody>
              {inv.class_distribution.map((r: any) => (
                <tr key={r.label}>
                  <td className="font-medium text-[#F5F5F5]">{r.label}</td>
                  <td className="text-right font-mono">{Number(r.raw_count).toLocaleString()}</td>
                  <td className="text-right font-mono">{r.raw_pct}%</td>
                  <td className="text-right font-mono text-emerald-400">{Number(r.cleaned_count).toLocaleString()}</td>
                  <td className="text-right font-mono text-[#888888]">{Number(r.exact_duplicates_removed).toLocaleString()}</td>
                  <td className="text-right font-mono text-[#FFB000]">{r.conflict_group_hits}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="glass-panel p-6 overflow-x-auto">
        <div className="flex justify-between items-center mb-3">
          <h3 className="text-sm font-semibold text-[#F5F5F5] flex items-center gap-2">
            <CheckCircle2 size={14} className="text-emerald-400" />
            Feature Compatibility Matrix (Schema v{compat?.schema?.schema_version || '—'}, {compat?.schema?.n_features || 0} active)
          </h3>
          <div className="relative">
            <Search size={13} className="absolute left-3 top-2.5 text-[#888888]" />
            <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Filter features..." className="form-input pl-8 py-1.5 text-xs w-48" />
          </div>
        </div>
        <table className="data-table text-xs">
          <thead>
            <tr><th>CIC-IDS2017 Column</th><th>Status</th><th>Unit</th><th>Binary</th><th>Notes</th></tr>
          </thead>
          <tbody>
            {feats.map((f: any) => (
              <tr key={f.cicids2017_column}>
                <td className="font-mono text-[#F5F5F5]">{f.cicids2017_column}</td>
                <td>
                  <span className={`badge ${f.status === 'VERIFIED COMPATIBLE' ? 'badge-low' : 'badge-medium'}`}>{f.status}</span>
                </td>
                <td className="text-[#888888]">{f.unit}</td>
                <td className="font-mono text-[#888888]">{f.is_binary_01_in_dataset}</td>
                <td className="text-[11px] text-[#888888] max-w-md">{f.notes}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
