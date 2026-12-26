import { useState, useEffect, useMemo } from 'react';
import { Database, CheckCircle2 } from 'lucide-react';
import client from '../../api/client';
import { Spinner } from '../../components/shared';
import FilterToolbar from '../../components/ui/FilterToolbar';

export default function DatasetsTab() {
  const [inv, setInv] = useState<any>(null);
  const [compat, setCompat] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');

  useEffect(() => {
    Promise.all([
      client.get('/datasets/inventory'),
      client.get('/datasets/compatibility'),
    ])
      .then(([a, b]) => {
        setInv(a.data);
        setCompat(b.data);
      })
      .finally(() => setLoading(false));
  }, []);

  const feats = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (compat?.features || []).filter((f: any) => {
      if (statusFilter !== 'ALL' && f.status !== statusFilter) return false;
      if (!q) return true;
      return (
        f.cicids2017_column?.toLowerCase().includes(q) ||
        f.notes?.toLowerCase().includes(q)
      );
    });
  }, [compat, search, statusFilter]);

  if (loading) return <div className="flex justify-center py-20"><Spinner size={28} /></div>;

  return (
    <div className="space-y-4">
      {inv?.available && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[
            { l: 'Raw Records', v: Number(inv.manifest.total_raw_rows).toLocaleString() },
            { l: 'Cleaned Unique', v: Number(inv.manifest.total_cleaned_rows).toLocaleString() },
            { l: 'Exact Duplicates Removed', v: Number(inv.manifest.exact_duplicates_removed).toLocaleString() },
            { l: 'Classes / Active Features', v: `${inv.manifest.n_classes} / ${compat?.schema?.n_features || inv.manifest.n_features}` },
          ].map((c) => (
            <div key={c.l} className="surface-card p-4">
              <div className="text-[12px] flex items-center gap-1.5" style={{ color: 'var(--text-muted)' }}>
                <Database size={12} style={{ color: 'var(--brand-coral)' }} /> {c.l}
              </div>
              <div className="text-[22px] font-bold font-mono tabular-nums mt-1" style={{ color: 'var(--text-primary)' }}>
                {c.v}
              </div>
            </div>
          ))}
        </div>
      )}

      {inv?.class_distribution?.length > 0 && (
        <div className="surface-card overflow-hidden">
          <div className="px-5 py-3.5" style={{ borderBottom: '1px solid var(--border-default)' }}>
            <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              Class Distribution (Raw vs Cleaned)
            </h3>
          </div>
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Class Label</th>
                  <th className="text-right">Raw Count</th>
                  <th className="text-right">Raw %</th>
                  <th className="text-right">Cleaned Count</th>
                  <th className="text-right">Duplicates Removed</th>
                  <th className="text-right">Conflicts</th>
                </tr>
              </thead>
              <tbody>
                {inv.class_distribution.map((r: any) => (
                  <tr key={r.label}>
                    <td className="font-medium">{r.label}</td>
                    <td className="text-right font-mono tabular-nums">{Number(r.raw_count).toLocaleString()}</td>
                    <td className="text-right font-mono tabular-nums">{r.raw_pct}%</td>
                    <td className="text-right font-mono tabular-nums" style={{ color: 'var(--success)' }}>{Number(r.cleaned_count).toLocaleString()}</td>
                    <td className="text-right font-mono tabular-nums" style={{ color: 'var(--text-muted)' }}>{Number(r.exact_duplicates_removed).toLocaleString()}</td>
                    <td className="text-right font-mono tabular-nums" style={{ color: 'var(--warning)' }}>{r.conflict_group_hits}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="space-y-2">
        <h3 className="text-[14.5px] font-semibold flex items-center gap-2 px-1" style={{ color: 'var(--text-primary)' }}>
          <CheckCircle2 size={15} style={{ color: 'var(--success)' }} />
          Feature Compatibility Matrix (Schema v{compat?.schema?.schema_version || '—'}, {compat?.schema?.n_features || 0} active)
        </h3>
        <FilterToolbar
          search={search}
          onSearchChange={setSearch}
          searchPlaceholder="Filter feature names or notes…"
          matchCount={feats.length}
          matchLabel="features"
        >
          <select
            aria-label="Compatibility status filter"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="form-input form-input-sm form-select w-auto min-w-[180px]"
          >
            <option value="ALL">All Statuses</option>
            <option value="VERIFIED COMPATIBLE">Verified Compatible</option>
            <option value="EXCLUDED">Excluded</option>
          </select>
        </FilterToolbar>

        <div className="surface-card overflow-hidden">
          <div className="overflow-x-auto max-h-[50vh]">
            <table className="data-table">
              <thead>
                <tr>
                  <th>CIC-IDS2017 Column</th>
                  <th>Status</th>
                  <th>Unit</th>
                  <th>Binary</th>
                  <th>Validation Notes</th>
                </tr>
              </thead>
              <tbody>
                {feats.map((f: any) => (
                  <tr key={f.cicids2017_column}>
                    <td className="font-mono text-[12px]">{f.cicids2017_column}</td>
                    <td>
                      <span className={`badge ${f.status === 'VERIFIED COMPATIBLE' ? 'badge-success' : 'badge-medium'}`}>
                        {f.status}
                      </span>
                    </td>
                    <td className="text-[12px]" style={{ color: 'var(--text-muted)' }}>{f.unit}</td>
                    <td className="font-mono text-[12px]" style={{ color: 'var(--text-muted)' }}>{f.is_binary_01_in_dataset}</td>
                    <td className="text-[12px] max-w-md" style={{ color: 'var(--text-secondary)' }}>{f.notes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
