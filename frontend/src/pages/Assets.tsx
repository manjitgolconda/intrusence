import { useState, useEffect } from 'react';
import { Server, Plus, Trash2, AlertCircle } from 'lucide-react';
import client from '../api/client';
import { PageHeader, EmptyState } from '../components/shared';

export default function AssetsPage() {
  const [assets, setAssets] = useState<any[]>([]);
  const [categories, setCategories] = useState<Record<string, { label: string; criticality: number }>>({});
  const [ip, setIp] = useState('');
  const [hostname, setHostname] = useState('');
  const [category, setCategory] = useState('general_workstation');
  const [owner, setOwner] = useState('');
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    const res = await client.get('/assets');
    setAssets(res.data.assets || []);
    setCategories(res.data.categories || {});
  };

  useEffect(() => { load(); }, []);

  const addAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await client.post('/assets', { ip_address: ip, hostname: hostname || undefined, category, owner: owner || undefined });
      setIp(''); setHostname(''); setOwner('');
      await load();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to add asset.');
    }
  };

  const removeAsset = async (id: number) => {
    try {
      await client.delete(`/assets/${id}`);
      await load();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Delete requires admin role.');
    }
  };

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Asset Management" subtitle="Host criticality inventory used by the dynamic Risk Scoring Engine (10% weight)" />

      {error && (
        <div className="flex items-center gap-2 p-4 rounded-xl mb-5 text-sm bg-[#181818] border border-red-500/40 text-[#FF3131]">
          <AlertCircle size={16} /> <span>{error}</span>
        </div>
      )}

      <form onSubmit={addAsset} className="glass-panel p-5 mb-6 grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
        <div>
          <label className="text-[11px] text-[#888888] block mb-1">IP Address *</label>
          <input value={ip} onChange={e => setIp(e.target.value)} required placeholder="10.0.0.5" className="form-input py-2 text-sm" />
        </div>
        <div>
          <label className="text-[11px] text-[#888888] block mb-1">Hostname</label>
          <input value={hostname} onChange={e => setHostname(e.target.value)} placeholder="db-prod-01" className="form-input py-2 text-sm" />
        </div>
        <div>
          <label className="text-[11px] text-[#888888] block mb-1">Asset Category</label>
          <select value={category} onChange={e => setCategory(e.target.value)} className="form-input form-select py-2 text-sm">
            {Object.entries(categories).map(([k, v]) => (
              <option key={k} value={k}>{v.label} (crit {v.criticality})</option>
            ))}
          </select>
        </div>
        <div>
          <label className="text-[11px] text-[#888888] block mb-1">Owner</label>
          <input value={owner} onChange={e => setOwner(e.target.value)} placeholder="SOC / Infra" className="form-input py-2 text-sm" />
        </div>
        <button type="submit" className="btn btn-primary py-2.5 justify-center"><Plus size={14} /> Add Asset</button>
      </form>

      <div className="glass-panel overflow-hidden">
        <table className="data-table">
          <thead>
            <tr>
              <th>IP Address</th>
              <th>Hostname</th>
              <th>Category</th>
              <th>Criticality (1–5)</th>
              <th>Owner</th>
              <th className="text-right">Action</th>
            </tr>
          </thead>
          <tbody>
            {assets.length === 0 ? <EmptyState message="No assets registered yet. Default criticality (3.0) applies to unlisted hosts." /> : assets.map(a => (
              <tr key={a.id}>
                <td className="font-mono text-xs text-[#F5F5F5] flex items-center gap-2"><Server size={13} className="text-[#FF6B00]" /> {a.ip_address}</td>
                <td className="text-xs text-[#F5F5F5]">{a.hostname || '—'}</td>
                <td><span className="badge badge-low">{categories[a.category]?.label || a.category}</span></td>
                <td className="font-mono text-xs font-bold text-[#FFB000]">{a.criticality} / 5.0</td>
                <td className="text-xs text-[#888888]">{a.owner || '—'}</td>
                <td className="text-right">
                  <button onClick={() => removeAsset(a.id)} className="btn btn-ghost btn-sm text-[#FF3131]"><Trash2 size={13} /></button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
