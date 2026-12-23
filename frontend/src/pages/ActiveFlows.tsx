import { useState, useEffect, useCallback } from 'react';
import { GitBranch, RefreshCw } from 'lucide-react';
import client from '../api/client';
import { DataSourceBadge, PageHeader, EmptyState } from '../components/shared';
import { useWebSocket } from '../hooks/useWebSocket';

export default function ActiveFlowsPage() {
  const [tab, setTab] = useState<'active' | 'history'>('active');
  const [activeFlows, setActiveFlows] = useState<any[]>([]);
  const [counts, setCounts] = useState({ active_count: 0, completed_total: 0, evicted_total: 0 });
  const [history, setHistory] = useState<any[]>([]);
  const [source, setSource] = useState('all');

  const { data: wsFlows } = useWebSocket<{ active: any[]; active_count: number }>('flows', tab === 'active');

  const load = useCallback(async () => {
    try {
      const [aRes, hRes] = await Promise.all([
        client.get('/flows/active'),
        client.get('/flows/history', { params: { page: 1, page_size: 50, data_source: source } }),
      ]);
      setActiveFlows(aRes.data.flows || []);
      setCounts({
        active_count: aRes.data.active_count || 0,
        completed_total: aRes.data.completed_total || 0,
        evicted_total: aRes.data.evicted_total || 0,
      });
      setHistory(hRes.data.items || []);
    } catch {
      // ignore
    }
  }, [source]);

  useEffect(() => {
    load();
    const id = setInterval(load, 4000);
    return () => clearInterval(id);
  }, [load]);

  useEffect(() => {
    if (wsFlows?.active) {
      setActiveFlows(wsFlows.active);
      setCounts(c => ({ ...c, active_count: wsFlows.active_count }));
    }
  }, [wsFlows]);

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Bidirectional Network Flows" subtitle="Real-time 5-tuple flow table and completed flow history">
        <button onClick={load} className="btn btn-ghost btn-sm"><RefreshCw size={13} /> Refresh</button>
      </PageHeader>

      <div className="grid grid-cols-3 gap-4 mb-6">
        {[
          { label: 'Active Flows', value: counts.active_count },
          { label: 'Completed (Session)', value: counts.completed_total },
          { label: 'Table Evictions', value: counts.evicted_total },
        ].map(c => (
          <div key={c.label} className="glass-panel p-4 flex items-center gap-3">
            <GitBranch size={18} className="text-[#FF6B00]" />
            <div>
              <div className="text-xl font-bold font-mono text-[#F5F5F5]">{c.value}</div>
              <div className="text-xs text-[#888888]">{c.label}</div>
            </div>
          </div>
        ))}
      </div>

      <div className="flex items-center gap-2 mb-4">
        <button onClick={() => setTab('active')} className={`btn btn-sm ${tab === 'active' ? 'btn-primary' : 'btn-ghost'}`}>
          Active Flows ({counts.active_count})
        </button>
        <button onClick={() => setTab('history')} className={`btn btn-sm ${tab === 'history' ? 'btn-primary' : 'btn-ghost'}`}>
          Completed Flows ({history.length})
        </button>
        {tab === 'history' && (
          <select value={source} onChange={e => setSource(e.target.value)} className="form-input form-select py-1.5 text-xs w-auto ml-auto">
            {['all', 'live', 'pcap', 'demo'].map(s => <option key={s} value={s}>{s.toUpperCase()}</option>)}
          </select>
        )}
      </div>

      <div className="glass-panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Flow ID</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Proto</th>
                <th>Duration (s)</th>
                <th>Fwd / Bwd Pkts</th>
                <th>Fwd / Bwd Bytes</th>
                <th>State</th>
                {tab === 'history' && <th>Reason</th>}
                {tab === 'history' && <th>Source</th>}
              </tr>
            </thead>
            <tbody>
              {(tab === 'active' ? activeFlows : history).length === 0 ? (
                <EmptyState message={tab === 'active' ? 'No active live flows.' : 'No completed flows persisted yet.'} />
              ) : (tab === 'active' ? activeFlows : history).map((f: any) => (
                <tr key={f.flow_id + (f.id || '')}>
                  <td className="font-mono text-xs text-[#888888]">{f.flow_id}</td>
                  <td className="font-mono text-xs text-[#F5F5F5]">{f.src_ip || f.source_ip}:{f.src_port ?? f.source_port}</td>
                  <td className="font-mono text-xs text-[#F5F5F5]">{f.dst_ip || f.destination_ip}:{f.dst_port ?? f.destination_port}</td>
                  <td><span className="badge badge-low">{f.protocol}</span></td>
                  <td className="font-mono text-xs">{Number(f.duration_s || 0).toFixed(3)}</td>
                  <td className="font-mono text-xs">{f.fwd_packets} / {f.bwd_packets}</td>
                  <td className="font-mono text-xs">{f.fwd_bytes} / {f.bwd_bytes}</td>
                  <td className="text-xs text-[#FFB000]">{f.state || '—'}</td>
                  {tab === 'history' && <td className="text-xs text-[#888888]">{f.termination_reason || '—'}</td>}
                  {tab === 'history' && <td><DataSourceBadge source={f.data_source} /></td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
