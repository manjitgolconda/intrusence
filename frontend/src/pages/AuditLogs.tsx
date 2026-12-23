import { useState, useEffect } from 'react';
import { ClipboardList, RefreshCw } from 'lucide-react';
import client from '../api/client';
import { PageHeader, EmptyState } from '../components/shared';

export default function AuditLogsPage() {
  const [logs, setLogs] = useState<any[]>([]);

  const load = async () => {
    const res = await client.get('/audit-logs', { params: { limit: 150 } });
    setLogs(res.data || []);
  };

  useEffect(() => { load(); }, []);

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Audit Logs" subtitle="Security, monitoring, incident, and administrative action trail">
        <button onClick={load} className="btn btn-ghost btn-sm"><RefreshCw size={13} /> Refresh</button>
      </PageHeader>

      <div className="glass-panel overflow-hidden">
        <div className="px-5 py-3 border-b border-[#262626] text-xs text-[#888888] flex items-center gap-2">
          <ClipboardList size={14} className="text-[#FF6B00]" /> {logs.length} audit records
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr><th>Timestamp</th><th>Actor</th><th>Role</th><th>Action</th><th>Resource</th><th>Details</th></tr>
            </thead>
            <tbody>
              {logs.length === 0 ? <EmptyState message="No audit entries recorded yet." /> : logs.map(l => (
                <tr key={l.id}>
                  <td className="font-mono text-xs text-[#888888]">{l.timestamp}</td>
                  <td className="font-mono text-xs text-[#F5F5F5]">{l.actor}</td>
                  <td><span className="badge badge-low">{l.role || '—'}</span></td>
                  <td className="font-mono text-xs text-[#FFB000]">{l.action}</td>
                  <td className="font-mono text-xs text-[#888888]">{l.resource || '—'}</td>
                  <td className="font-mono text-[11px] text-[#888888] max-w-[320px] truncate">{l.details ? JSON.stringify(l.details) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
