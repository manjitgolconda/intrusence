import { useState, useEffect } from 'react';
import { RefreshCw, RotateCcw, ShieldCheck, AlertCircle } from 'lucide-react';
import client from '../../api/client';
import { Spinner } from '../../components/shared';
import ConfirmDialog from '../../components/ui/ConfirmDialog';
import { useToast } from '../../components/ui/ToastContext';
import { useAuth } from '../../context/AuthContext';

export default function ModelManagementTab() {
  const { user } = useAuth();
  const { notify } = useToast();
  const [versions, setVersions] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [confirmAction, setConfirmAction] = useState<'reload' | 'rollback' | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const r = await client.get('/ml/versions');
      setVersions(r.data);
      setError(null);
    } catch (e: any) {
      setError(e.response?.data?.detail || 'Failed to load model versions.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const executeAction = async () => {
    if (!confirmAction) return;
    setBusy(true);
    setError(null);
    try {
      const endpoint = confirmAction === 'reload' ? '/ml/reload' : '/ml/rollback';
      const r = await client.post(endpoint);
      notify(r.data?.message || `Model ${confirmAction} completed.`, 'success');
      await load();
    } catch (e: any) {
      setError(e.response?.data?.detail || `Model ${confirmAction} failed (admin authorization may be required).`);
    } finally {
      setBusy(false);
      setConfirmAction(null);
    }
  };

  if (loading) return <div className="flex justify-center py-20"><Spinner size={28} /></div>;

  const isAdmin = user?.role === 'admin';

  return (
    <div className="space-y-4 max-w-5xl">
      {error && (
        <div className="flex items-center gap-2 p-3.5 rounded-xl text-[13px]" style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}>
          <AlertCircle size={15} /> {error}
        </div>
      )}

      <div className="surface-card p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <ShieldCheck size={16} style={{ color: 'var(--success)' }} /> Administrative Model Controls
          </h3>
          <p className="text-[12.5px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
            Only locally checksummed, validated model artifacts are eligible for Live Network Monitoring.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={!isAdmin || busy}
            onClick={() => setConfirmAction('rollback')}
            className="btn btn-ghost btn-sm"
            title={isAdmin ? 'Rollback to previous validated version' : 'Admin role required'}
          >
            <RotateCcw size={13} /> Rollback Version
          </button>
          <button
            type="button"
            disabled={!isAdmin || busy}
            onClick={() => setConfirmAction('reload')}
            className="btn btn-primary btn-sm"
            title={isAdmin ? 'Reload active model artifacts from disk' : 'Admin role required'}
          >
            <RefreshCw size={13} /> Reload Models
          </button>
        </div>
      </div>

      {!isAdmin && (
        <div className="px-4 py-2.5 rounded-xl text-[12px]" style={{ background: 'var(--bg-card)', border: '1px solid var(--border-default)', color: 'var(--text-muted)' }}>
          Read-only view: model reload and rollback operations require an <strong>admin</strong> account.
        </div>
      )}

      <div className="surface-card overflow-hidden">
        <div className="px-5 py-3.5" style={{ borderBottom: '1px solid var(--border-default)' }}>
          <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            Registered Model Versions
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Version</th>
                <th>Dataset Source</th>
                <th>Validation Status</th>
                <th>Live Eligible</th>
              </tr>
            </thead>
            <tbody>
              {(versions?.versions || []).length === 0 ? (
                <tr><td colSpan={4} className="text-center py-8" style={{ color: 'var(--text-muted)' }}>No model versions found in registry.</td></tr>
              ) : (
                (versions?.versions || []).map((v: any) => (
                  <tr key={v.version}>
                    <td className="font-mono text-[12.5px] font-semibold">{v.version}</td>
                    <td className="uppercase text-[12px]" style={{ color: 'var(--text-secondary)' }}>{v.dataset_type}</td>
                    <td>
                      <span className={`badge ${v.status === 'validated' ? 'badge-success' : 'badge-medium'}`}>
                        {v.status}
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${v.promoted_for_live ? 'badge-info' : 'badge-low'}`}>
                        {v.promoted_for_live ? 'Active' : 'Archived'}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmDialog
        open={confirmAction !== null}
        title={confirmAction === 'rollback' ? 'Rollback active model version?' : 'Reload AI models from disk?'}
        message={
          confirmAction === 'rollback'
            ? 'This switches the active model registry pointer back to the previous validated version. Live capture will continue without losing packets.'
            : 'Reloads the validated Isolation Forest and Random Forest artifacts from models/ into memory.'
        }
        confirmLabel={confirmAction === 'rollback' ? 'Confirm Rollback' : 'Reload Models'}
        variant={confirmAction === 'rollback' ? 'danger' : 'primary'}
        busy={busy}
        onConfirm={executeAction}
        onCancel={() => setConfirmAction(null)}
      />
    </div>
  );
}
