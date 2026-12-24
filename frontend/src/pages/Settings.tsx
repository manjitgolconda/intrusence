import { useState, useEffect } from 'react';
import { Settings, Shield, Database, Cpu, Server, CheckCircle, XCircle, Info, AlertCircle } from 'lucide-react';
import client from '../api/client';
import { PageHeader, Spinner } from '../components/shared';
import { useAuth } from '../context/AuthContext';

interface HealthData {
  status: string;
  service: string;
  version: string;
}

interface SystemInfo {
  database: { engine: string; name: string; connected: boolean };
  counts: { events: number; alerts: number; users: number };
  models: {
    loaded: boolean;
    active: { name: string; version: string; algorithm: string; accuracy: number | null; f1_score: number | null; macro_f1: number | null; precision: number | null; recall: number | null }[];
  };
  risk_config: {
    weights: Record<string, number>;
    severity_bands: { label: string; min: number; max: number }[];
    alert_threshold: number;
    response_mode: string;
    token_expire_minutes: number;
  };
  dataset_classes: string[];
}

const BAND_META: Record<string, { color: string; desc: string }> = {
  LOW: { color: '#888888', desc: 'Negligible threat, monitor only' },
  MEDIUM: { color: '#FFB000', desc: 'Investigate within 24h' },
  HIGH: { color: '#FF6B00', desc: 'Respond within 1 hour' },
  CRITICAL: { color: '#FF3131', desc: 'Immediate response required' },
};

const WEIGHT_META: Record<string, { label: string; description: string }> = {
  attack_severity: { label: 'Severity', description: 'Mapped attack severity (0–10 scale)' },
  model_confidence: { label: 'Confidence', description: 'Model classification confidence (0–1)' },
  anomaly_score: { label: 'Anomaly Score', description: 'Isolation Forest output (0–1)' },
  attack_frequency: { label: 'Frequency', description: 'Attack occurrence count (0–100)' },
  asset_criticality: { label: 'Asset Criticality', description: 'Target asset criticality level (1–5)' },
};

export default function SettingsPage() {
  const { user } = useAuth();
  const [health, setHealth] = useState<HealthData | null>(null);
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [currentPw, setCurrentPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [pwStatus, setPwStatus] = useState<{ ok: boolean; msg: string } | null>(null);
  const [pwBusy, setPwBusy] = useState(false);
  const [backupStatus, setBackupStatus] = useState<{ ok: boolean; msg: string } | null>(null);
  const [backupBusy, setBackupBusy] = useState(false);

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwBusy(true);
    setPwStatus(null);
    try {
      const r = await client.post('/auth/change-password', { current_password: currentPw, new_password: newPw });
      setPwStatus({ ok: true, msg: r.data?.message || 'Password updated successfully.' });
      setCurrentPw('');
      setNewPw('');
    } catch (err: any) {
      const msg = err.response?.data?.detail || 'Failed to update password.';
      setPwStatus({ ok: false, msg: typeof msg === 'string' ? msg : JSON.stringify(msg) });
    } finally {
      setPwBusy(false);
    }
  };

  const handleBackup = async () => {
    setBackupBusy(true);
    setBackupStatus(null);
    try {
      const r = await client.post('/system/backup');
      setBackupStatus({ ok: true, msg: `Backup created: ${r.data.backup_file} (${r.data.size_mb} MB)` });
    } catch (err: any) {
      const msg = err.response?.data?.detail || 'Backup failed (admin role required).';
      setBackupStatus({ ok: false, msg: typeof msg === 'string' ? msg : JSON.stringify(msg) });
    } finally {
      setBackupBusy(false);
    }
  };

  const checkHealth = async () => {
    setChecking(true);
    try {
      const [hRes, iRes] = await Promise.all([
        client.get('/health'),
        client.get('/system/info'),
      ]);
      setHealth(hRes.data);
      setInfo(iRes.data);
      setError(null);
    } catch (err: any) {
      setHealth(null);
      setInfo(null);
      const msg = err.response?.data?.detail?.error?.message
        || err.response?.data?.detail
        || 'Unable to fetch system status from backend API.';
      setError(typeof msg === 'string' ? msg : 'Unable to fetch system status from backend API.');
    } finally {
      setChecking(false);
    }
  };

  useEffect(() => { checkHealth(); }, []);

  const stage1 = info?.models.active.find(m => m.algorithm.toLowerCase().includes('isolation'));
  const stage2 = info?.models.active.find(m => !m.algorithm.toLowerCase().includes('isolation'));
  const riskWeights = info
    ? Object.entries(info.risk_config.weights).map(([key, weight]) => ({
        component: WEIGHT_META[key]?.label || key,
        weight: `${Math.round(weight * 100)}%`,
        description: WEIGHT_META[key]?.description || '',
      }))
    : [];
  const severityBands = info
    ? info.risk_config.severity_bands.map(b => ({
        range: `${b.min} – ${b.max}`,
        label: b.label,
        color: BAND_META[b.label]?.color || '#888888',
        desc: BAND_META[b.label]?.desc || '',
      }))
    : [];
  const datasetClasses = info?.dataset_classes || [];

  return (
    <div className="p-8 pb-20 max-w-4xl mx-auto fade-in">
      <PageHeader title="Settings" subtitle="System configuration · model info · dataset reference" />

      {error && (
        <div className="flex items-center justify-between gap-3 p-4 rounded-xl mb-5 text-sm bg-[#181818] border border-red-500/40">
          <div className="flex items-center gap-2 text-[#FF3131]">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
          <button onClick={checkHealth} className="btn btn-ghost btn-sm">Retry</button>
        </div>
      )}

      {/* System Status */}
      <section className="glass-panel p-6 mb-5">
        <div className="flex items-center justify-between mb-5">
          <div className="flex items-center gap-2">
            <Server size={16} className="text-[#E50914]" />
            <h3 className="text-base font-semibold text-[#F5F5F5]">System Health</h3>
          </div>
          <button onClick={checkHealth} disabled={checking} className="btn btn-ghost btn-sm">
            {checking ? <Spinner size={13} /> : 'Check'}
          </button>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[
            {
              label: 'Backend API',
              value: health ? 'Online' : 'Offline',
              icon: health ? <CheckCircle size={16} className="text-[#FF3131]" /> : <XCircle size={16} className="text-[#E50914]" />,
              sub: health ? `v${health.version}` : 'Not reachable',
            },
            {
              label: 'Database',
              value: info ? (info.database.connected ? info.database.engine : 'Disconnected') : '—',
              icon: <Database size={16} className="text-[#FF6B00]" />,
              sub: info ? `${info.database.name} · ${info.counts.events} events` : '—',
            },
            {
              label: 'Stage 1 Model',
              value: info ? (info.models.loaded ? 'Active' : 'Not Trained') : '—',
              icon: <Cpu size={16} className="text-[#E50914]" />,
              sub: stage1?.f1_score != null ? `IF · F1 ${(stage1.f1_score * 100).toFixed(1)}%` : 'Isolation Forest',
            },
            {
              label: 'Stage 2 Model',
              value: info ? (info.models.loaded ? 'Active' : 'Not Trained') : '—',
              icon: <Cpu size={16} className="text-[#FF3131]" />,
              sub: stage2?.accuracy != null ? `Classifier · Acc ${(stage2.accuracy * 100).toFixed(1)}%` : 'Random Forest',
            },
          ].map(({ label, value, icon, sub }) => (
            <div key={label} className="rounded-xl p-4 bg-[#181818] border border-[#262626]">
              <div className="flex items-center gap-2 mb-2">{icon}<span className="text-xs text-[#888888]">{label}</span></div>
              <div className="text-sm font-semibold text-[#F5F5F5]">{value}</div>
              <div className="text-xs text-[#888888] mt-0.5">{sub}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Current User */}
      <section className="glass-panel p-6 mb-5">
        <div className="flex items-center gap-2 mb-5">
          <Shield size={16} className="text-[#FF3131]" />
          <h3 className="text-base font-semibold text-[#F5F5F5]">Session Info</h3>
        </div>
        <div className="grid grid-cols-3 gap-4">
          {[
            { label: 'Username', value: user?.username || '—' },
            { label: 'Role', value: user?.role || '—' },
            { label: 'Auth Method', value: 'JWT Bearer Token' },
          ].map(({ label, value }) => (
            <div key={label}>
              <p className="text-[10px] text-[#888888] uppercase tracking-wider mb-1">{label}</p>
              <p className="text-sm font-mono text-[#F5F5F5]">{value}</p>
            </div>
          ))}
        </div>
        <div className="mt-4 p-3 rounded-lg text-xs text-[#888888] bg-[#181818] border border-[#262626]">
          <Info size={12} className="inline mr-1.5 text-[#E50914]" />
          Token expires after {info?.risk_config.token_expire_minutes ?? '—'} minutes. Rate-limited to 5 login attempts per 60 seconds.
        </div>

        <form onSubmit={handleChangePassword} className="mt-5 pt-5 border-t border-[#262626] grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <div>
            <label className="text-[11px] text-[#888888] block mb-1">Current Password</label>
            <input type="password" value={currentPw} onChange={e => setCurrentPw(e.target.value)} required minLength={8} className="form-input py-2 text-xs" placeholder="Current password" />
          </div>
          <div>
            <label className="text-[11px] text-[#888888] block mb-1">New Password (min 10 chars)</label>
            <input type="password" value={newPw} onChange={e => setNewPw(e.target.value)} required minLength={10} className="form-input py-2 text-xs" placeholder="New strong password" />
          </div>
          <button type="submit" disabled={pwBusy} className="btn btn-primary py-2 text-xs justify-center">
            {pwBusy ? <Spinner size={12} /> : 'Change Password'}
          </button>
        </form>
        {pwStatus && (
          <p className={`mt-2 text-xs ${pwStatus.ok ? 'text-emerald-400' : 'text-[#FF3131]'}`}>{pwStatus.msg}</p>
        )}

        {user?.role === 'admin' && (
          <div className="mt-5 pt-5 border-t border-[#262626] flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-xs font-semibold text-[#F5F5F5]">Online Database Backup</p>
              <p className="text-[11px] text-[#888888]">Creates a safe SQLite snapshot inside <span className="font-mono">backups/</span>.</p>
            </div>
            <button type="button" onClick={handleBackup} disabled={backupBusy} className="btn btn-ghost btn-sm">
              {backupBusy ? <Spinner size={12} /> : 'Create Backup'}
            </button>
            {backupStatus && (
              <p className={`w-full text-xs ${backupStatus.ok ? 'text-emerald-400' : 'text-[#FF3131]'}`}>{backupStatus.msg}</p>
            )}
          </div>
        )}
      </section>

      {/* Risk Score Formula */}
      <section className="glass-panel p-6 mb-5">
        <div className="flex items-center gap-2 mb-5">
          <Settings size={16} className="text-[#FFB000]" />
          <div>
            <h3 className="text-base font-semibold text-[#F5F5F5]">Project Risk Score Formula</h3>
            <p className="text-xs text-[#888888] mt-0.5">Custom 5-component weighted metric (not an industry standard)</p>
          </div>
        </div>

        <div className="overflow-x-auto mb-5">
          <table className="data-table">
            <thead>
              <tr>
                <th>Component</th>
                <th>Weight</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {riskWeights.map((r) => (
                <tr key={r.component}>
                  <td className="font-semibold text-[#F5F5F5]">{r.component}</td>
                  <td><span className="badge badge-new">{r.weight}</span></td>
                  <td className="text-[#888888]">{r.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <h4 className="text-sm font-semibold text-[#F5F5F5] mb-3">Severity Bands</h4>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {severityBands.map((b) => (
            <div key={b.label} className="rounded-xl p-4 text-center bg-[#181818] border border-[#262626]">
              <div className="text-lg font-bold font-mono mb-1" style={{ color: b.color }}>{b.range}</div>
              <div className="text-xs font-bold uppercase tracking-wider mb-1.5" style={{ color: b.color }}>{b.label}</div>
              <div className="text-[10px] text-[#888888]">{b.desc}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Dataset Classes */}
      <section className="glass-panel p-6">
        <div className="flex items-center gap-2 mb-5">
          <Database size={16} className="text-[#FF6B00]" />
          <div>
            <h3 className="text-base font-semibold text-[#F5F5F5]">CIC-IDS2017 Dataset Classes</h3>
            <p className="text-xs text-[#888888] mt-0.5">{datasetClasses.length} classes · University of New Brunswick</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {datasetClasses.map((cls) => (
            <span key={cls} className="badge"
              style={{
                background: cls === 'BENIGN' ? 'rgba(136,136,136,0.15)' : 'rgba(229,9,20,0.15)',
                color: cls === 'BENIGN' ? '#888888' : '#FF3131',
                border: `1px solid ${cls === 'BENIGN' ? '#262626' : 'rgba(229,9,20,0.35)'}`,
                fontSize: '0.75rem', padding: '4px 12px',
              }}>
              {cls}
            </span>
          ))}
        </div>
        <div className="mt-4 p-3 rounded-lg text-xs text-[#888888] bg-[#181818] border border-[#262626]">
          Data source tags: <span className="badge badge-live ml-1">⬤ LIVE</span>
          <span className="badge badge-demo ml-2">◈ DEMO</span>
          <span className="badge badge-dataset ml-2">⊞ DATASET</span>
          <span className="ml-2">— Every event is tagged with its data provenance.</span>
        </div>
      </section>
    </div>
  );
}
