import { useState, useEffect } from 'react';
import {
  Shield, Database, Server, CheckCircle2, XCircle, Sliders, Bookmark, RotateCcw,
  Trash2, Lock, AlertCircle, HelpCircle, Clock
} from 'lucide-react';
import client from '../../api/client';
import { Spinner } from '../../components/shared';
import { useAuth } from '../../context/AuthContext';
import { useSavedFilterPresets, useTimePreferences, useUserPreferences } from '../../hooks/useFilters';
import ConfirmDialog from '../../components/ui/ConfirmDialog';
import OnboardingModal from '../../components/ui/OnboardingModal';
import { useToast } from '../../components/ui/ToastContext';
import { LiveClock, TimezoneSelector } from '../../components/ui/DateTimeComponents';
import { formatDateTime, type DateFormatPref, type TimeFormatPref } from '../../utils/dateTime';
import NotificationSettingsSection from '../../components/notifications/NotificationSettingsSection';

const BAND_COLORS: Record<string, string> = {
  LOW: '#A89DA0',
  MEDIUM: '#FBBF24',
  HIGH: '#FB923C',
  CRITICAL: '#FF626B',
};

const WEIGHT_LABELS: Record<string, string> = {
  attack_severity: 'Attack Severity',
  model_confidence: 'Model Confidence',
  anomaly_score: 'Anomaly Score',
  attack_frequency: 'Attack Frequency',
  asset_criticality: 'Device Importance',
};

export default function SettingsTab() {
  const { user } = useAuth();
  const { notify } = useToast();
  const { preferences, setPreferences, resetAllPreferences } = useUserPreferences();
  const { timePrefs, updateTimePrefs } = useTimePreferences();
  const { allPresets, deletePreset } = useSavedFilterPresets();

  const [health, setHealth] = useState<any>(null);
  const [info, setInfo] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);

  const [currentPw, setCurrentPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [pwBusy, setPwBusy] = useState(false);
  const [pwStatus, setPwStatus] = useState<{ ok: boolean; msg: string } | null>(null);

  const [backupBusy, setBackupBusy] = useState(false);
  const [backupStatus, setBackupStatus] = useState<{ ok: boolean; msg: string } | null>(null);
  const [tiProviders, setTiProviders] = useState<any[]>([]);
  const [tiLocalOnly, setTiLocalOnly] = useState(false);
  const [tiBusy, setTiBusy] = useState<string | null>(null);
  const [resetOpen, setResetOpen] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);

  const checkHealth = async () => {
    setChecking(true);
    try {
      const [hRes, iRes, tiRes] = await Promise.all([
        client.get('/health'),
        client.get('/system/info'),
        client.get('/intelligence/providers').catch(() => ({ data: { providers: [], local_only: false } })),
      ]);
      setHealth(hRes.data);
      setInfo(iRes.data);
      setTiProviders(tiRes.data?.providers || []);
      setTiLocalOnly(Boolean(tiRes.data?.local_only));
      setError(null);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Unable to fetch system status.');
    } finally {
      setChecking(false);
    }
  };

  const toggleTiProvider = async (name: string, enabled: boolean) => {
    setTiBusy(name);
    try {
      await client.put(`/intelligence/providers/${name}`, { enabled });
      notify(`${name} ${enabled ? 'enabled' : 'disabled'}`, 'success');
      await checkHealth();
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Admin role required.', 'error');
    } finally {
      setTiBusy(null);
    }
  };

  const toggleTiLocalOnly = async () => {
    setTiBusy('local-only');
    try {
      const r = await client.put('/intelligence/local-only', { local_only: !tiLocalOnly });
      setTiLocalOnly(Boolean(r.data.local_only));
      notify(`Local-only mode ${r.data.local_only ? 'enabled' : 'disabled'}`, 'info');
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Admin role required.', 'error');
    } finally {
      setTiBusy(null);
    }
  };

  useEffect(() => {
    checkHealth();
  }, []);

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwBusy(true);
    setPwStatus(null);
    try {
      const r = await client.post('/auth/change-password', { current_password: currentPw, new_password: newPw });
      setPwStatus({ ok: true, msg: r.data?.message || 'Password updated successfully.' });
      setCurrentPw('');
      setNewPw('');
      notify('Password updated', 'success');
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
      notify('Database backup created', 'success');
    } catch (err: any) {
      setBackupStatus({ ok: false, msg: err.response?.data?.detail || 'Backup requires admin role.' });
    } finally {
      setBackupBusy(false);
    }
  };

  return (
    <div className="space-y-5 max-w-4xl">
      {error && (
        <div className="flex items-center gap-2 p-3.5 rounded-xl text-[13px]" style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}>
          <AlertCircle size={15} /> {error}
        </div>
      )}

      {/* General & Platform Status */}
      <section className="surface-card p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <Server size={16} style={{ color: 'var(--brand-coral)' }} /> General Status
          </h3>
          <button type="button" onClick={checkHealth} disabled={checking} className="btn btn-ghost btn-xs">
            {checking ? <Spinner size={12} /> : 'Check Connection'}
          </button>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-[12.5px]">
          <StatusTile
            label="Backend API"
            value={health ? 'Online' : 'Offline'}
            sub={health ? `v${health.version}` : 'Unreachable'}
            icon={health ? <CheckCircle2 size={14} style={{ color: 'var(--success)' }} /> : <XCircle size={14} style={{ color: 'var(--danger)' }} />}
          />
          <StatusTile
            label="Database"
            value={info?.database?.connected ? info.database.engine : '—'}
            sub={info ? `${info.counts?.events ?? 0} events` : '—'}
            icon={<Database size={14} style={{ color: 'var(--brand-peach)' }} />}
          />
          <StatusTile
            label="Active Models"
            value={info?.models?.loaded ? 'Validated' : 'Not loaded'}
            sub="IF + Random Forest"
            icon={<Shield size={14} style={{ color: 'var(--brand-coral)' }} />}
          />
          <StatusTile
            label="Token Expiry"
            value={`${info?.risk_config?.token_expire_minutes ?? '—'} min`}
            sub="JWT Bearer Auth"
            icon={<Lock size={14} style={{ color: 'var(--information)' }} />}
          />
        </div>
      </section>

      {/* Time & Date Preferences */}
      <section className="surface-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <Clock size={16} style={{ color: 'var(--brand-coral)' }} /> Time &amp; Date Preferences
          </h3>
          <LiveClock />
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-[13px]">
          <div>
            <label htmlFor="pref-tz" className="text-[12px] block mb-1.5" style={{ color: 'var(--text-muted)' }}>Display Timezone</label>
            <TimezoneSelector
              id="pref-tz"
              value={timePrefs.timezone}
              onChange={(tz) => updateTimePrefs({ timezone: tz })}
            />
          </div>
          <div>
            <label htmlFor="pref-timefmt" className="text-[12px] block mb-1.5" style={{ color: 'var(--text-muted)' }}>Time Format</label>
            <select
              id="pref-timefmt"
              value={timePrefs.timeFormat}
              onChange={(e) => updateTimePrefs({ timeFormat: e.target.value as TimeFormatPref })}
              className="form-input form-select"
            >
              <option value="12h">12-hour (AM / PM)</option>
              <option value="24h">24-hour (00:00–23:59)</option>
            </select>
          </div>
          <div>
            <label htmlFor="pref-datefmt" className="text-[12px] block mb-1.5" style={{ color: 'var(--text-muted)' }}>Date Format</label>
            <select
              id="pref-datefmt"
              value={timePrefs.dateFormat}
              onChange={(e) => updateTimePrefs({ dateFormat: e.target.value as DateFormatPref })}
              className="form-input form-select"
            >
              <option value="DD MMM YYYY">DD MMM YYYY (24 Dec 2026)</option>
              <option value="DD/MM/YYYY">DD/MM/YYYY (24/12/2026)</option>
              <option value="YYYY-MM-DD">YYYY-MM-DD (2026-12-24)</option>
            </select>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-5 text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={timePrefs.showMilliseconds}
              onChange={(e) => updateTimePrefs({ showMilliseconds: e.target.checked })}
            />
            <span>Show milliseconds</span>
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={timePrefs.showTimezoneAbbr}
              onChange={(e) => updateTimePrefs({ showTimezoneAbbr: e.target.checked })}
            />
            <span>Show timezone abbreviation (IST / UTC)</span>
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={timePrefs.showRelative}
              onChange={(e) => updateTimePrefs({ showRelative: e.target.checked })}
            />
            <span>Show relative timestamps</span>
          </label>
        </div>
        <div
          className="px-3.5 py-2.5 rounded-xl text-[12px] font-mono flex flex-wrap items-center justify-between gap-2"
          style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)', color: 'var(--text-muted)' }}
        >
          <span>Sample UTC: 2026-12-24T06:08:18.923Z</span>
          <span style={{ color: 'var(--brand-peach)' }}>
            Displayed: {formatDateTime('2026-12-24T06:08:18.923Z', timePrefs)}
          </span>
        </div>
      </section>

      {/* Appearance & Display Preferences (all functional) */}
      <section className="surface-card p-5 space-y-4">
        <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
          <Sliders size={16} style={{ color: 'var(--brand-coral)' }} /> Appearance &amp; Display Mode
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-[13px]">
          <div>
            <label className="text-[12px] block mb-1.5" style={{ color: 'var(--text-muted)' }}>Display Mode</label>
            <select
              value={preferences.displayMode}
              onChange={(e) => setPreferences({ displayMode: e.target.value as 'standard' | 'advanced' })}
              className="form-input form-select"
            >
              <option value="standard">Standard (Beginner-friendly)</option>
              <option value="advanced">Advanced (Technical details)</option>
            </select>
          </div>
          <div>
            <label className="text-[12px] block mb-1.5" style={{ color: 'var(--text-muted)' }}>Table Density</label>
            <select
              value={preferences.tableDensity}
              onChange={(e) => setPreferences({ tableDensity: e.target.value as 'comfortable' | 'compact' })}
              className="form-input form-select"
            >
              <option value="comfortable">Comfortable</option>
              <option value="compact">Compact</option>
            </select>
          </div>
          <div>
            <label className="text-[12px] block mb-1.5" style={{ color: 'var(--text-muted)' }}>Sidebar Layout</label>
            <select
              value={preferences.sidebarCollapsed ? 'collapsed' : 'expanded'}
              onChange={(e) => setPreferences({ sidebarCollapsed: e.target.value === 'collapsed' })}
              className="form-input form-select"
            >
              <option value="expanded">Expanded (224px)</option>
              <option value="collapsed">Collapsed (68px)</option>
            </select>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3 pt-2" style={{ borderTop: '1px solid var(--border-default)' }}>
          <button type="button" onClick={() => setGuideOpen(true)} className="btn btn-ghost btn-sm">
            <HelpCircle size={14} /> Reopen Quick Start Guide
          </button>
          <button type="button" onClick={() => setResetOpen(true)} className="btn btn-ghost btn-sm">
            <RotateCcw size={14} /> Reset Filters &amp; Preferences
          </button>
        </div>
      </section>

      {/* Saved Filter Presets */}
      <section className="surface-card p-5 space-y-3">
        <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
          <Bookmark size={16} style={{ color: 'var(--brand-coral)' }} /> Saved Filter Presets ({allPresets.length})
        </h3>
        {allPresets.length === 0 ? (
          <p className="text-[12.5px]" style={{ color: 'var(--text-muted)' }}>
            Save reusable filter combinations from any Security Center toolbar using the Presets button.
          </p>
        ) : (
          <div className="space-y-2">
            {allPresets.map((p) => (
              <div
                key={p.id}
                className="flex items-center justify-between px-3 py-2 rounded-lg text-[12.5px]"
                style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}
              >
                <div>
                  <span className="font-medium">{p.name}</span>
                  <span className="ml-2 text-[11px]" style={{ color: 'var(--text-muted)' }}>({p.section})</span>
                </div>
                <button type="button" onClick={() => deletePreset(p.id)} className="btn btn-ghost btn-xs" style={{ color: 'var(--danger)' }}>
                  <Trash2 size={12} /> Remove
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Account & Password */}
      <section className="surface-card p-5 space-y-4">
        <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
          <Shield size={16} style={{ color: 'var(--brand-coral)' }} /> Account &amp; Security
        </h3>
        <div className="grid grid-cols-3 gap-4 text-[13px]">
          <div><div className="text-[11px] uppercase" style={{ color: 'var(--text-muted)' }}>Username</div><div className="font-mono mt-0.5">{user?.username || '—'}</div></div>
          <div><div className="text-[11px] uppercase" style={{ color: 'var(--text-muted)' }}>Role</div><div className="capitalize mt-0.5">{user?.role || '—'}</div></div>
          <div><div className="text-[11px] uppercase" style={{ color: 'var(--text-muted)' }}>Auth</div><div className="mt-0.5">JWT Bearer Token</div></div>
        </div>
        <form onSubmit={handleChangePassword} className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end pt-3" style={{ borderTop: '1px solid var(--border-default)' }}>
          <div>
            <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>Current Password</label>
            <input type="password" value={currentPw} onChange={(e) => setCurrentPw(e.target.value)} required minLength={8} className="form-input form-input-sm" />
          </div>
          <div>
            <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>New Password (min 10 chars)</label>
            <input type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} required minLength={10} className="form-input form-input-sm" />
          </div>
          <button type="submit" disabled={pwBusy} className="btn btn-primary btn-sm">
            {pwBusy ? 'Updating…' : 'Change Password'}
          </button>
        </form>
        {pwStatus && <p className="text-[12px]" style={{ color: pwStatus.ok ? 'var(--success)' : 'var(--danger)' }}>{pwStatus.msg}</p>}
      </section>

      {/* Threat Intelligence Provider Controls (No API keys exposed) */}
      <section className="surface-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <Shield size={16} style={{ color: 'var(--brand-coral)' }} /> Threat Intelligence Providers
          </h3>
          {user?.role === 'admin' && (
            <button type="button" disabled={tiBusy === 'local-only'} onClick={toggleTiLocalOnly} className={`btn btn-xs ${tiLocalOnly ? 'btn-coral' : 'btn-ghost'}`}>
              {tiLocalOnly ? 'Local-Only Mode: ON' : 'Local-Only Mode: OFF'}
            </button>
          )}
        </div>
        <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
          Configure API keys in backend <span className="font-mono">.env</span> (never exposed to browser). Missing keys do not affect core monitoring.
        </p>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-[12px]">
          {tiProviders.map((p) => (
            <div key={p.name} className="p-3 rounded-xl space-y-1.5" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>{p.display_name}</span>
                <span className={`badge ${p.status === 'READY' ? 'badge-success' : 'badge-low'}`}>{p.status}</span>
              </div>
              <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                {p.configured ? 'Configured' : 'Unconfigured'} · {p.enabled ? 'Enabled' : 'Disabled'}
              </div>
              {user?.role === 'admin' && (
                <button type="button" disabled={tiBusy === p.name} onClick={() => toggleTiProvider(p.name, !p.enabled)} className="btn btn-ghost btn-xs">
                  {p.enabled ? 'Disable' : 'Enable'}
                </button>
              )}
            </div>
          ))}
        </div>
      </section>

      {/* Monitoring Reference: Risk Weights & Bands */}
      {info?.risk_config && (
        <section className="surface-card p-5 space-y-4">
          <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            Risk Scoring Reference (Read-Only)
          </h3>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-[12px]">
            {Object.entries(info.risk_config.weights).map(([k, w]) => (
              <div key={k} className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                <div style={{ color: 'var(--text-muted)' }}>{WEIGHT_LABELS[k] || k}</div>
                <div className="font-mono font-bold text-[16px] mt-0.5" style={{ color: 'var(--brand-peach)' }}>
                  {Math.round(Number(w) * 100)}%
                </div>
              </div>
            ))}
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 text-center text-[12px]">
            {info.risk_config.severity_bands.map((b: any) => (
              <div key={b.label} className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                <div className="font-mono font-bold text-[15px]" style={{ color: BAND_COLORS[b.label] || 'var(--neutral)' }}>
                  {b.min}–{b.max}
                </div>
                <div className="font-semibold uppercase text-[11px]" style={{ color: BAND_COLORS[b.label] || 'var(--neutral)' }}>
                  {b.label}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Notification Settings */}
      <NotificationSettingsSection />

      {/* Advanced: Admin Backup */}
      {user?.role === 'admin' && (
        <section className="surface-card p-5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>Database Backup (Admin)</h3>
            <p className="text-[12.5px]" style={{ color: 'var(--text-muted)' }}>Create an online SQLite snapshot inside <span className="font-mono">backups/</span>.</p>
          </div>
          <button type="button" onClick={handleBackup} disabled={backupBusy} className="btn btn-ghost btn-sm">
            {backupBusy ? 'Creating…' : 'Create Backup'}
          </button>
          {backupStatus && <p className="w-full text-[12px]" style={{ color: backupStatus.ok ? 'var(--success)' : 'var(--danger)' }}>{backupStatus.msg}</p>}
        </section>
      )}

      <ConfirmDialog
        open={resetOpen}
        title="Reset filters and preferences?"
        message="This clears all saved filters, presets, and display preferences for your user account and restores default settings."
        confirmLabel="Reset All"
        variant="danger"
        onConfirm={() => {
          resetAllPreferences();
          setResetOpen(false);
          notify('Filters and preferences reset to defaults', 'info');
        }}
        onCancel={() => setResetOpen(false)}
      />

      <OnboardingModal open={guideOpen} onClose={() => setGuideOpen(false)} />
    </div>
  );
}

function StatusTile({ label, value, sub, icon }: { label: string; value: string; sub: string; icon: React.ReactNode }) {
  return (
    <div className="p-3.5 rounded-xl" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
      <div className="flex items-center gap-1.5 text-[11.5px] mb-1" style={{ color: 'var(--text-muted)' }}>
        {icon} {label}
      </div>
      <div className="font-semibold" style={{ color: 'var(--text-primary)' }}>{value}</div>
      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>{sub}</div>
    </div>
  );
}
