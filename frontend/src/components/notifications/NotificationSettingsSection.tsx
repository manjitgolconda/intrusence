import { useState } from 'react';
import { Bell, Volume2, Eye } from 'lucide-react';
import { useNotifications, type SeverityLevel } from '../../context/NotificationContext';
import { useToast } from '../ui/ToastContext';

export default function NotificationSettingsSection() {
  const { preferences, updatePreferences, triggerPreview } = useNotifications();
  const { notify } = useToast();
  const [saving, setSaving] = useState(false);

  const save = async (patch: Parameters<typeof updatePreferences>[0]) => {
    setSaving(true);
    try {
      await updatePreferences(patch);
      notify('Notification preferences saved', 'success');
    } catch (e: any) {
      notify(e.response?.data?.detail || 'Failed to save notification preferences.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleBrowserToggle = async (enabled: boolean) => {
    if (enabled && typeof window !== 'undefined' && 'Notification' in window) {
      if (window.Notification.permission === 'default') {
        const perm = await window.Notification.requestPermission();
        if (perm !== 'granted') {
          notify('Browser desktop notification permission was not granted.', 'info');
          await save({ browser_notifications_enabled: false });
          return;
        }
      } else if (window.Notification.permission === 'denied') {
        notify('Browser notifications are blocked in browser settings.', 'info');
        await save({ browser_notifications_enabled: false });
        return;
      }
    }
    await save({ browser_notifications_enabled: enabled });
  };

  return (
    <section className="surface-card p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <Bell size={16} style={{ color: 'var(--brand-coral)' }} /> Alert Notification Settings
          </h3>
          <p className="text-[12px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
            Saved per user account. LOW severity and demonstration alerts never trigger automatic live popups.
          </p>
        </div>
        {saving && <span className="text-[11px]" style={{ color: '#FFB29D' }}>Saving…</span>}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-[12.5px]">
        <label className="space-y-1">
          <span style={{ color: 'var(--text-secondary)' }}>Minimum Popup Severity</span>
          <select
            aria-label="Minimum popup severity"
            value={preferences.min_popup_severity}
            onChange={(e) => save({ min_popup_severity: e.target.value as SeverityLevel })}
            className="form-input form-input-sm form-select"
          >
            <option value="MEDIUM">MEDIUM and above (default)</option>
            <option value="HIGH">HIGH and CRITICAL only</option>
            <option value="CRITICAL">CRITICAL only</option>
          </select>
        </label>

        <label className="space-y-1">
          <span style={{ color: 'var(--text-secondary)' }}>Popup Display Mode</span>
          <select
            aria-label="Popup display mode"
            value={preferences.display_mode}
            onChange={(e) => save({ display_mode: e.target.value as 'compact' | 'detailed' })}
            className="form-input form-input-sm form-select"
          >
            <option value="detailed">Detailed (endpoints &amp; summary)</option>
            <option value="compact">Compact</option>
          </select>
        </label>

        <label className="space-y-1">
          <span style={{ color: 'var(--text-secondary)' }}>MEDIUM Duration (seconds): <strong className="font-mono">{preferences.medium_duration_sec}s</strong></span>
          <input
            type="range"
            min={3}
            max={30}
            value={preferences.medium_duration_sec}
            onChange={(e) => save({ medium_duration_sec: Number(e.target.value) })}
            className="w-full accent-[#FBBF24]"
          />
        </label>

        <label className="space-y-1">
          <span style={{ color: 'var(--text-secondary)' }}>HIGH Duration (seconds): <strong className="font-mono">{preferences.high_duration_sec}s</strong></span>
          <input
            type="range"
            min={5}
            max={60}
            value={preferences.high_duration_sec}
            onChange={(e) => save({ high_duration_sec: Number(e.target.value) })}
            className="w-full accent-[#FF806A]"
          />
        </label>

        <label className="space-y-1">
          <span style={{ color: 'var(--text-secondary)' }}>Max Visible Popups: <strong className="font-mono">{preferences.max_visible_popups}</strong></span>
          <input
            type="range"
            min={1}
            max={6}
            value={preferences.max_visible_popups}
            onChange={(e) => save({ max_visible_popups: Number(e.target.value) })}
            className="w-full accent-[#A52E36]"
          />
        </label>

        <label className="space-y-1">
          <span className="flex items-center gap-1.5" style={{ color: 'var(--text-secondary)' }}>
            <Volume2 size={13} /> Sound Volume: <strong className="font-mono">{Math.round(preferences.sound_volume * 100)}%</strong>
          </span>
          <input
            type="range"
            min={0}
            max={100}
            value={Math.round(preferences.sound_volume * 100)}
            disabled={!preferences.sound_enabled}
            onChange={(e) => save({ sound_volume: Number(e.target.value) / 100 })}
            className="w-full accent-[#FF806A]"
          />
        </label>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[12.5px] pt-2" style={{ borderTop: '1px solid var(--border-default)' }}>
        <ToggleRow
          label="Enable notification sounds (off by default)"
          checked={preferences.sound_enabled}
          onChange={(v) => save({ sound_enabled: v })}
        />
        <ToggleRow
          label="Keep CRITICAL popups until dismissed/ack"
          checked={preferences.critical_persistent}
          onChange={(v) => save({ critical_persistent: v })}
        />
        <ToggleRow
          label="Browser desktop notifications (when tab hidden)"
          checked={preferences.browser_notifications_enabled}
          onChange={handleBrowserToggle}
        />
        <ToggleRow
          label="Quiet mode (suppress non-critical popups)"
          checked={preferences.quiet_mode}
          onChange={(v) => save({ quiet_mode: v })}
        />
        <ToggleRow
          label="Allow CRITICAL alerts during quiet mode"
          checked={preferences.critical_override_quiet}
          onChange={(v) => save({ critical_override_quiet: v })}
        />
      </div>

      {/* Preview Notifications (strictly local, NEVER recorded in DB or reports) */}
      <div className="pt-3 flex flex-wrap items-center justify-between gap-2" style={{ borderTop: '1px solid var(--border-default)' }}>
        <div>
          <span className="text-[12px] font-semibold flex items-center gap-1.5" style={{ color: '#FFB29D' }}>
            <Eye size={13} /> Preview Notifications
          </span>
          <p className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
            Purely visual local previews — never create real alerts or appear in statistics/reports.
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          <button type="button" onClick={() => triggerPreview('MEDIUM')} className="btn btn-xs" style={{ background: 'rgba(251,191,36,0.16)', color: '#FBBF24', border: '1px solid rgba(251,191,36,0.45)' }}>
            Preview Medium
          </button>
          <button type="button" onClick={() => triggerPreview('HIGH')} className="btn btn-xs" style={{ background: 'rgba(255,128,106,0.16)', color: '#FF806A', border: '1px solid rgba(255,128,106,0.45)' }}>
            Preview High
          </button>
          <button type="button" onClick={() => triggerPreview('CRITICAL')} className="btn btn-xs" style={{ background: 'rgba(226,84,84,0.2)', color: '#FF626B', border: '1px solid rgba(226,84,84,0.5)' }}>
            Preview Critical
          </button>
        </div>
      </div>
    </section>
  );
}

function ToggleRow({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex items-center justify-between gap-3 p-2.5 rounded-lg cursor-pointer" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
      <span style={{ color: 'var(--text-primary)' }}>{label}</span>
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="w-4 h-4 accent-[#E25454]"
      />
    </label>
  );
}
