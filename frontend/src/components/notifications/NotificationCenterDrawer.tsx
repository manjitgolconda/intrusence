import { useMemo, useState } from 'react';
import { createPortal } from 'react-dom';
import { useNavigate } from 'react-router-dom';
import { Bell, CheckCheck, Eye, Settings, X } from 'lucide-react';
import { useNotifications } from '../../context/NotificationContext';
import { DataSourceBadge, SeverityBadge } from '../shared';
import { RelativeTimestamp } from '../ui/DateTimeComponents';

export default function NotificationCenterDrawer() {
  const navigate = useNavigate();
  const {
    notifications,
    unreadCount,
    drawerOpen,
    setDrawerOpen,
    markRead,
    markAllRead,
    openAlertInvestigation,
  } = useNotifications();

  const [tab, setTab] = useState<'all' | 'unread' | 'new'>('all');
  const [sevFilter, setSevFilter] = useState<string>('ALL');

  const filtered = useMemo(() => {
    return notifications.filter((n) => {
      if (tab === 'unread' && n.is_read) return false;
      if (tab === 'new' && n.event_type !== 'ALERT_CREATED' && n.event_type !== 'ALERT_ESCALATED') return false;
      if (sevFilter !== 'ALL' && n.severity !== sevFilter) return false;
      return true;
    });
  }, [notifications, tab, sevFilter]);

  if (!drawerOpen) return null;

  return createPortal(
    <div className="fixed inset-0 z-[115] flex justify-end" role="dialog" aria-modal="true" aria-label="Notification Center">
      <div className="fixed inset-0 bg-black/60" onClick={() => setDrawerOpen(false)} />
      <aside
        className="relative w-[min(430px,100vw)] h-full flex flex-col z-10 slide-in-right shadow-2xl"
        style={{ background: '#1F1115', borderLeft: '1px solid #A52E36' }}
      >
        {/* Header */}
        <div
          className="flex items-center justify-between px-4 py-3.5 flex-shrink-0"
          style={{ background: '#351016', borderBottom: '1px solid #69363F' }}
        >
          <div className="flex items-center gap-2">
            <Bell size={16} style={{ color: '#FF806A' }} />
            <h3 className="text-[14.5px] font-semibold" style={{ color: '#FFE5DE' }}>
              Notification Center
            </h3>
            {unreadCount > 0 && (
              <span className="px-2 py-0.5 rounded-full text-[11px] font-bold font-mono" style={{ background: '#E25454', color: '#FFE5DE' }}>
                {unreadCount}
              </span>
            )}
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                setDrawerOpen(false);
                navigate('/system/settings');
              }}
              aria-label="Notification settings"
              title="Notification Settings"
              className="p-1.5 rounded-lg hover:bg-white/10"
              style={{ color: '#FFB29D' }}
            >
              <Settings size={15} />
            </button>
            <button
              type="button"
              onClick={() => setDrawerOpen(false)}
              aria-label="Close notification center"
              className="p-1.5 rounded-lg hover:bg-white/10"
              style={{ color: '#FFB29D' }}
            >
              <X size={16} />
            </button>
          </div>
        </div>

        {/* Filter Bar */}
        <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 flex-shrink-0" style={{ borderBottom: '1px solid var(--border-default)' }}>
          <div className="flex items-center gap-1">
            {([
              ['all', 'All'],
              ['unread', `Unread (${unreadCount})`],
              ['new', 'New'],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setTab(key)}
                className="px-2.5 py-1 rounded-lg text-[11.5px] font-medium transition-colors"
                style={
                  tab === key
                    ? { background: '#351016', color: '#FFE5DE', border: '1px solid #A52E36' }
                    : { color: '#B99DA2', border: '1px solid transparent' }
                }
              >
                {label}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2">
            <select
              aria-label="Notification severity filter"
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="form-input form-input-sm form-select w-auto min-w-[92px] text-[11.5px]"
            >
              <option value="ALL">All</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
            <button
              type="button"
              onClick={() => markAllRead()}
              disabled={unreadCount === 0}
              className="btn btn-ghost btn-xs"
            >
              <CheckCheck size={12} /> Read all
            </button>
          </div>
        </div>

        {/* Notification List */}
        <div className="flex-1 overflow-y-auto divide-y" style={{ borderColor: 'rgba(105,54,63,0.35)' }}>
          {filtered.length === 0 ? (
            <div className="py-16 text-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
              No notifications match the selected view.
            </div>
          ) : (
            filtered.map((n) => (
              <div
                key={n.id}
                className="p-3.5 transition-colors hover:bg-white/[0.03]"
                style={{
                  background: n.is_read ? 'transparent' : 'rgba(165, 46, 54, 0.12)',
                  borderLeft: n.is_read ? '3px solid transparent' : '3px solid #FF806A',
                }}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <SeverityBadge severity={n.severity} />
                    <DataSourceBadge source={n.data_source} />
                    {n.event_type === 'ALERT_ESCALATED' && (
                      <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded" style={{ background: 'rgba(226,84,84,0.2)', color: '#FF806A' }}>
                        Escalated
                      </span>
                    )}
                    <span className="font-mono text-[11px]" style={{ color: '#FFB29D' }}>
                      Risk {n.risk_score}
                    </span>
                  </div>
                  <span className="text-[10.5px] whitespace-nowrap" style={{ color: 'var(--text-muted)' }}>
                    <RelativeTimestamp value={n.created_at} />
                  </span>
                </div>
                <p className="text-[12.5px] font-semibold mt-1.5" style={{ color: '#FFE5DE' }}>
                  {n.title}
                </p>
                {n.description && (
                  <p className="text-[11.5px] mt-1 line-clamp-2" style={{ color: 'var(--text-secondary)' }}>
                    {n.description}
                  </p>
                )}
                <div className="flex items-center justify-between gap-2 mt-2">
                  <span className="font-mono text-[11px] truncate" style={{ color: 'var(--text-muted)' }}>
                    {n.source_ip || '?'} → {n.destination_ip || '?'}
                  </span>
                  <div className="flex items-center gap-1.5">
                    {!n.is_read && (
                      <button
                        type="button"
                        onClick={() => markRead(n.id)}
                        className="btn btn-ghost btn-xs"
                      >
                        Mark read
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        setDrawerOpen(false);
                        if (!n.is_read) markRead(n.id);
                        openAlertInvestigation(n.alert_id);
                      }}
                      className="btn btn-xs"
                      style={{ background: '#351016', color: '#FFB29D', border: '1px solid #A52E36' }}
                    >
                      <Eye size={11} /> View Alert
                    </button>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>

        {/* Footer note clarifying read != alert status */}
        <div className="px-4 py-2.5 text-[11px] flex-shrink-0" style={{ background: '#170D10', borderTop: '1px solid var(--border-default)', color: 'var(--text-muted)' }}>
          Notification read state is personal and never alters the underlying security alert investigation status.
        </div>
      </aside>
    </div>,
    document.body
  );
}
