import { createPortal } from 'react-dom';
import { AlertTriangle, Check, Eye, ShieldAlert, X, Info } from 'lucide-react';
import { useNotifications, type SeverityLevel } from '../../context/NotificationContext';
import { RelativeTimestamp } from '../ui/DateTimeComponents';

const SEV_STYLES: Record<
  SeverityLevel,
  { accent: string; bg: string; border: string; badgeBg: string; label: string }
> = {
  CRITICAL: {
    accent: '#E25454',
    bg: 'rgba(53, 16, 22, 0.97)',
    border: 'rgba(226, 84, 84, 0.65)',
    badgeBg: 'rgba(226, 84, 84, 0.22)',
    label: 'CRITICAL',
  },
  HIGH: {
    accent: '#FF806A',
    bg: 'rgba(46, 18, 22, 0.96)',
    border: 'rgba(255, 128, 106, 0.55)',
    badgeBg: 'rgba(251, 146, 60, 0.2)',
    label: 'HIGH',
  },
  MEDIUM: {
    accent: '#FBBF24',
    bg: 'rgba(42, 22, 24, 0.96)',
    border: 'rgba(251, 191, 36, 0.5)',
    badgeBg: 'rgba(251, 191, 36, 0.18)',
    label: 'MEDIUM',
  },
  LOW: {
    accent: '#A89DA0',
    bg: 'rgba(38, 22, 26, 0.95)',
    border: 'rgba(168, 157, 160, 0.35)',
    badgeBg: 'rgba(168, 157, 160, 0.16)',
    label: 'LOW',
  },
};

function SeverityIcon({ severity, color }: { severity: SeverityLevel; color: string }) {
  if (severity === 'CRITICAL') return <ShieldAlert size={17} style={{ color }} />;
  if (severity === 'HIGH') return <AlertTriangle size={17} style={{ color }} />;
  if (severity === 'MEDIUM') return <AlertTriangle size={16} style={{ color }} />;
  return <Info size={16} style={{ color }} />;
}

export default function SeverityPopupStack() {
  const {
    visiblePopups,
    queuedCount,
    preferences,
    dismissPopup,
    acknowledgeAlert,
    setPopupPaused,
    openAlertInvestigation,
  } = useNotifications();

  if (visiblePopups.length === 0) return null;

  const isCompact = preferences.display_mode === 'compact';

  return createPortal(
    <div
      aria-live="polite"
      aria-label="Real-time security alert notifications"
      className="fixed top-[68px] right-4 z-[100] flex flex-col gap-2.5 w-[min(370px,calc(100vw-2rem))] pointer-events-none"
    >
      {visiblePopups.map(({ notification: n, remainingMs }) => {
        const st = SEV_STYLES[n.severity] || SEV_STYLES.MEDIUM;
        const endpoints =
          n.source_ip || n.destination_ip
            ? `${n.source_ip || '?'}${n.source_port ? `:${n.source_port}` : ''} → ${n.destination_ip || '?'}${n.destination_port ? `:${n.destination_port}` : ''}`
            : null;
        return (
          <div
            key={n.id}
            role={n.severity === 'CRITICAL' ? 'alert' : 'status'}
            tabIndex={0}
            data-testid={`alert-popup-${n.severity.toLowerCase()}`}
            onMouseEnter={() => setPopupPaused(n.id, true)}
            onMouseLeave={() => setPopupPaused(n.id, false)}
            onFocus={() => setPopupPaused(n.id, true)}
            onBlur={() => setPopupPaused(n.id, false)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') dismissPopup(n.id, n.alert_id);
            }}
            className="pointer-events-auto rounded-xl shadow-2xl slide-in-right overflow-hidden outline-none focus-visible:ring-2"
            style={{
              background: st.bg,
              border: `1px solid ${st.border}`,
              borderLeft: `4px solid ${st.accent}`,
              color: '#FFE5DE',
            }}
          >
            <div className={isCompact ? 'p-3' : 'p-3.5'}>
              {/* Header */}
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-start gap-2.5 min-w-0">
                  <span className="mt-0.5 flex-shrink-0">
                    <SeverityIcon severity={n.severity} color={st.accent} />
                  </span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className="px-1.5 py-0.5 rounded text-[10px] font-bold tracking-wider"
                        style={{ background: st.badgeBg, color: st.accent }}
                      >
                        {st.label}
                      </span>
                      {n.is_preview && (
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase tracking-wide"
                          style={{ background: 'rgba(255, 178, 157, 0.2)', color: '#FFB29D' }}
                        >
                          Preview — Not Real
                        </span>
                      )}
                      {n.occurrence_count > 1 && (
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded" style={{ background: 'rgba(255,255,255,0.08)', color: '#FFB29D' }}>
                          ×{n.occurrence_count}
                        </span>
                      )}
                      <span className="text-[11px] font-mono font-semibold" style={{ color: st.accent }}>
                        Risk {n.risk_score}
                      </span>
                    </div>
                    <h4 className="text-[13px] font-semibold mt-1 leading-snug truncate" style={{ color: '#FFE5DE' }}>
                      {n.title}
                    </h4>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => dismissPopup(n.id, n.alert_id)}
                  aria-label="Dismiss notification"
                  title="Dismiss popup (does not acknowledge or resolve alert)"
                  className="p-1 rounded-md hover:bg-white/10 transition-colors flex-shrink-0"
                  style={{ color: '#FFB29D' }}
                >
                  <X size={14} />
                </button>
              </div>

              {/* Body */}
              {!isCompact && (
                <div className="mt-2 space-y-1 pl-6 text-[11.5px]">
                  {n.description && (
                    <p className="line-clamp-2 leading-relaxed" style={{ color: 'rgba(255, 229, 222, 0.85)' }}>
                      {n.description}
                    </p>
                  )}
                  {endpoints && (
                    <p className="font-mono text-[11px] truncate" style={{ color: '#FFB29D' }}>
                      {endpoints} {n.protocol ? `(${n.protocol})` : ''}
                    </p>
                  )}
                </div>
              )}

              {/* Footer */}
              <div className="mt-2.5 pl-6 flex items-center justify-between gap-2">
                <span className="text-[10.5px]" style={{ color: 'rgba(255, 178, 157, 0.78)' }}>
                  {n.is_preview ? 'Preview sample' : <RelativeTimestamp value={n.created_at} />}
                  {remainingMs === null && n.severity === 'CRITICAL' && ' · Persistent'}
                </span>
                <div className="flex items-center gap-1.5">
                  {!n.is_preview && (
                    <>
                      <button
                        type="button"
                        onClick={() => openAlertInvestigation(n.alert_id)}
                        className="btn btn-ghost btn-xs px-2"
                        style={{ color: '#FFE5DE', borderColor: 'rgba(255,178,157,0.35)' }}
                      >
                        <Eye size={11} /> View Details
                      </button>
                      <button
                        type="button"
                        onClick={() => acknowledgeAlert(n.alert_id, n.id)}
                        className="btn btn-xs px-2 font-semibold"
                        style={{ background: st.badgeBg, color: st.accent, border: `1px solid ${st.border}` }}
                      >
                        <Check size={11} /> Acknowledge
                      </button>
                    </>
                  )}
                </div>
              </div>
            </div>
          </div>
        );
      })}

      {queuedCount > 0 && (
        <div
          className="pointer-events-auto text-center text-[11px] font-medium py-1.5 px-3 rounded-lg"
          style={{ background: '#351016', border: '1px solid #A52E36', color: '#FFB29D' }}
        >
          +{queuedCount} additional alert notification(s) queued by severity
        </div>
      )}
    </div>,
    document.body
  );
}
