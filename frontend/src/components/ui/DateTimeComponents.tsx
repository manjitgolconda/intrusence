import { useEffect, useState } from 'react';
import { Clock } from 'lucide-react';
import {
  formatDateTime,
  formatRelativeTime,
  formatTime,
  parseApiTimestamp,
  SUPPORTED_TIMEZONES,
  type TimePreferences,
} from '../../utils/dateTime';
import { useAppStore } from '../../store/useAppStore';

interface TimestampProps {
  value: string | number | Date | null | undefined;
  withMs?: boolean;
  showRelative?: boolean;
  timeOnly?: boolean;
  className?: string;
  prefsOverride?: Partial<TimePreferences>;
}

export function Timestamp({
  value,
  withMs,
  showRelative,
  timeOnly = false,
  className = 'font-mono text-[12px] whitespace-nowrap',
  prefsOverride,
}: TimestampProps) {
  const storePrefs = useAppStore((s) => s.preferences.timePrefs);
  const prefs: TimePreferences = {
    ...storePrefs,
    ...(prefsOverride || {}),
    ...(withMs !== undefined ? { showMilliseconds: withMs } : {}),
  };

  const parsed = parseApiTimestamp(value);
  if (!parsed) {
    return <span className={className} style={{ color: 'var(--text-muted)' }}>—</span>;
  }

  const primary = timeOnly ? formatTime(parsed, prefs) : formatDateTime(parsed, prefs);
  const useRel = showRelative ?? storePrefs.showRelative;
  const rel = useRel ? formatRelativeTime(parsed) : null;
  const title = `Display: ${formatDateTime(parsed, { ...prefs, showMilliseconds: true })}\nUTC: ${parsed.toISOString()}`;

  return (
    <time dateTime={parsed.toISOString()} title={title} className={className}>
      {rel ? `${rel} · ${primary}` : primary}
    </time>
  );
}

export function RelativeTimestamp({
  value,
  className = 'text-[12px]',
}: {
  value: string | number | Date | null | undefined;
  className?: string;
}) {
  const storePrefs = useAppStore((s) => s.preferences.timePrefs);
  const [, setTick] = useState(0);

  useEffect(() => {
    const id = window.setInterval(() => setTick((t) => t + 1), 15000);
    return () => window.clearInterval(id);
  }, []);

  const parsed = parseApiTimestamp(value);
  if (!parsed) return <span className={className}>—</span>;

  return (
    <time
      dateTime={parsed.toISOString()}
      title={`${formatDateTime(parsed, storePrefs)}\nUTC: ${parsed.toISOString()}`}
      className={className}
    >
      {formatRelativeTime(parsed)}
    </time>
  );
}

export function LiveClock({
  compact = false,
  className = '',
}: {
  compact?: boolean;
  className?: string;
}) {
  const timePrefs = useAppStore((s) => s.preferences.timePrefs);
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const text = compact ? formatTime(now, timePrefs) : formatDateTime(now, timePrefs);

  const displayCls = className.includes('hidden') ? '' : 'inline-flex';
  return (
    <span
      className={`${displayCls} items-center gap-1.5 font-mono tabular-nums text-[12px] whitespace-nowrap flex-shrink-0 ${className}`}
      style={{ color: 'var(--text-secondary)' }}
      title={`UTC: ${now.toISOString()}`}
    >
      <Clock size={12} style={{ color: 'var(--brand-peach)' }} />
      <span>{text}</span>
    </span>
  );
}

export function TimezoneSelector({
  value,
  onChange,
  id,
  className = 'form-input form-select',
}: {
  value: string;
  onChange: (tz: string) => void;
  id?: string;
  className?: string;
}) {
  return (
    <select
      id={id}
      aria-label="Display timezone"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className={className}
    >
      {SUPPORTED_TIMEZONES.map((tz) => (
        <option key={tz.id} value={tz.id}>
          {tz.label}
        </option>
      ))}
    </select>
  );
}
