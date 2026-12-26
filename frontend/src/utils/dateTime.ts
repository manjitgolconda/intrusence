/**
 * Centralized Intrusence Date/Time & Timezone Utility.
 *
 * Rules:
 *   - All API & WebSocket timestamps are ISO 8601 UTC ('...Z') or explicit-offset instants.
 *   - Conversion to the user's configured display timezone happens EXACTLY ONCE here.
 *   - Default display timezone: Asia/Kolkata (IST, UTC+05:30).
 *   - Never manually add +05:30 anywhere else in the app.
 *   - Never display 'Invalid Date', 'NaN', 'undefined', 'null', or fabricated current times.
 *   - Elapsed durations (flow duration, latency, uptime) are invariant to display timezone.
 */

export type TimeFormatPref = '12h' | '24h';
export type DateFormatPref = 'DD MMM YYYY' | 'DD/MM/YYYY' | 'YYYY-MM-DD';

export interface TimePreferences {
  timezone: string; // 'Asia/Kolkata' | 'UTC' | 'local' | any supported IANA zone
  timeFormat: TimeFormatPref;
  dateFormat: DateFormatPref;
  showMilliseconds: boolean;
  showTimezoneAbbr: boolean;
  showRelative: boolean;
}

export const DEFAULT_TIME_PREFERENCES: TimePreferences = {
  timezone: 'Asia/Kolkata',
  timeFormat: '12h',
  dateFormat: 'DD MMM YYYY',
  showMilliseconds: false,
  showTimezoneAbbr: true,
  showRelative: false,
};

export const SUPPORTED_TIMEZONES = [
  { id: 'Asia/Kolkata', label: 'Indian Standard Time — Asia/Kolkata (UTC+05:30)' },
  { id: 'UTC', label: 'Coordinated Universal Time — UTC (UTC+00:00)' },
  { id: 'local', label: 'Browser Local Time' },
  { id: 'America/New_York', label: 'Eastern Time — America/New_York' },
  { id: 'America/Los_Angeles', label: 'Pacific Time — America/Los_Angeles' },
  { id: 'Europe/London', label: 'United Kingdom — Europe/London' },
  { id: 'Europe/Berlin', label: 'Central Europe — Europe/Berlin' },
  { id: 'Asia/Singapore', label: 'Singapore — Asia/Singapore (UTC+08:00)' },
  { id: 'Asia/Tokyo', label: 'Japan — Asia/Tokyo (UTC+09:00)' },
];

const TZ_ABBR_OVERRIDES: Record<string, string> = {
  'Asia/Kolkata': 'IST',
  'Asia/Calcutta': 'IST',
  UTC: 'UTC',
  'Etc/UTC': 'UTC',
};

const _formatterCache = new Map<string, Intl.DateTimeFormat>();

function getCachedFormatter(timeZone: string, hour12: boolean): Intl.DateTimeFormat {
  const key = `${timeZone}|${hour12 ? '12' : '24'}`;
  let fmt = _formatterCache.get(key);
  if (!fmt) {
    try {
      fmt = new Intl.DateTimeFormat('en-GB', {
        timeZone,
        day: '2-digit',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hourCycle: hour12 ? 'h12' : 'h23',
        timeZoneName: 'short',
      });
    } catch {
      fmt = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Asia/Kolkata',
        day: '2-digit',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hourCycle: hour12 ? 'h12' : 'h23',
        timeZoneName: 'short',
      });
    }
    _formatterCache.set(key, fmt);
  }
  return fmt;
}

const _numMonthCache = new Map<string, Intl.DateTimeFormat>();

function getNumericDateFormatter(timeZone: string): Intl.DateTimeFormat {
  let fmt = _numMonthCache.get(timeZone);
  if (!fmt) {
    fmt = new Intl.DateTimeFormat('en-GB', {
      timeZone,
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
    });
    _numMonthCache.set(timeZone, fmt);
  }
  return fmt;
}

export function getDisplayTimezone(prefTz?: string): string {
  if (!prefTz || prefTz.trim() === '') return DEFAULT_TIME_PREFERENCES.timezone;
  if (prefTz === 'local') {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || DEFAULT_TIME_PREFERENCES.timezone;
    } catch {
      return DEFAULT_TIME_PREFERENCES.timezone;
    }
  }
  return prefTz;
}

function getTzAbbr(tz: string, parts: Intl.DateTimeFormatPart[]): string {
  if (TZ_ABBR_OVERRIDES[tz]) return TZ_ABBR_OVERRIDES[tz];
  const tzPart = parts.find((p) => p.type === 'timeZoneName')?.value;
  return tzPart || tz;
}

/**
 * Parse an API/WebSocket timestamp into a valid Date instant.
 * Accepts:
 *   - Date instances
 *   - ISO 8601 strings WITH explicit timezone ('Z' or '+HH:MM' / '-HH:MM')
 *   - Numeric epoch seconds or milliseconds
 * Rejects empty, malformed, NaN, or timezone-ambiguous strings (returns null).
 */
export function parseApiTimestamp(value: string | number | Date | null | undefined): Date | null {
  if (value === null || value === undefined || value === '') return null;
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value < 0) return null;
    // Heuristic: < 1e12 is epoch seconds, >= 1e12 is epoch milliseconds
    const ms = value < 1e12 ? value * 1000 : value;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  if (typeof value !== 'string') return null;

  const trimmed = value.trim();
  if (!trimmed) return null;

  // Reject bare numbers disguised as strings unless explicit ISO datetime
  const hasExplicitTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  if (!hasExplicitTz) {
    // Reject timezone-naive strings to prevent silent wrong assumptions
    return null;
  }

  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) return null;
  return new Date(parsed);
}

function extractParts(date: Date, tz: string, timeFormat: TimeFormatPref) {
  const is12h = timeFormat === '12h';
  const parts = getCachedFormatter(tz, is12h).formatToParts(date);
  const map: Record<string, string> = {};
  parts.forEach((p) => {
    map[p.type] = p.value;
  });

  // Ensure 12-hour midnight renders as '12' rather than '00'
  let hour = map.hour || '00';
  if (is12h && hour === '00') hour = '12';
  const dayPeriod = is12h ? (map.dayPeriod || '').toUpperCase() : '';
  const abbr = getTzAbbr(tz, parts);

  const numParts = getNumericDateFormatter(tz).formatToParts(date);
  const numMap: Record<string, string> = {};
  numParts.forEach((p) => {
    numMap[p.type] = p.value;
  });

  const ms = String(date.getMilliseconds()).padStart(3, '0');
  return {
    day: map.day || '01',
    monthShort: map.month || 'Jan',
    monthNum: numMap.month || '01',
    year: map.year || '1970',
    hour,
    minute: map.minute || '00',
    second: map.second || '00',
    ms,
    dayPeriod,
    abbr,
  };
}

function formatDatePart(
  p: ReturnType<typeof extractParts>,
  dateFormat: DateFormatPref
): string {
  if (dateFormat === 'DD/MM/YYYY') return `${p.day}/${p.monthNum}/${p.year}`;
  if (dateFormat === 'YYYY-MM-DD') return `${p.year}-${p.monthNum}-${p.day}`;
  return `${p.day} ${p.monthShort} ${p.year}`;
}

function resolvePrefs(prefs?: Partial<TimePreferences>): TimePreferences {
  return { ...DEFAULT_TIME_PREFERENCES, ...(prefs || {}) };
}

export function formatDateTime(
  value: string | number | Date | null | undefined,
  prefs?: Partial<TimePreferences>
): string {
  const d = parseApiTimestamp(value);
  if (!d) return '—';
  const cfg = resolvePrefs(prefs);
  const tz = getDisplayTimezone(cfg.timezone);
  const p = extractParts(d, tz, cfg.timeFormat);
  const dateStr = formatDatePart(p, cfg.dateFormat);
  const timeCore = `${p.hour}:${p.minute}:${p.second}${cfg.showMilliseconds ? `.${p.ms}` : ''}`;
  const period = cfg.timeFormat === '12h' && p.dayPeriod ? ` ${p.dayPeriod}` : '';
  const tzStr = cfg.showTimezoneAbbr ? ` ${p.abbr}` : '';
  return `${dateStr}, ${timeCore}${period}${tzStr}`;
}

export function formatDate(
  value: string | number | Date | null | undefined,
  prefs?: Partial<TimePreferences>
): string {
  const d = parseApiTimestamp(value);
  if (!d) return '—';
  const cfg = resolvePrefs(prefs);
  const tz = getDisplayTimezone(cfg.timezone);
  const p = extractParts(d, tz, cfg.timeFormat);
  return formatDatePart(p, cfg.dateFormat);
}

export function formatTime(
  value: string | number | Date | null | undefined,
  prefs?: Partial<TimePreferences>
): string {
  const d = parseApiTimestamp(value);
  if (!d) return '—';
  const cfg = resolvePrefs(prefs);
  const tz = getDisplayTimezone(cfg.timezone);
  const p = extractParts(d, tz, cfg.timeFormat);
  const timeCore = `${p.hour}:${p.minute}:${p.second}${cfg.showMilliseconds ? `.${p.ms}` : ''}`;
  const period = cfg.timeFormat === '12h' && p.dayPeriod ? ` ${p.dayPeriod}` : '';
  const tzStr = cfg.showTimezoneAbbr ? ` ${p.abbr}` : '';
  return `${timeCore}${period}${tzStr}`;
}

export function formatTimeWithMilliseconds(
  value: string | number | Date | null | undefined,
  prefs?: Partial<TimePreferences>
): string {
  return formatDateTime(value, { ...prefs, showMilliseconds: true });
}

export function formatRelativeTime(
  value: string | number | Date | null | undefined,
  now: Date | number = Date.now()
): string {
  const d = parseApiTimestamp(value);
  if (!d) return '—';
  const nowMs = now instanceof Date ? now.getTime() : now;
  const diffSec = Math.round((nowMs - d.getTime()) / 1000);
  if (Math.abs(diffSec) < 5) return 'just now';
  if (diffSec > 0) {
    if (diffSec < 60) return `${diffSec}s ago`;
    const mins = Math.floor(diffSec / 60);
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ago`;
    const days = Math.floor(hrs / 24);
    return `${days}d ago`;
  }
  const abs = Math.abs(diffSec);
  if (abs < 60) return `in ${abs}s`;
  return `in ${Math.floor(abs / 60)}m`;
}

export function formatChartTimestamp(
  value: string | number | Date | null | undefined,
  prefs?: Partial<TimePreferences>,
  mode: 'axis' | 'tooltip' = 'axis'
): string {
  if (value === null || value === undefined || value === '') return '—';
  // Allow pre-bucketed hour strings like "11:00" to pass through cleanly
  if (typeof value === 'string' && /^\d{2}:\d{2}$/.test(value.trim())) {
    return value.trim();
  }
  const d = parseApiTimestamp(value);
  if (!d) return typeof value === 'string' ? value : '—';
  const cfg = resolvePrefs(prefs);
  if (mode === 'tooltip') return formatDateTime(d, cfg);
  const tz = getDisplayTimezone(cfg.timezone);
  const p = extractParts(d, tz, cfg.timeFormat);
  const period = cfg.timeFormat === '12h' && p.dayPeriod ? ` ${p.dayPeriod}` : '';
  return `${p.hour}:${p.minute}${period}`;
}

/**
 * Duration formatter — strictly elapsed time, completely invariant to display timezone.
 */
export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) {
    return '—';
  }
  if (seconds < 1) return `${(seconds * 1000).toFixed(1)} ms`;
  if (seconds < 60) return `${seconds.toFixed(3)} s`;
  const totalSec = Math.floor(seconds);
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
  return `${mins}m ${secs}s`;
}

export function formatReportTimestamp(
  value: string | number | Date | null | undefined,
  prefs?: Partial<TimePreferences>
): string {
  const d = parseApiTimestamp(value);
  if (!d) return '—';
  const disp = formatDateTime(d, { ...prefs, showTimezoneAbbr: true });
  return `${disp} (UTC: ${d.toISOString()})`;
}

export function getCurrentTime(prefs?: Partial<TimePreferences>): string {
  return formatDateTime(new Date(), prefs);
}

/**
 * Compare two API timestamps by actual epoch instant (never formatted display string).
 */
export function compareTimestamps(
  a: string | number | Date | null | undefined,
  b: string | number | Date | null | undefined
): number {
  const da = parseApiTimestamp(a)?.getTime() ?? 0;
  const db = parseApiTimestamp(b)?.getTime() ?? 0;
  return da - db;
}

/**
 * Convert local calendar dates (YYYY-MM-DD) into explicit UTC ISO boundaries:
 * [inclusive start 00:00:00 local, exclusive next-day 00:00:00 local).
 *
 * Example: '2026-12-24' in 'Asia/Kolkata'
 *   -> { startUtc: '2026-12-23T18:30:00.000Z', endUtc: '2026-12-24T18:30:00.000Z' }
 */
export function getLocalDateBoundsUtc(
  startDate: string,
  endDate?: string,
  tz?: string
): { startUtc: string; endUtc: string } | null {
  if (!startDate || !/^\d{4}-\d{2}-\d{2}$/.test(startDate.trim())) return null;
  const ed = endDate && /^\d{4}-\d{2}-\d{2}$/.test(endDate.trim()) ? endDate.trim() : startDate.trim();
  const displayTz = getDisplayTimezone(tz);

  const localMidnightToUtc = (isoDate: string, addDays = 0): Date => {
    const [y, m, d] = isoDate.split('-').map(Number);
    const targetUtcGuess = new Date(Date.UTC(y, m - 1, d + addDays, 0, 0, 0));
    const offsetMs = getTzOffsetMs(targetUtcGuess, displayTz);
    return new Date(targetUtcGuess.getTime() - offsetMs);
  };

  const start = localMidnightToUtc(startDate.trim(), 0);
  const end = localMidnightToUtc(ed, 1);
  return {
    startUtc: start.toISOString(),
    endUtc: end.toISOString(),
  };
}

function getTzOffsetMs(utcDate: Date, timeZone: string): number {
  const dtf = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
  const parts = dtf.formatToParts(utcDate);
  const map: Record<string, number> = {};
  parts.forEach((p) => {
    if (p.type !== 'literal') map[p.type] = Number(p.value);
  });
  const asUtc = Date.UTC(map.year, map.month - 1, map.day, map.hour, map.minute, map.second);
  return asUtc - utcDate.getTime();
}
