import { describe, it, expect, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import {
  formatDateTime,
  formatDuration,
  compareTimestamps,
  getLocalDateBoundsUtc,
  parseApiTimestamp,
  DEFAULT_TIME_PREFERENCES,
} from '../utils/dateTime';
import { Timestamp } from '../components/ui/DateTimeComponents';
import { useAppStore } from '../store/useAppStore';

describe('Mandatory Timestamp & Timezone Verification Suite (Tests 1–15)', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    useAppStore.getState().hydrateForUser('tz_tester');
  });

  it('TEST 1: converts 2026-12-24T06:08:18Z to 24 Dec 2026, 11:38:18 AM IST', () => {
    expect(formatDateTime('2026-12-24T06:08:18Z', DEFAULT_TIME_PREFERENCES)).toBe(
      '24 Dec 2026, 11:38:18 AM IST'
    );
  });

  it('TEST 2: preserves milliseconds for 2026-12-24T06:08:18.923Z', () => {
    expect(
      formatDateTime('2026-12-24T06:08:18.923Z', {
        ...DEFAULT_TIME_PREFERENCES,
        showMilliseconds: true,
      })
    ).toBe('24 Dec 2026, 11:38:18.923 AM IST');
  });

  it('TEST 3: rolls over midnight correctly for 2026-12-24T18:30:00Z', () => {
    expect(formatDateTime('2026-12-24T18:30:00Z', DEFAULT_TIME_PREFERENCES)).toBe(
      '25 Dec 2026, 12:00:00 AM IST'
    );
  });

  it('TEST 4: converts 2026-12-24T00:00:00Z to 24 Dec 2026, 05:30:00 AM IST', () => {
    expect(formatDateTime('2026-12-24T00:00:00Z', DEFAULT_TIME_PREFERENCES)).toBe(
      '24 Dec 2026, 05:30:00 AM IST'
    );
  });

  it('TEST 5: does not double-convert explicit +05:30 offset timestamps', () => {
    expect(formatDateTime('2026-12-24T11:38:18+05:30', DEFAULT_TIME_PREFERENCES)).toBe(
      '24 Dec 2026, 11:38:18 AM IST'
    );
  });

  it('TEST 7: renders identical timestamp consistently across all Timestamp component usages', () => {
    const iso = '2026-12-24T06:08:18Z';
    render(
      <div>
        <span data-testid="dash"><Timestamp value={iso} /></span>
        <span data-testid="alert"><Timestamp value={iso} /></span>
        <span data-testid="event"><Timestamp value={iso} /></span>
      </div>
    );
    expect(screen.getByTestId('dash')).toHaveTextContent('24 Dec 2026, 11:38:18 AM IST');
    expect(screen.getByTestId('alert')).toHaveTextContent('24 Dec 2026, 11:38:18 AM IST');
    expect(screen.getByTestId('event')).toHaveTextContent('24 Dec 2026, 11:38:18 AM IST');
  });

  it('TEST 8: calculates UTC boundaries for local IST midnight correctly', () => {
    const bounds = getLocalDateBoundsUtc('2026-12-24', undefined, 'Asia/Kolkata');
    expect(bounds).toEqual({
      startUtc: '2026-12-23T18:30:00.000Z',
      endUtc: '2026-12-24T18:30:00.000Z',
    });
  });

  it('TEST 10: persists timezone preferences across simulated browser refresh', () => {
    useAppStore.getState().setPreferences({
      timePrefs: {
        timezone: 'UTC',
        timeFormat: '24h',
        dateFormat: 'YYYY-MM-DD',
        showMilliseconds: true,
        showTimezoneAbbr: true,
        showRelative: false,
      },
    });
    // Simulate reload
    useAppStore.getState().hydrateForUser('tz_tester');
    const prefs = useAppStore.getState().preferences.timePrefs;
    expect(prefs.timezone).toBe('UTC');
    expect(prefs.timeFormat).toBe('24h');
    expect(prefs.dateFormat).toBe('YYYY-MM-DD');
    expect(prefs.showMilliseconds).toBe(true);
  });

  it('TEST 11: switching UTC vs IST updates display without mutating source instant', () => {
    const rawIso = '2026-12-24T06:08:18Z';
    const ist = formatDateTime(rawIso, { ...DEFAULT_TIME_PREFERENCES, timezone: 'Asia/Kolkata' });
    const utc = formatDateTime(rawIso, { ...DEFAULT_TIME_PREFERENCES, timezone: 'UTC' });
    expect(ist).toBe('24 Dec 2026, 11:38:18 AM IST');
    expect(utc).toBe('24 Dec 2026, 06:08:18 AM UTC');
    expect(parseApiTimestamp(rawIso)?.toISOString()).toBe('2026-12-24T06:08:18.000Z');
  });

  it('TEST 12: handles malformed, missing, and naive timestamps safely', () => {
    for (const bad of [null, undefined, '', 'not-a-date', '2026-12-24 06:08:18', Number.NaN]) {
      const out = formatDateTime(bad as any, DEFAULT_TIME_PREFERENCES);
      expect(out).toBe('—');
      expect(out).not.toContain('Invalid');
      expect(out).not.toContain('NaN');
      expect(out).not.toContain('undefined');
    }
  });

  it('TEST 14: sorts by true instant rather than alphabetical display string', () => {
    const tsList = [
      '2026-12-24T18:30:00Z', // 25 Dec 2026, 12:00:00 AM IST
      '2026-12-24T06:08:18Z', // 24 Dec 2026, 11:38:18 AM IST
      '2026-12-23T23:59:59Z', // 24 Dec 2026, 05:29:59 AM IST
    ];
    const sorted = [...tsList].sort(compareTimestamps);
    expect(sorted).toEqual([
      '2026-12-23T23:59:59Z',
      '2026-12-24T06:08:18Z',
      '2026-12-24T18:30:00Z',
    ]);
  });

  it('TEST 15: elapsed duration formatter is invariant to timezone', () => {
    expect(formatDuration(0.245)).toBe('245.0 ms');
    expect(formatDuration(12.3456)).toBe('12.346 s');
    expect(formatDuration(3665)).toBe('1h 1m 5s');
    expect(formatDuration(null)).toBe('—');
  });
});
