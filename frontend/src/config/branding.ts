/**
 * Centralized Intrusence Branding, Developer Credit & Watermark Configuration.
 *
 * Single source of truth reused across the application layout footer, login
 * page branding, and in-app report preview. Keep in exact sync with
 * backend/config/branding.py.
 */

export const PLATFORM_NAME = 'INTRUSENCE';
export const PLATFORM_SUBTITLE =
  'Intelligent Network Security Monitoring and Intrusion Detection Platform';
export const LOGO_SRC = '/intrusence-logo.png';

/** Exact official spelling and order — never abbreviate, reorder, or omit. */
export const DEVELOPERS = [
  'Manjit Golconda',
  'G. Andrew',
  'T. Vinod Kumar',
  'E. Manikanth Reddy',
] as const;

export const DEVELOPER_LINES = [
  ['Manjit Golconda', 'G. Andrew'],
  ['T. Vinod Kumar', 'E. Manikanth Reddy'],
] as const;

export const POWERED_BY_PREFIX = 'Powered by';
export const DEVELOPER_SEPARATOR = ' · ';
export const WATERMARK_TEXT = `${POWERED_BY_PREFIX} ${DEVELOPERS.join(DEVELOPER_SEPARATOR)}`;

export const BRAND_COLORS = {
  burgundy: '#351016',
  wine: '#A52E36',
  crimson: '#E25454',
  coral: '#FF806A',
  peach: '#FFB29D',
  blush: '#FFE5DE',
} as const;
