import {
  DEVELOPER_LINES,
  DEVELOPER_SEPARATOR,
  DEVELOPERS,
  PLATFORM_NAME,
  PLATFORM_SUBTITLE,
  POWERED_BY_PREFIX,
  WATERMARK_TEXT,
} from '../../config/branding';

export type DeveloperWatermarkVariant = 'footer' | 'login' | 'preview';

interface DeveloperWatermarkProps {
  variant?: DeveloperWatermarkVariant;
  reportId?: string;
  generatedAt?: string;
  className?: string;
}

/**
 * Reusable developer credit watermark component using centralized Intrusence
 * branding tokens. Non-fixed so it never obscures tables, charts, drawers,
 * notifications, or live traffic controls.
 */
export default function DeveloperWatermark({
  variant = 'footer',
  reportId,
  generatedAt,
  className = '',
}: DeveloperWatermarkProps) {
  if (variant === 'login') {
    return (
      <footer
        role="contentinfo"
        aria-label="Intrusence developer credit"
        data-testid="developer-watermark-login"
        className={`mt-7 pt-5 text-center select-none ${className}`}
        style={{ borderTop: '1px solid var(--border-default)' }}
      >
        <div
          className="text-[12px] font-bold tracking-[0.22em] uppercase"
          style={{ color: 'var(--brand-blush)' }}
        >
          {PLATFORM_NAME}
        </div>
        <p
          className="text-[11px] leading-relaxed mt-1 max-w-xs mx-auto"
          style={{ color: 'var(--text-muted)' }}
        >
          {PLATFORM_SUBTITLE}
        </p>
        <div
          className="mt-3.5 text-[10px] font-semibold tracking-[0.2em] uppercase"
          style={{ color: 'var(--brand-coral)' }}
        >
          {POWERED_BY_PREFIX}
        </div>
        <div
          className="mt-1.5 text-[12px] font-medium leading-relaxed"
          style={{ color: 'var(--text-secondary)' }}
        >
          <div>{DEVELOPER_LINES[0].join(DEVELOPER_SEPARATOR)}</div>
          <div>{DEVELOPER_LINES[1].join(DEVELOPER_SEPARATOR)}</div>
        </div>
      </footer>
    );
  }

  if (variant === 'preview') {
    return (
      <div
        data-testid="developer-watermark-preview"
        aria-label="Report preview developer credit"
        className={`pt-3 mt-2 text-center space-y-1 ${className}`}
        style={{ borderTop: '1px solid var(--border-default)' }}
      >
        <p className="text-[11.5px] leading-snug" style={{ color: 'var(--text-secondary)' }}>
          <span style={{ color: 'var(--brand-coral)' }} className="font-medium">
            {POWERED_BY_PREFIX}
          </span>{' '}
          <span className="font-medium hidden sm:inline">
            {DEVELOPERS.join(DEVELOPER_SEPARATOR)}
          </span>
          <span className="sm:hidden inline-block font-medium">
            {DEVELOPER_LINES[0].join(DEVELOPER_SEPARATOR)}
            <br />
            {DEVELOPER_LINES[1].join(DEVELOPER_SEPARATOR)}
          </span>
        </p>
        {(reportId || generatedAt) && (
          <p className="text-[10.5px] font-mono" style={{ color: 'var(--text-muted)' }}>
            {reportId ? `Report ID: ${reportId}` : ''}
            {reportId && generatedAt ? ' · ' : ''}
            {generatedAt ? `Generated: ${generatedAt}` : ''}
          </p>
        )}
      </div>
    );
  }

  // Default shared application footer (rendered inside Layout.tsx <main>).
  return (
    <footer
      role="contentinfo"
      aria-label="Developer credit"
      data-testid="developer-watermark"
      title={WATERMARK_TEXT}
      className={`w-full flex-shrink-0 py-2.5 px-4 text-center ${className}`}
      style={{
        borderTop: '1px solid var(--border-default)',
        background: 'var(--bg-sidebar)',
      }}
    >
      <p
        className="text-[11.5px] leading-relaxed tracking-[0.01em]"
        style={{ color: 'var(--text-secondary)' }}
      >
        <span className="font-medium" style={{ color: 'var(--brand-coral)' }}>
          {POWERED_BY_PREFIX}
        </span>{' '}
        {/* Desktop: single horizontal line */}
        <span className="hidden md:inline font-medium" style={{ color: 'var(--text-secondary)' }}>
          {DEVELOPERS.join(DEVELOPER_SEPARATOR)}
        </span>
        {/* Tablet/mobile: balanced two-line wrap */}
        <span className="md:hidden inline font-medium" style={{ color: 'var(--text-secondary)' }}>
          {DEVELOPER_LINES[0].join(DEVELOPER_SEPARATOR)}
          <br />
          {DEVELOPER_LINES[1].join(DEVELOPER_SEPARATOR)}
        </span>
      </p>
    </footer>
  );
}
