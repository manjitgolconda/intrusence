import { useState } from 'react';
import { HelpCircle } from 'lucide-react';

export default function InfoTooltip({
  text,
  position = 'top',
  children,
}: {
  text: string;
  position?: 'top' | 'bottom' | 'right';
  children?: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);

  const posClass =
    position === 'right'
      ? 'left-full top-1/2 -translate-y-1/2 ml-2'
      : position === 'bottom'
      ? 'top-full left-1/2 -translate-x-1/2 mt-2'
      : 'bottom-full left-1/2 -translate-x-1/2 mb-2';

  return (
    <span
      className="relative inline-flex items-center"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
      onFocus={() => setOpen(true)}
      onBlur={() => setOpen(false)}
    >
      {children ? (
        children
      ) : (
        <span
          role="button"
          tabIndex={0}
          aria-label={text}
          className="inline-flex items-center justify-center rounded-full p-0.5 hover:text-[#FFB29D] transition-colors cursor-help"
          style={{ color: 'var(--text-muted)' }}
          onClick={(e) => { e.stopPropagation(); setOpen((v) => !v); }}
          onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); setOpen((v) => !v); } }}
        >
          <HelpCircle size={13} />
        </span>
      )}
      {open && text && (
        <span
          role="tooltip"
          className={`pointer-events-none absolute z-50 w-max max-w-[240px] px-2.5 py-1.5 rounded-lg text-[11.5px] leading-snug font-normal normal-case tracking-normal shadow-xl ${posClass}`}
          style={{
            background: 'var(--bg-elevated)',
            color: 'var(--text-primary)',
            border: '1px solid var(--border-hover)',
          }}
        >
          {text}
        </span>
      )}
    </span>
  );
}
