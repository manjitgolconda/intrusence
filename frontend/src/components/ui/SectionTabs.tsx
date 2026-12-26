import { NavLink, useNavigate } from 'react-router-dom';
import { useRef } from 'react';

export interface SectionTabItem {
  id: string;
  label: string;
  to: string;
  icon?: React.ReactNode;
  badge?: string | number;
}

export default function SectionTabs({
  tabs,
  ariaLabel = 'Section navigation',
}: {
  tabs: SectionTabItem[];
  ariaLabel?: string;
}) {
  const navigate = useNavigate();
  const listRef = useRef<HTMLDivElement>(null);

  const handleKeyDown = (e: React.KeyboardEvent, idx: number) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    e.preventDefault();
    const nextIdx = e.key === 'ArrowRight'
      ? (idx + 1) % tabs.length
      : (idx - 1 + tabs.length) % tabs.length;
    navigate(tabs[nextIdx].to);
    const links = listRef.current?.querySelectorAll<HTMLAnchorElement>('a[role="tab"]');
    links?.[nextIdx]?.focus();
  };

  return (
    <div
      ref={listRef}
      role="tablist"
      aria-label={ariaLabel}
      className="flex items-center gap-1 overflow-x-auto pb-px mb-5"
      style={{ borderBottom: '1px solid var(--border-default)' }}
    >
      {tabs.map((tab, idx) => (
        <NavLink
          key={tab.id}
          to={tab.to}
          role="tab"
          onKeyDown={(e) => handleKeyDown(e, idx)}
          className={({ isActive }) =>
            `relative inline-flex items-center gap-2 px-3.5 py-2.5 text-[13px] font-medium whitespace-nowrap rounded-t-lg transition-colors ${
              isActive ? 'text-[#FFE5DE]' : 'text-[#B99DA2] hover:text-[#FFF4F1] hover:bg-[#1E1417]'
            }`
          }
        >
          {({ isActive }) => (
            <>
              {tab.icon && (
                <span style={{ color: isActive ? 'var(--brand-coral)' : 'var(--text-muted)' }}>
                  {tab.icon}
                </span>
              )}
              <span>{tab.label}</span>
              {tab.badge !== undefined && tab.badge !== null && tab.badge !== 0 && (
                <span
                  className="px-1.5 py-0.5 rounded-full text-[10px] font-mono font-semibold"
                  style={{
                    background: isActive ? 'var(--bg-selected)' : 'var(--bg-elevated)',
                    color: isActive ? 'var(--brand-peach)' : 'var(--text-muted)',
                    border: `1px solid ${isActive ? 'var(--brand-wine)' : 'var(--border-default)'}`,
                  }}
                >
                  {tab.badge}
                </span>
              )}
              {isActive && (
                <span
                  className="absolute bottom-0 left-2 right-2 h-[2px] rounded-full"
                  style={{ background: 'var(--brand-coral)' }}
                />
              )}
            </>
          )}
        </NavLink>
      ))}
    </div>
  );
}
