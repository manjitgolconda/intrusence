import { useState, useRef, useEffect } from 'react';
import { Search, SlidersHorizontal, RefreshCw, RotateCcw, X, Bookmark, Trash2, Check } from 'lucide-react';
import type { FilterPreset } from '../../store/useAppStore';

export interface FilterChip {
  key: string;
  label: string;
  onRemove: () => void;
}

interface FilterToolbarProps {
  search?: string;
  onSearchChange?: (val: string) => void;
  searchPlaceholder?: string;
  children?: React.ReactNode; // primary inline dropdowns
  advancedContent?: React.ReactNode; // rendered inside popover drawer
  chips?: FilterChip[];
  onReset?: () => void;
  onRefresh?: () => void;
  loading?: boolean;
  matchCount?: number;
  matchLabel?: string;
  // Saved filter presets
  presets?: FilterPreset[];
  onSavePreset?: (name: string) => void;
  onApplyPreset?: (preset: FilterPreset) => void;
  onDeletePreset?: (id: string) => void;
  extraActions?: React.ReactNode;
}

export default function FilterToolbar({
  search,
  onSearchChange,
  searchPlaceholder = 'Search…',
  children,
  advancedContent,
  chips = [],
  onReset,
  onRefresh,
  loading = false,
  matchCount,
  matchLabel = 'records',
  presets,
  onSavePreset,
  onApplyPreset,
  onDeletePreset,
  extraActions,
}: FilterToolbarProps) {
  const [advOpen, setAdvOpen] = useState(false);
  const [presetOpen, setPresetOpen] = useState(false);
  const [presetName, setPresetName] = useState('');
  const advRef = useRef<HTMLDivElement>(null);
  const presetRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (advOpen && advRef.current && !advRef.current.contains(e.target as Node)) {
        setAdvOpen(false);
      }
      if (presetOpen && presetRef.current && !presetRef.current.contains(e.target as Node)) {
        setPresetOpen(false);
      }
    };
    document.addEventListener('mousedown', onClick);
    return () => document.removeEventListener('mousedown', onClick);
  }, [advOpen, presetOpen]);

  const handleSavePreset = () => {
    const trimmed = presetName.trim();
    if (!trimmed || !onSavePreset) return;
    onSavePreset(trimmed);
    setPresetName('');
    setPresetOpen(false);
  };

  return (
    <div className="surface-card p-3 mb-4 space-y-2.5">
      {/* Main compact horizontal row */}
      <div className="flex flex-wrap items-center gap-2">
        {onSearchChange !== undefined && (
          <div className="relative flex-1 min-w-[180px] max-w-[300px]">
            <Search
              size={14}
              aria-hidden="true"
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2"
              style={{ color: 'var(--text-muted)' }}
            />
            <input
              type="text"
              value={search ?? ''}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder={searchPlaceholder}
              aria-label={searchPlaceholder}
              className="form-input form-input-sm form-input-with-icon pr-7"
            />
            {search && (
              <button
                type="button"
                onClick={() => onSearchChange('')}
                aria-label="Clear search"
                className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 rounded hover:bg-[#301B20]"
                style={{ color: 'var(--text-muted)' }}
              >
                <X size={12} />
              </button>
            )}
          </div>
        )}

        {/* Inline primary dropdowns */}
        <div className="flex flex-wrap items-center gap-2">{children}</div>

        {/* Right controls */}
        <div className="flex items-center gap-1.5 ml-auto flex-wrap">
          {advancedContent && (
            <div className="relative" ref={advRef}>
              <button
                type="button"
                onClick={() => setAdvOpen((o) => !o)}
                className={`btn btn-sm ${advOpen ? 'btn-primary' : 'btn-ghost'}`}
                aria-expanded={advOpen}
              >
                <SlidersHorizontal size={13} />
                More Filters
              </button>
              {advOpen && (
                <div className="absolute right-0 mt-2 w-72 surface-elevated p-4 z-40 space-y-3 fade-in">
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                      Advanced Filters
                    </span>
                    <button
                      type="button"
                      onClick={() => setAdvOpen(false)}
                      aria-label="Close advanced filters"
                      className="p-0.5 rounded hover:bg-[#301B20]"
                      style={{ color: 'var(--text-muted)' }}
                    >
                      <X size={13} />
                    </button>
                  </div>
                  {advancedContent}
                </div>
              )}
            </div>
          )}

          {onSavePreset && (
            <div className="relative" ref={presetRef}>
              <button
                type="button"
                onClick={() => setPresetOpen((o) => !o)}
                className="btn btn-ghost btn-sm"
                title="Saved filter presets"
                aria-expanded={presetOpen}
              >
                <Bookmark size={13} />
                Presets{presets && presets.length > 0 ? ` (${presets.length})` : ''}
              </button>
              {presetOpen && (
                <div className="absolute right-0 mt-2 w-72 surface-elevated p-3 z-40 space-y-2.5 fade-in">
                  <p className="text-[12px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                    Filter Presets
                  </p>
                  <div className="flex gap-1.5">
                    <input
                      type="text"
                      value={presetName}
                      onChange={(e) => setPresetName(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && handleSavePreset()}
                      placeholder="Preset name…"
                      className="form-input form-input-sm flex-1"
                    />
                    <button
                      type="button"
                      onClick={handleSavePreset}
                      disabled={!presetName.trim()}
                      className="btn btn-primary btn-sm"
                      aria-label="Save current filters as preset"
                    >
                      <Check size={13} />
                    </button>
                  </div>
                  {presets && presets.length > 0 ? (
                    <div className="max-h-48 overflow-y-auto space-y-1 pt-1" style={{ borderTop: '1px solid var(--border-default)' }}>
                      {presets.map((p) => (
                        <div
                          key={p.id}
                          className="flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg hover:bg-[#301B20]"
                        >
                          <button
                            type="button"
                            onClick={() => {
                              onApplyPreset?.(p);
                              setPresetOpen(false);
                            }}
                            className="text-left text-[12px] flex-1 truncate"
                            style={{ color: 'var(--text-primary)' }}
                          >
                            {p.name}
                          </button>
                          {onDeletePreset && (
                            <button
                              type="button"
                              onClick={() => onDeletePreset(p.id)}
                              aria-label={`Delete preset ${p.name}`}
                              className="p-1 rounded hover:bg-[#351016]"
                              style={{ color: 'var(--text-muted)' }}
                            >
                              <Trash2 size={12} />
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[11.5px] py-1" style={{ color: 'var(--text-muted)' }}>
                      No saved presets for this view yet.
                    </p>
                  )}
                </div>
              )}
            </div>
          )}

          {extraActions}

          {onReset && chips.length > 0 && (
            <button type="button" onClick={onReset} className="btn btn-ghost btn-sm" title="Reset current filters">
              <RotateCcw size={13} />
              Reset
            </button>
          )}

          {onRefresh && (
            <button
              type="button"
              onClick={onRefresh}
              className="btn btn-ghost btn-sm"
              title="Refresh data"
              aria-label="Refresh data"
            >
              <RefreshCw size={13} className={loading ? 'spinner' : ''} />
            </button>
          )}
        </div>
      </div>

      {/* Active Filter Chips + Matching Count Row */}
      {(chips.length > 0 || matchCount !== undefined) && (
        <div
          className="flex flex-wrap items-center gap-1.5 pt-2"
          style={{ borderTop: '1px solid rgba(60, 39, 45, 0.55)' }}
        >
          {chips.map((chip) => (
            <span key={chip.key} className="filter-chip" data-testid={`chip-${chip.key}`}>
              <span>{chip.label}</span>
              <button
                type="button"
                onClick={chip.onRemove}
                aria-label={`Remove ${chip.label} filter`}
              >
                <X size={11} />
              </button>
            </span>
          ))}
          {chips.length > 0 && (
            <span className="text-[11px] px-1.5" style={{ color: 'var(--text-muted)' }}>
              {chips.length} active
            </span>
          )}
          {matchCount !== undefined && (
            <span className="ml-auto text-[12px] font-mono tabular-nums" style={{ color: 'var(--text-muted)' }}>
              {matchCount.toLocaleString()} {matchLabel}
            </span>
          )}
        </div>
      )}
    </div>
  );
}
