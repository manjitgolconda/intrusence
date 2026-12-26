import { useState, useEffect, useMemo, Fragment } from 'react';
import { ChevronDown } from 'lucide-react';
import client from '../../api/client';
import { EmptyState } from '../../components/shared';
import FilterToolbar, { type FilterChip } from '../../components/ui/FilterToolbar';
import { useSectionFilters, useUserPreferences } from '../../hooks/useFilters';
import { Timestamp } from '../../components/ui/DateTimeComponents';
import { humanizeAuditAction } from '../../utils/terminology';

export default function AuditLogsTab() {
  const { filters, setFilters, resetFilters } = useSectionFilters('auditLogs');
  const { displayMode, isAdvanced } = useUserPreferences();

  const [logs, setLogs] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const res = await client.get('/audit-logs', { params: { limit: 200 } });
      setLogs(res.data || []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const roles = useMemo(() => ['ALL', ...Array.from(new Set(logs.map((l) => l.role).filter(Boolean)))], [logs]);
  const actions = useMemo(() => ['ALL', ...Array.from(new Set(logs.map((l) => l.action).filter(Boolean)))], [logs]);

  const filtered = useMemo(() => {
    const q = filters.search.trim().toLowerCase();
    const act = filters.actor.trim().toLowerCase();
    return logs.filter((l) => {
      if (filters.role !== 'ALL' && l.role !== filters.role) return false;
      if (filters.action !== 'ALL' && l.action !== filters.action) return false;
      if (act && !String(l.actor || '').toLowerCase().includes(act)) return false;
      if (!q) return true;
      const human = humanizeAuditAction(l.action, 'standard').toLowerCase();
      return (
        String(l.actor || '').toLowerCase().includes(q) ||
        String(l.action || '').toLowerCase().includes(q) ||
        human.includes(q) ||
        String(l.resource || '').toLowerCase().includes(q)
      );
    });
  }, [logs, filters]);

  const chips = useMemo<FilterChip[]>(() => {
    const list: FilterChip[] = [];
    if (filters.search) list.push({ key: 'q', label: `Search: ${filters.search}`, onRemove: () => setFilters({ search: '' }) });
    if (filters.actor) list.push({ key: 'actor', label: `Actor: ${filters.actor}`, onRemove: () => setFilters({ actor: '' }) });
    if (filters.role !== 'ALL') list.push({ key: 'role', label: `Role: ${filters.role}`, onRemove: () => setFilters({ role: 'ALL' }) });
    if (filters.action !== 'ALL') list.push({ key: 'act', label: humanizeAuditAction(filters.action, displayMode), onRemove: () => setFilters({ action: 'ALL' }) });
    return list;
  }, [filters, setFilters, displayMode]);

  return (
    <div className="space-y-4">
      <FilterToolbar
        search={filters.search}
        onSearchChange={(val) => setFilters({ search: val })}
        searchPlaceholder="Search action, actor, or resource…"
        chips={chips}
        onReset={resetFilters}
        onRefresh={load}
        loading={loading}
        matchCount={filtered.length}
        matchLabel="audit entries"
        advancedContent={
          <div>
            <label className="text-[11.5px] block mb-1" style={{ color: 'var(--text-muted)' }}>Specific Actor</label>
            <input
              value={filters.actor}
              onChange={(e) => setFilters({ actor: e.target.value })}
              placeholder="e.g. admin"
              className="form-input form-input-sm"
            />
          </div>
        }
      >
        <select aria-label="Role filter" value={filters.role} onChange={(e) => setFilters({ role: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[115px]">
          {roles.map((r) => <option key={r} value={r}>{r === 'ALL' ? 'All Roles' : r}</option>)}
        </select>
        <select aria-label="Action filter" value={filters.action} onChange={(e) => setFilters({ action: e.target.value })} className="form-input form-input-sm form-select w-auto min-w-[175px]">
          {actions.map((a) => (
            <option key={a} value={a}>{a === 'ALL' ? 'All Actions' : humanizeAuditAction(a, displayMode)}</option>
          ))}
        </select>
      </FilterToolbar>

      <div className="surface-card overflow-hidden">
        <div className="overflow-x-auto max-h-[64vh]">
          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Actor</th>
                <th>Role</th>
                <th>Action</th>
                <th>Resource</th>
                <th className="text-right">Details</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <EmptyState message="No audit log entries match your filters." />
              ) : (
                filtered.map((l) => {
                  const open = expandedId === l.id;
                  return (
                    <Fragment key={l.id}>
                      <tr onClick={() => setExpandedId(open ? null : l.id)} className="cursor-pointer">
                        <td><Timestamp value={l.timestamp} className="font-mono text-[12px] whitespace-nowrap" /></td>
                        <td className="font-mono text-[12.5px]">{l.actor}</td>
                        <td><span className="badge badge-low">{l.role || '—'}</span></td>
                        <td className="text-[12.5px] font-medium" style={{ color: 'var(--brand-peach)' }}>
                          {humanizeAuditAction(l.action, displayMode)}
                          {!isAdvanced && (
                            <span className="ml-2 text-[11px] font-mono hidden sm:inline" style={{ color: 'var(--text-muted)' }}>
                              ({l.action})
                            </span>
                          )}
                        </td>
                        <td className="font-mono text-[12px]" style={{ color: 'var(--text-secondary)' }}>{l.resource || '—'}</td>
                        <td className="text-right">
                          <ChevronDown size={14} className={`inline transition-transform ${open ? 'rotate-180' : ''}`} style={{ color: 'var(--text-muted)' }} />
                        </td>
                      </tr>
                      {open && (
                        <tr>
                          <td colSpan={6} style={{ background: 'var(--bg-input)' }}>
                            <pre className="text-[11.5px] font-mono whitespace-pre-wrap p-2" style={{ color: 'var(--text-secondary)' }}>
                              {JSON.stringify({ action_code: l.action, ip_address: l.ip_address, details: l.details }, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
