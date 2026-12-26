import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Search, LayoutDashboard, Network, ShieldAlert, BarChart3, Cpu, Settings,
  Radio, GitBranch, SearchCode, Share2, Server, Bell, Flame, Activity,
  FileText, Database, Microscope, Gauge, ClipboardList, CornerDownLeft, X
} from 'lucide-react';
import { useUserPreferences } from '../../hooks/useFilters';

interface PaletteItem {
  id: string;
  group: string;
  label: string;
  keywords: string;
  icon: React.ReactNode;
  action: () => void;
}

export default function CommandPalette({
  open,
  onClose,
  onOpenOnboarding,
}: {
  open: boolean;
  onClose: () => void;
  onOpenOnboarding: () => void;
}) {
  const navigate = useNavigate();
  const { toggleDisplayMode, toggleSidebar, displayMode } = useUserPreferences();
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const items = useMemo<PaletteItem[]>(() => {
    const go = (path: string) => () => {
      navigate(path);
      onClose();
    };
    return [
      { id: 'dash', group: 'Primary', label: 'Dashboard', keywords: 'home overview kpi risk', icon: <LayoutDashboard size={15} />, action: go('/dashboard') },
      { id: 'nm-cap', group: 'Network Monitor', label: 'Capture Setup', keywords: 'interface npcap live pcap demo mode', icon: <Network size={15} />, action: go('/network-monitor/capture') },
      { id: 'nm-live', group: 'Network Monitor', label: 'Live Traffic', keywords: 'packets stream metadata', icon: <Radio size={15} />, action: go('/network-monitor/live-traffic') },
      { id: 'nm-flows', group: 'Network Monitor', label: 'Network Flows', keywords: 'active completed 5-tuple', icon: <GitBranch size={15} />, action: go('/network-monitor/flows') },
      { id: 'nm-inv', group: 'Network Monitor', label: 'Flow Investigation', keywords: '13 stage journey trace explain', icon: <SearchCode size={15} />, action: go('/network-monitor/investigation') },
      { id: 'nm-map', group: 'Network Monitor', label: 'Network Map', keywords: 'topology graph hosts peers', icon: <Share2 size={15} />, action: go('/network-monitor/map') },
      { id: 'nm-assets', group: 'Network Monitor', label: 'Assets', keywords: 'devices inventory importance criticality', icon: <Server size={15} />, action: go('/network-monitor/assets') },
      { id: 'sc-det', group: 'Security Center', label: 'Detections', keywords: 'threats malicious anomaly explainability', icon: <ShieldAlert size={15} />, action: go('/security-center/detections') },
      { id: 'sc-alerts', group: 'Security Center', label: 'Alerts', keywords: 'triage workflow new investigating resolved', icon: <Bell size={15} />, action: go('/security-center/alerts') },
      { id: 'sc-inc', group: 'Security Center', label: 'Incidents', keywords: 'correlated timeline feedback', icon: <Flame size={15} />, action: go('/security-center/incidents') },
      { id: 'sc-hist', group: 'Security Center', label: 'Event History', keywords: 'historical events log pagination', icon: <Activity size={15} />, action: go('/security-center/history') },
      { id: 'ar-risk', group: 'Analytics & Reports', label: 'Risk Analytics', keywords: 'distribution radar severity', icon: <BarChart3 size={15} />, action: go('/analytics-reports/risk') },
      { id: 'ar-traf', group: 'Analytics & Reports', label: 'Traffic Analytics', keywords: 'hourly trend timeline benign malicious', icon: <Activity size={15} />, action: go('/analytics-reports/traffic') },
      { id: 'ar-rep', group: 'Analytics & Reports', label: 'Reports', keywords: 'export pdf csv json', icon: <FileText size={15} />, action: go('/analytics-reports/reports') },
      { id: 'ai-ov', group: 'AI & Research', label: 'Model Overview', keywords: 'pipeline drift isolation random forest', icon: <Cpu size={15} />, action: go('/ai-research/overview') },
      { id: 'ai-ev', group: 'AI & Research', label: 'Model Evaluation', keywords: 'accuracy f1 roc auc benchmark', icon: <BarChart3 size={15} />, action: go('/ai-research/evaluation') },
      { id: 'ai-ds', group: 'AI & Research', label: 'Datasets', keywords: 'cic-ids2017 cleaning compatibility features', icon: <Database size={15} />, action: go('/ai-research/datasets') },
      { id: 'ai-res', group: 'AI & Research', label: 'Research', keywords: 'graphs charts experiments svg pdf', icon: <Microscope size={15} />, action: go('/ai-research/research') },
      { id: 'ai-mgmt', group: 'AI & Research', label: 'Model Management', keywords: 'versions rollback reload', icon: <Cpu size={15} />, action: go('/ai-research/management') },
      { id: 'sys-hp', group: 'System', label: 'System Health', keywords: 'cpu ram latency benchmark drops', icon: <Gauge size={15} />, action: go('/system/health') },
      { id: 'sys-aud', group: 'System', label: 'Audit Logs', keywords: 'actions history actor', icon: <ClipboardList size={15} />, action: go('/system/audit-logs') },
      { id: 'sys-set', group: 'System', label: 'Settings', keywords: 'password backup preferences appearance', icon: <Settings size={15} />, action: go('/system/settings') },
      {
        id: 'act-mode',
        group: 'Quick Actions',
        label: `Switch to ${displayMode === 'standard' ? 'Advanced' : 'Standard'} Mode`,
        keywords: 'beginner expert terminology display mode',
        icon: <Settings size={15} />,
        action: () => {
          toggleDisplayMode();
          onClose();
        },
      },
      {
        id: 'act-sb',
        group: 'Quick Actions',
        label: 'Toggle Sidebar Collapse',
        keywords: 'expand collapse menu',
        icon: <LayoutDashboard size={15} />,
        action: () => {
          toggleSidebar();
          onClose();
        },
      },
      {
        id: 'act-guide',
        group: 'Quick Actions',
        label: 'Open Quick Start Guide',
        keywords: 'onboarding help tutorial',
        icon: <SearchCode size={15} />,
        action: () => {
          onClose();
          onOpenOnboarding();
        },
      },
    ];
  }, [navigate, onClose, toggleDisplayMode, toggleSidebar, displayMode, onOpenOnboarding]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (it) =>
        it.label.toLowerCase().includes(q) ||
        it.group.toLowerCase().includes(q) ||
        it.keywords.toLowerCase().includes(q)
    );
  }, [items, query]);

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setActiveIdx(0);
    window.setTimeout(() => inputRef.current?.focus(), 10);
  }, [open]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIdx((i) => Math.min(filtered.length - 1, i + 1));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIdx((i) => Math.max(0, i - 1));
      } else if (e.key === 'Enter' && filtered[activeIdx]) {
        e.preventDefault();
        filtered[activeIdx].action();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, filtered, activeIdx, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-[75] flex items-start justify-center pt-[12vh] px-4"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div className="absolute inset-0 bg-black/65 backdrop-blur-[2px]" onClick={onClose} />
      <div className="relative w-full max-w-xl surface-elevated overflow-hidden fade-in">
        <div className="flex items-center gap-3 px-4 py-3" style={{ borderBottom: '1px solid var(--border-default)' }}>
          <Search size={16} style={{ color: 'var(--brand-coral)' }} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to page or run an action…"
            className="flex-1 bg-transparent outline-none text-[14px]"
            style={{ color: 'var(--text-primary)' }}
          />
          <button type="button" onClick={onClose} className="p-1 rounded hover:bg-[#301B20]" style={{ color: 'var(--text-muted)' }}>
            <X size={15} />
          </button>
        </div>
        <div className="max-h-[55vh] overflow-y-auto p-2">
          {filtered.length === 0 ? (
            <p className="text-center py-8 text-[13px]" style={{ color: 'var(--text-muted)' }}>
              No matching pages or commands.
            </p>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                onClick={item.action}
                onMouseEnter={() => setActiveIdx(idx)}
                className="w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-left transition-colors"
                style={{
                  background: idx === activeIdx ? 'var(--bg-selected)' : 'transparent',
                  border: idx === activeIdx ? '1px solid var(--brand-wine)' : '1px solid transparent',
                }}
              >
                <span style={{ color: idx === activeIdx ? 'var(--brand-coral)' : 'var(--text-muted)' }}>
                  {item.icon}
                </span>
                <div className="flex-1 min-w-0">
                  <div className="text-[13px] font-medium truncate" style={{ color: 'var(--text-primary)' }}>
                    {item.label}
                  </div>
                  <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                    {item.group}
                  </div>
                </div>
                {idx === activeIdx && <CornerDownLeft size={13} style={{ color: 'var(--brand-peach)' }} />}
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
