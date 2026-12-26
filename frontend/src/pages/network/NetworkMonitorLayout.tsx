import { Outlet } from 'react-router-dom';
import { Sliders, Radio, GitBranch, SearchCode, Share2, Server } from 'lucide-react';
import SectionTabs, { type SectionTabItem } from '../../components/ui/SectionTabs';
import { useUserPreferences } from '../../hooks/useFilters';
import { term } from '../../utils/terminology';

export default function NetworkMonitorLayout() {
  const { displayMode } = useUserPreferences();

  const tabs: SectionTabItem[] = [
    { id: 'capture', label: 'Capture Setup', to: '/network-monitor/capture', icon: <Sliders size={14} /> },
    { id: 'live-traffic', label: 'Live Traffic', to: '/network-monitor/live-traffic', icon: <Radio size={14} /> },
    { id: 'flows', label: 'Network Flows', to: '/network-monitor/flows', icon: <GitBranch size={14} /> },
    { id: 'investigation', label: 'Flow Investigation', to: '/network-monitor/investigation', icon: <SearchCode size={14} /> },
    { id: 'map', label: term('networkMap', displayMode), to: '/network-monitor/map', icon: <Share2 size={14} /> },
    { id: 'assets', label: 'Assets', to: '/network-monitor/assets', icon: <Server size={14} /> },
  ];

  return (
    <div className="p-5 lg:p-6 max-w-[1600px] mx-auto fade-in">
      <div className="mb-3">
        <h1 className="text-[24px] font-semibold tracking-tight" style={{ color: 'var(--text-primary)' }}>
          Network Monitor
        </h1>
        <p className="text-[13px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
          Authorised packet collection, flow reconstruction, step-by-step investigation, and passive device mapping
        </p>
      </div>
      <SectionTabs tabs={tabs} ariaLabel="Network Monitor tabs" />
      <Outlet />
    </div>
  );
}
