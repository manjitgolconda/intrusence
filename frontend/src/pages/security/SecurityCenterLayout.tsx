import { Outlet } from 'react-router-dom';
import { ShieldAlert, Bell, Flame, Activity, Radar } from 'lucide-react';
import SectionTabs, { type SectionTabItem } from '../../components/ui/SectionTabs';
import { useUserPreferences } from '../../hooks/useFilters';
import { term } from '../../utils/terminology';

export default function SecurityCenterLayout() {
  const { displayMode } = useUserPreferences();

  const tabs: SectionTabItem[] = [
    { id: 'detections', label: 'Detections', to: '/security-center/detections', icon: <ShieldAlert size={14} /> },
    { id: 'alerts', label: 'Alerts', to: '/security-center/alerts', icon: <Bell size={14} /> },
    { id: 'incidents', label: 'Incidents', to: '/security-center/incidents', icon: <Flame size={14} /> },
    { id: 'history', label: term('eventHistory', displayMode), to: '/security-center/history', icon: <Activity size={14} /> },
    { id: 'intelligence', label: 'Threat Intelligence', to: '/security-center/intelligence', icon: <Radar size={14} /> },
  ];

  return (
    <div className="p-5 lg:p-6 max-w-[1600px] mx-auto fade-in">
      <div className="mb-3">
        <h1 className="text-[24px] font-semibold tracking-tight" style={{ color: 'var(--text-primary)' }}>
          Security Center
        </h1>
        <p className="text-[13px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
          Unified threat detections, alert triage, correlated incidents, and searchable event history
        </p>
      </div>
      <SectionTabs tabs={tabs} ariaLabel="Security Center tabs" />
      <Outlet />
    </div>
  );
}
