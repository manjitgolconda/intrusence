import { Outlet } from 'react-router-dom';
import { Gauge, ClipboardList, Settings } from 'lucide-react';
import SectionTabs, { type SectionTabItem } from '../../components/ui/SectionTabs';

export default function SystemLayout() {
  const tabs: SectionTabItem[] = [
    { id: 'health', label: 'System Health', to: '/system/health', icon: <Gauge size={14} /> },
    { id: 'audit-logs', label: 'Audit Logs', to: '/system/audit-logs', icon: <ClipboardList size={14} /> },
    { id: 'settings', label: 'Settings', to: '/system/settings', icon: <Settings size={14} /> },
  ];

  return (
    <div className="p-5 lg:p-6 max-w-[1600px] mx-auto fade-in">
      <div className="mb-3">
        <h1 className="text-[24px] font-semibold tracking-tight" style={{ color: 'var(--text-primary)' }}>
          System
        </h1>
        <p className="text-[13px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
          Platform health, AI processing speed, audit trail, account security, and interface preferences
        </p>
      </div>
      <SectionTabs tabs={tabs} ariaLabel="System tabs" />
      <Outlet />
    </div>
  );
}
