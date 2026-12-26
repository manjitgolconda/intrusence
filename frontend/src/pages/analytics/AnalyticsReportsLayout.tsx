import { Outlet } from 'react-router-dom';
import { BarChart3, Activity, FileText } from 'lucide-react';
import SectionTabs, { type SectionTabItem } from '../../components/ui/SectionTabs';

export default function AnalyticsReportsLayout() {
  const tabs: SectionTabItem[] = [
    { id: 'risk', label: 'Risk Analytics', to: '/analytics-reports/risk', icon: <BarChart3 size={14} /> },
    { id: 'traffic', label: 'Traffic Analytics', to: '/analytics-reports/traffic', icon: <Activity size={14} /> },
    { id: 'reports', label: 'Reports', to: '/analytics-reports/reports', icon: <FileText size={14} /> },
  ];

  return (
    <div className="p-5 lg:p-6 max-w-[1600px] mx-auto fade-in">
      <div className="mb-3">
        <h1 className="text-[24px] font-semibold tracking-tight" style={{ color: 'var(--text-primary)' }}>
          Analytics &amp; Reports
        </h1>
        <p className="text-[13px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
          Readable risk distributions, traffic trend comparisons, and exportable security reports
        </p>
      </div>
      <SectionTabs tabs={tabs} ariaLabel="Analytics and Reports tabs" />
      <Outlet />
    </div>
  );
}
