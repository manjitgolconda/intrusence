import { Outlet } from 'react-router-dom';
import { Cpu, BarChart3, Database, Microscope, Settings2 } from 'lucide-react';
import SectionTabs, { type SectionTabItem } from '../../components/ui/SectionTabs';
import { useUserPreferences } from '../../hooks/useFilters';
import { term } from '../../utils/terminology';

export default function AIResearchLayout() {
  const { displayMode } = useUserPreferences();

  const tabs: SectionTabItem[] = [
    { id: 'overview', label: 'Model Overview', to: '/ai-research/overview', icon: <Cpu size={14} /> },
    { id: 'evaluation', label: term('modelEvaluation', displayMode), to: '/ai-research/evaluation', icon: <BarChart3 size={14} /> },
    { id: 'datasets', label: 'Datasets', to: '/ai-research/datasets', icon: <Database size={14} /> },
    { id: 'research', label: 'Research', to: '/ai-research/research', icon: <Microscope size={14} /> },
    { id: 'management', label: 'Model Management', to: '/ai-research/management', icon: <Settings2 size={14} /> },
  ];

  return (
    <div className="p-5 lg:p-6 max-w-[1600px] mx-auto fade-in">
      <div className="mb-3">
        <h1 className="text-[24px] font-semibold tracking-tight" style={{ color: 'var(--text-primary)' }}>
          AI &amp; Research
        </h1>
        <p className="text-[13px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
          Two-stage ML architecture, offline CIC-IDS2017 benchmarks, dataset provenance, publication charts, and model versioning
        </p>
      </div>
      <SectionTabs tabs={tabs} ariaLabel="AI and Research tabs" />
      <Outlet />
    </div>
  );
}
