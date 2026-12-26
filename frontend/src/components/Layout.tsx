import { Outlet, NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, Network, ShieldAlert, BarChart3, Cpu, Settings,
  LogOut, Bell, User, PanelLeftClose, PanelLeftOpen, Menu, X,
  Search, HelpCircle, ChevronDown, Server, Activity
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useEffect, useMemo, useRef, useState } from 'react';
import client from '../api/client';
import {
  useGlobalFilters,
  useNavigationState,
  useUserPreferences,
} from '../hooks/useFilters';
import type { DataSourceFilter, PrimarySection, TimeRangeFilter } from '../store/useAppStore';
import { term, TIME_RANGE_OPTIONS } from '../utils/terminology';
import { wsHub } from '../services/wsHub';
import CommandPalette from './ui/CommandPalette';
import OnboardingModal from './ui/OnboardingModal';
import InfoTooltip from './ui/InfoTooltip';
import { LiveClock } from './ui/DateTimeComponents';
import DeveloperWatermark from './ui/DeveloperWatermark';
import { NotificationProvider, useNotifications } from '../context/NotificationContext';
import SeverityPopupStack from './notifications/SeverityPopupStack';
import NotificationCenterDrawer from './notifications/NotificationCenterDrawer';
import AlertInvestigationDrawer from './notifications/AlertInvestigationDrawer';

interface SystemStatus {
  status: string;
  version: string;
}

interface PrimaryNavItem {
  id: PrimarySection;
  label: string;
  basePath: string;
  icon: React.ReactNode;
}

const PRIMARY_NAV: PrimaryNavItem[] = [
  { id: 'dashboard', label: 'Dashboard', basePath: '/dashboard', icon: <LayoutDashboard size={17} /> },
  { id: 'network-monitor', label: 'Network Monitor', basePath: '/network-monitor', icon: <Network size={17} /> },
  { id: 'security-center', label: 'Security Center', basePath: '/security-center', icon: <ShieldAlert size={17} /> },
  { id: 'analytics-reports', label: 'Analytics & Reports', basePath: '/analytics-reports', icon: <BarChart3 size={17} /> },
  { id: 'ai-research', label: 'AI & Research', basePath: '/ai-research', icon: <Cpu size={17} /> },
  { id: 'system', label: 'System', basePath: '/system', icon: <Settings size={17} /> },
];

const TAB_LABELS: Record<string, string> = {
  capture: 'Capture Setup',
  'live-traffic': 'Live Traffic',
  flows: 'Network Flows',
  investigation: 'Flow Investigation',
  map: 'Network Map',
  assets: 'Assets',
  detections: 'Detections',
  alerts: 'Alerts',
  incidents: 'Incidents',
  history: 'Event History',
  intelligence: 'Threat Intelligence',
  risk: 'Risk Analytics',
  traffic: 'Traffic Analytics',
  reports: 'Reports',
  overview: 'Model Overview',
  evaluation: 'Model Evaluation',
  datasets: 'Datasets',
  research: 'Research',
  management: 'Model Management',
  health: 'System Health',
  'audit-logs': 'Audit Logs',
  settings: 'Settings',
};

export default function Layout() {
  return (
    <NotificationProvider>
      <LayoutInner />
    </NotificationProvider>
  );
}

function LayoutInner() {
  const { user, logout } = useAuth();
  const { unreadCount, setDrawerOpen, investigatingAlertId, closeAlertInvestigation } = useNotifications();
  const navigate = useNavigate();
  const location = useLocation();
  const { filters: globalFilters, setFilters: setGlobalFilters } = useGlobalFilters();
  const { lastTabs, setLastSection, setLastTab } = useNavigationState();
  const { preferences, setPreferences, toggleSidebar, toggleDisplayMode, displayMode } = useUserPreferences();

  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [activeMode, setActiveMode] = useState<string>('IDLE');
  const [captureState, setCaptureState] = useState<string>('STOPPED');
  const [opState, setOpState] = useState<any>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [statusPopoverOpen, setStatusPopoverOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const popoverRef = useRef<HTMLDivElement>(null);

  const collapsed = preferences.sidebarCollapsed;

  // Poll backend health & monitoring status
  useEffect(() => {
    const fetchStatus = () => {
      client.get('/health').then((r) => setSystemStatus(r.data)).catch(() => setSystemStatus(null));
      client.get('/monitoring/status').then((r) => {
        setActiveMode(r.data?.active_mode || 'IDLE');
        setCaptureState(r.data?.live?.capture?.state || 'STOPPED');
      }).catch(() => {});
      client.get('/ml/operational-state').then((r) => setOpState(r.data)).catch(() => {});
    };
    fetchStatus();
    const sTimer = window.setInterval(fetchStatus, 8000);
    return () => window.clearInterval(sTimer);
  }, []);

  // Track remembered section and internal tab
  useEffect(() => {
    const segs = location.pathname.split('/').filter(Boolean);
    const section = segs[0] as PrimarySection | undefined;
    if (section && PRIMARY_NAV.some((n) => n.id === section)) {
      setLastSection(section);
      if (section !== 'dashboard' && segs[1]) {
        setLastTab(section, `/${section}/${segs[1]}`);
      }
    }
    setMobileOpen(false);
  }, [location.pathname, setLastSection, setLastTab]);

  // Ctrl+K / Cmd+K command palette shortcut
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  // Close status popover on outside click
  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (statusPopoverOpen && popoverRef.current && !popoverRef.current.contains(e.target as Node)) {
        setStatusPopoverOpen(false);
      }
    };
    document.addEventListener('mousedown', onClick);
    return () => document.removeEventListener('mousedown', onClick);
  }, [statusPopoverOpen]);

  const breadcrumb = useMemo(() => {
    const segs = location.pathname.split('/').filter(Boolean);
    const sec = PRIMARY_NAV.find((n) => n.id === segs[0]);
    const tab = segs[1] ? TAB_LABELS[segs[1]] || segs[1] : null;
    return { section: sec?.label || 'Dashboard', tab };
  }, [location.pathname]);

  const isOfflineSection = location.pathname.startsWith('/ai-research');

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const captureBadge = useMemo(() => {
    if (activeMode === 'LIVE' || captureState === 'RUNNING') {
      return { label: 'Capture Active', cls: 'badge-success', dot: 'var(--success)' };
    }
    if (captureState === 'PAUSED') {
      return { label: 'Capture Paused', cls: 'badge-medium', dot: 'var(--warning)' };
    }
    if (activeMode === 'DEMO') {
      return { label: 'Demo Mode', cls: 'badge-demo', dot: 'var(--warning)' };
    }
    if (activeMode === 'PCAP') {
      return { label: 'PCAP Mode', cls: 'badge-pcap', dot: 'var(--brand-peach)' };
    }
    return { label: 'Capture Stopped', cls: 'badge-low', dot: 'var(--neutral)' };
  }, [activeMode, captureState]);

  const renderSidebarContent = (isMobile = false) => {
    const isNarrow = !isMobile && collapsed;
    return (
      <div className="flex flex-col h-full">
        {/* Brand Logo */}
        <div
          className={`flex items-center flex-shrink-0 ${isNarrow ? 'justify-center px-2' : 'justify-between px-4'}`}
          style={{ height: 'var(--header-height)', borderBottom: '1px solid var(--border-default)' }}
        >
          <button
            type="button"
            onClick={() => navigate('/dashboard')}
            aria-label="Go to Intrusence Dashboard"
            className="flex items-center gap-2.5 min-w-0 text-left hover:opacity-95 transition-opacity"
          >
            <img
              src="/intrusence-logo.png"
              alt="Intrusence logo"
              className={`${isNarrow ? 'w-10 h-10' : 'w-9 h-9'} object-contain flex-shrink-0`}
            />
            {!isNarrow && (
              <div className="min-w-0">
                <span className="text-gradient text-[17px] font-bold tracking-tight block leading-none">
                  Intrusence
                </span>
                <span className="text-[10px] block mt-1 tracking-wider uppercase" style={{ color: 'var(--text-muted)' }}>
                  Security Platform
                </span>
              </div>
            )}
          </button>
          {isMobile && (
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation menu"
              className="p-1.5 rounded-lg hover:bg-[#301B20]"
              style={{ color: 'var(--text-muted)' }}
            >
              <X size={18} />
            </button>
          )}
        </div>

        {/* Six Primary Navigation Destinations */}
        <nav aria-label="Primary navigation" className="flex-1 py-4 px-2.5 flex flex-col gap-1 overflow-y-auto">
          {PRIMARY_NAV.map((item) => {
            const target = item.id === 'dashboard' ? '/dashboard' : lastTabs[item.id] || item.basePath;
            return (
              <NavLink
                key={item.id}
                to={target}
                title={isNarrow ? item.label : undefined}
                aria-label={item.label}
                className={({ isActive }) => {
                  const active = isActive || location.pathname.startsWith(item.basePath);
                  return `relative flex items-center gap-3 rounded-xl transition-all ${
                    isNarrow ? 'justify-center px-0 py-2.5' : 'px-3 py-2.5'
                  } ${
                    active
                      ? 'font-semibold'
                      : 'hover:bg-[#24161A]'
                  }`;
                }}
                style={({ isActive }) => {
                  const active = isActive || location.pathname.startsWith(item.basePath);
                  return active
                    ? {
                        background: 'var(--brand-burgundy)',
                        color: 'var(--brand-blush)',
                        border: '1px solid var(--brand-wine)',
                      }
                    : {
                        color: 'var(--text-secondary)',
                        border: '1px solid transparent',
                      };
                }}
              >
                {() => {
                  const active = location.pathname.startsWith(item.basePath);
                  return (
                    <>
                      {active && (
                        <span
                          className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r-full"
                          style={{ background: 'var(--brand-coral)' }}
                        />
                      )}
                      <span
                        className="flex-shrink-0"
                        style={{ color: active ? 'var(--brand-coral)' : 'var(--text-muted)' }}
                      >
                        {item.icon}
                      </span>
                      {!isNarrow && <span className="text-[13.5px] truncate">{item.label}</span>}
                    </>
                  );
                }}
              </NavLink>
            );
          })}
        </nav>

        {/* Compact Sidebar Footer: Backend Health + User Profile + Logout */}
        <div
          className="p-3 flex-shrink-0 space-y-2.5"
          style={{ borderTop: '1px solid var(--border-default)' }}
        >
          <div
            className={`flex items-center gap-2 rounded-lg px-2.5 py-2 ${isNarrow ? 'justify-center' : ''}`}
            style={{ background: 'var(--bg-card)', border: '1px solid var(--border-default)' }}
            title={systemStatus ? `Backend Online (v${systemStatus.version})` : 'Backend Offline'}
          >
            <span
              className="status-dot"
              style={{ backgroundColor: systemStatus ? 'var(--success)' : 'var(--danger)' }}
            />
            {!isNarrow && (
              <span className="text-[12px] font-medium truncate" style={{ color: 'var(--text-primary)' }}>
                {systemStatus ? 'Backend Online' : 'Backend Offline'}
              </span>
            )}
          </div>

          <div className={`flex items-center gap-2.5 ${isNarrow ? 'justify-center flex-col' : 'px-1'}`}>
            <div
              className="w-8 h-8 rounded-full flex items-center justify-center flex-shrink-0"
              style={{ background: 'var(--bg-selected)', border: '1px solid var(--brand-wine)' }}
              title={user ? `${user.username} (${user.role})` : 'analyst'}
            >
              <User size={14} style={{ color: 'var(--brand-peach)' }} />
            </div>
            {!isNarrow && (
              <div className="flex-1 min-w-0">
                <p className="text-[12.5px] font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
                  {user?.username || 'analyst'}
                </p>
                <p className="text-[11px] capitalize truncate" style={{ color: 'var(--text-muted)' }}>
                  {user?.role || 'analyst'}
                </p>
              </div>
            )}
            <button
              type="button"
              onClick={handleLogout}
              title="Sign out"
              aria-label="Sign out"
              className="p-1.5 rounded-lg hover:bg-[#351016] transition-colors"
              style={{ color: 'var(--text-muted)' }}
            >
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </div>
    );
  };

  return (
    <div
      className={`flex h-screen overflow-hidden ${preferences.tableDensity === 'compact' ? 'density-compact' : ''}`}
      style={{ background: 'var(--bg-app)' }}
    >
      {/* Desktop Sidebar */}
      <aside
        className="hidden lg:flex flex-col flex-shrink-0 z-20 transition-all duration-200"
        style={{
          width: collapsed ? 'var(--sidebar-collapsed-width)' : 'var(--sidebar-width)',
          background: 'var(--bg-sidebar)',
          borderRight: '1px solid var(--border-default)',
        }}
      >
        {renderSidebarContent(false)}
      </aside>

      {/* Mobile Slide-Over Sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/65" onClick={() => setMobileOpen(false)} />
          <aside
            className="relative w-64 h-full flex flex-col z-10 slide-in-right"
            style={{ background: 'var(--bg-sidebar)', borderRight: '1px solid var(--border-default)' }}
          >
            {renderSidebarContent(true)}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Compact 60px Header */}
        <header
          className="flex items-center justify-between gap-3 px-4 lg:px-6 flex-shrink-0 z-10"
          style={{
            height: 'var(--header-height)',
            background: 'var(--bg-header)',
            borderBottom: '1px solid var(--border-default)',
          }}
        >
          {/* Left: toggle + breadcrumb + capture status */}
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 rounded-lg hover:bg-[#301B20]"
              style={{ color: 'var(--text-secondary)' }}
            >
              <Menu size={18} />
            </button>
            <button
              type="button"
              onClick={toggleSidebar}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className="hidden lg:inline-flex p-1.5 rounded-lg hover:bg-[#301B20] transition-colors"
              style={{ color: 'var(--text-muted)' }}
            >
              {collapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
            </button>

            <div className="flex items-center gap-1.5 min-w-0 text-[13px]">
              <span className="font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
                {breadcrumb.section}
              </span>
              {breadcrumb.tab && (
                <>
                  <span style={{ color: 'var(--text-muted)' }}>/</span>
                  <span className="truncate hidden sm:inline" style={{ color: 'var(--brand-peach)' }}>
                    {breadcrumb.tab}
                  </span>
                </>
              )}
            </div>

            <span className={`badge ${captureBadge.cls} hidden md:inline-flex ml-1`}>
              <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: captureBadge.dot }} />
              {captureBadge.label}
            </span>
          </div>

          {/* Right: global filters + mode toggle + system status popover + shortcuts */}
          <div className="flex items-center gap-2 flex-shrink-0">
            {!isOfflineSection && (
              <>
                <select
                  aria-label="Global data source filter"
                  value={globalFilters.dataSource}
                  onChange={(e) => setGlobalFilters({ dataSource: e.target.value as DataSourceFilter })}
                  className="form-input form-input-sm form-select w-auto hidden sm:block min-w-[138px]"
                >
                  <option value="all">{term('allSources', displayMode)}</option>
                  <option value="live">Live Capture</option>
                  <option value="pcap">PCAP File</option>
                  <option value="demo">Demonstration</option>
                  <option value="dataset">Dataset</option>
                </select>
                <select
                  aria-label="Global time range filter"
                  value={globalFilters.timeRange}
                  onChange={(e) => setGlobalFilters({ timeRange: e.target.value as TimeRangeFilter })}
                  className="form-input form-input-sm form-select w-auto hidden xl:block min-w-[118px]"
                >
                  {TIME_RANGE_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>{opt.label}</option>
                  ))}
                </select>
              </>
            )}

            {/* Standard vs Advanced toggle */}
            <button
              type="button"
              onClick={toggleDisplayMode}
              className="btn btn-ghost btn-sm hidden md:inline-flex"
              title="Switch between simplified Standard labels and detailed Advanced technical mode"
            >
              {displayMode === 'standard' ? 'Standard' : 'Advanced'}
            </button>

            {/* Live Display Clock */}
            <LiveClock compact className="hidden 2xl:inline-flex px-2" />

            {/* Command Palette trigger */}
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette (Ctrl+K)"
              title="Quick jump (Ctrl+K)"
              className="btn btn-ghost btn-sm px-2.5"
            >
              <Search size={14} />
              <span className="hidden xl:inline text-[11px] font-mono" style={{ color: 'var(--text-muted)' }}>
                Ctrl+K
              </span>
            </button>

            {/* System Status Popover */}
            <div className="relative" ref={popoverRef}>
              <button
                type="button"
                onClick={() => setStatusPopoverOpen((o) => !o)}
                aria-expanded={statusPopoverOpen}
                aria-label="System status details"
                className="btn btn-ghost btn-sm px-2.5"
              >
                <span
                  className="status-dot"
                  style={{ backgroundColor: systemStatus ? 'var(--success)' : 'var(--danger)' }}
                />
                <span className="hidden lg:inline text-[12px]">Status</span>
                <ChevronDown size={13} className="hidden lg:inline" />
              </button>
              {statusPopoverOpen && (
                <div className="absolute right-0 mt-2 w-72 surface-elevated p-4 z-50 space-y-3 fade-in text-[12px]">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold flex items-center gap-1.5" style={{ color: 'var(--text-primary)' }}>
                      <Server size={13} style={{ color: 'var(--brand-coral)' }} /> System Status
                    </span>
                    <span className={`badge ${systemStatus ? 'badge-success' : 'badge-critical'}`}>
                      {systemStatus ? 'Online' : 'Offline'}
                    </span>
                  </div>
                  <div className="space-y-1.5 pt-2" style={{ borderTop: '1px solid var(--border-default)' }}>
                    <StatusRow label="API Version" value={systemStatus ? `v${systemStatus.version}` : '—'} />
                    <StatusRow label="Active Model" value={opState?.model_version || 'Not loaded'} mono />
                    <StatusRow label="Dataset Provenance" value={(opState?.dataset_type || '—').toUpperCase()} />
                    <StatusRow
                      label="Model Validation"
                      value={opState?.live_eligible ? 'Validated' : 'Unavailable'}
                      color={opState?.live_eligible ? 'var(--success)' : 'var(--warning)'}
                    />
                    <StatusRow
                      label="Active WS Channels"
                      value={String(wsHub.getActiveCount())}
                      mono
                    />
                  </div>
                  <div className="pt-2 flex flex-col gap-1.5 text-[11px]" style={{ borderTop: '1px solid var(--border-default)', color: 'var(--text-muted)' }}>
                    <LiveClock />
                    <div className="flex items-center gap-1.5">
                      <Activity size={12} style={{ color: 'var(--brand-peach)' }} />
                      <span>Stage 1: Isolation Forest · Stage 2: Random Forest</span>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Notifications Bell with genuine unread count */}
            <button
              type="button"
              onClick={() => setDrawerOpen(true)}
              aria-label={`Open notifications (${unreadCount} unread)`}
              title="Notification Center"
              className="btn btn-ghost btn-sm px-2.5 relative"
            >
              <Bell size={14} />
              {unreadCount > 0 && (
                <span
                  data-testid="header-unread-badge"
                  className="absolute -top-1 -right-1 min-w-[17px] h-[17px] px-1 rounded-full text-[10px] font-bold font-mono flex items-center justify-center"
                  style={{ background: '#E25454', color: '#FFE5DE', border: '1px solid #351016' }}
                >
                  {unreadCount > 99 ? '99+' : unreadCount}
                </span>
              )}
            </button>

            {/* Onboarding guide trigger */}
            <InfoTooltip text="Open Quick Start Guide" position="bottom">
              <button
                type="button"
                onClick={() => setOnboardingOpen(true)}
                aria-label="Open quick start guide"
                className="btn btn-ghost btn-sm px-2"
              >
                <HelpCircle size={14} />
              </button>
            </InfoTooltip>
          </div>
        </header>

        {/* Main Scrollable Content */}
        <main className="flex-1 overflow-y-auto overflow-x-hidden flex flex-col">
          <div className="flex-1">
            <Outlet />
          </div>
          <DeveloperWatermark />
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onOpenOnboarding={() => setOnboardingOpen(true)}
      />
      <OnboardingModal
        open={onboardingOpen}
        onClose={(dismiss) => {
          setOnboardingOpen(false);
          if (dismiss) setPreferences({ onboardingDismissed: true });
        }}
      />
      <SeverityPopupStack />
      <NotificationCenterDrawer />
      <AlertInvestigationDrawer
        alertId={investigatingAlertId}
        open={investigatingAlertId !== null}
        onClose={closeAlertInvestigation}
      />
    </div>
  );
}

function StatusRow({
  label,
  value,
  mono = false,
  color,
}: {
  label: string;
  value: string;
  mono?: boolean;
  color?: string;
}) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span style={{ color: 'var(--text-muted)' }}>{label}</span>
      <span className={mono ? 'font-mono' : ''} style={{ color: color || 'var(--text-primary)' }}>
        {value}
      </span>
    </div>
  );
}
