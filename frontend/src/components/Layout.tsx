import { Outlet, NavLink, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, ShieldAlert, BarChart3, Settings,
  Activity, LogOut, Bell, User, ChevronRight, Shield,
  Network, Radio, GitBranch, Flame, Server, Cpu, FileText, ClipboardList,
  Share2, Database, Gauge, Microscope, SearchCode
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useState, useEffect } from 'react';
import client from '../api/client';

interface SystemStatus {
  status: string;
  version: string;
}

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [activeMode, setActiveMode] = useState<string>('IDLE');
  const [opState, setOpState] = useState<any>(null);
  const [currentTime, setCurrentTime] = useState(new Date());

  useEffect(() => {
    const fetchStatus = () => {
      client.get('/health').then(r => setSystemStatus(r.data)).catch(() => setSystemStatus(null));
      client.get('/monitoring/status').then(r => setActiveMode(r.data?.active_mode || 'IDLE')).catch(() => {});
      client.get('/ml/operational-state').then(r => setOpState(r.data)).catch(() => {});
    };
    fetchStatus();
    const sTimer = setInterval(fetchStatus, 5000);
    const t = setInterval(() => setCurrentTime(new Date()), 1000);
    return () => { clearInterval(t); clearInterval(sTimer); };
  }, []);

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div className="flex h-screen overflow-hidden" style={{ background: '#050505' }}>
      {/* ── Sidebar ──────────────────────────────────────────────────── */}
      <aside className="w-64 flex flex-col flex-shrink-0 z-20"
        style={{ background: '#080808', borderRight: '1px solid #262626' }}>

        {/* Logo */}
        <div className="h-16 flex items-center px-6 flex-shrink-0"
          style={{ borderBottom: '1px solid #262626' }}>
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg flex items-center justify-center flex-shrink-0"
              style={{ background: 'linear-gradient(135deg, #E50914, #FF3131)', boxShadow: '0 0 16px rgba(229,9,20,0.4)' }}>
              <Shield size={16} className="text-white" />
            </div>
            <div>
              <span className="text-gradient text-lg font-bold tracking-tight">Intrusence</span>
              <p className="text-[10px] text-[#888888] leading-none mt-0.5">SOC Platform</p>
            </div>
          </div>
        </div>

        {/* Nav */}
        <nav className="flex-1 py-4 px-3 flex flex-col gap-0.5 overflow-y-auto">
          <p className="text-[10px] font-semibold text-[#888888] uppercase tracking-widest px-3 mb-1.5">Monitoring</p>
          <NavItem to="/dashboard" icon={<LayoutDashboard size={15} />} label="Overview" />
          <NavItem to="/interfaces" icon={<Network size={15} />} label="Network Interfaces" />
          <NavItem to="/live-traffic" icon={<Radio size={15} />} label="Live Traffic" />
          <NavItem to="/flows" icon={<GitBranch size={15} />} label="Active Flows" />
          <NavItem to="/flow-investigation" icon={<SearchCode size={15} />} label="Flow Investigation" />
          <NavItem to="/topology" icon={<Share2 size={15} />} label="Network Topology" />
          <div className="my-2 border-t border-[#262626]" />
          <p className="text-[10px] font-semibold text-[#888888] uppercase tracking-widest px-3 mb-1.5">Detection & SOC</p>
          <NavItem to="/threats" icon={<ShieldAlert size={15} />} label="Threat Detection" />
          <NavItem to="/alerts" icon={<Bell size={15} />} label="Security Alerts" />
          <NavItem to="/incidents" icon={<Flame size={15} />} label="Incidents" />
          <NavItem to="/events" icon={<Activity size={15} />} label="Historical Events" />
          <div className="my-2 border-t border-[#262626]" />
          <p className="text-[10px] font-semibold text-[#888888] uppercase tracking-widest px-3 mb-1.5">Intelligence</p>
          <NavItem to="/analytics" icon={<BarChart3 size={15} />} label="Risk Analytics" />
          <NavItem to="/ml-analytics" icon={<Cpu size={15} />} label="ML Analytics" />
          <NavItem to="/datasets" icon={<Database size={15} />} label="Datasets" />
          <NavItem to="/research" icon={<Microscope size={15} />} label="Research" />
          <NavItem to="/performance" icon={<Gauge size={15} />} label="Performance" />
          <NavItem to="/assets" icon={<Server size={15} />} label="Assets" />
          <NavItem to="/reports" icon={<FileText size={15} />} label="Reports" />
          <NavItem to="/audit-logs" icon={<ClipboardList size={15} />} label="Audit Logs" />
          <NavItem to="/settings" icon={<Settings size={15} />} label="Settings" />
        </nav>

        {/* System Status */}
        <div className="p-4 flex-shrink-0" style={{ borderTop: '1px solid #262626' }}>
          <div className="rounded-xl p-3 mb-3" style={{ background: '#111111', border: '1px solid #262626' }}>
            <div className="flex items-center gap-2 mb-2">
              <span className={`pulse-dot ${systemStatus ? 'bg-[#FF3131]' : 'bg-[#FFB000]'}`}
                style={{ color: systemStatus ? '#FF3131' : '#FFB000' }} />
              <span className="text-xs font-medium text-[#F5F5F5]">
                {systemStatus ? 'Backend Online' : 'Backend Offline'}
              </span>
            </div>
            <div className="text-[10px] font-mono text-[#888888]">
              {currentTime.toLocaleTimeString('en-GB', { hour12: false })} UTC+05:30
            </div>
            <div className="text-[10px] text-[#888888] mt-0.5">
              CIC-IDS2017 · {systemStatus ? `v${systemStatus.version}` : 'offline'}
            </div>
          </div>

          {/* User info */}
          <div className="flex items-center gap-3 px-1">
            <div className="w-8 h-8 rounded-full flex items-center justify-center flex-shrink-0"
              style={{ background: 'rgba(229,9,20,0.15)', border: '1px solid rgba(229,9,20,0.3)' }}>
              <User size={14} className="text-[#FF3131]" />
            </div>
            <div className="flex-1 min-w-0">
              <p className="text-xs font-semibold text-[#F5F5F5] truncate">{user?.username || 'analyst'}</p>
              <p className="text-[10px] text-[#888888] capitalize">{user?.role || 'analyst'}</p>
            </div>
            <button onClick={handleLogout} title="Logout"
              className="text-[#888888] hover:text-[#FF3131] transition-colors p-1.5 rounded-lg hover:bg-red-500/10">
              <LogOut size={14} />
            </button>
          </div>
        </div>
      </aside>

      {/* ── Main ─────────────────────────────────────────────────────── */}
      <main className="flex-1 flex flex-col overflow-hidden">
        {/* Top bar */}
        <div className="h-16 flex items-center px-8 flex-shrink-0 justify-between"
          style={{ borderBottom: '1px solid #262626', background: 'rgba(5,5,5,0.95)', backdropFilter: 'blur(10px)' }}>
          <div className="flex items-center gap-2 text-xs text-[#888888]">
            <Activity size={12} className="text-[#E50914]" />
            <span className={`badge ${activeMode === 'LIVE' ? 'badge-live' : activeMode === 'DEMO' ? 'badge-demo' : 'badge-low'}`}>
              {activeMode === 'LIVE' ? 'LIVE MODE' : activeMode === 'DEMO' ? 'DEMO MODE' : 'CAPTURE STOPPED'}
            </span>
            {opState?.model_version && (
              <span className="px-2 py-0.5 rounded-md font-mono text-[10px] bg-[#181818] border border-[#262626] text-[#F5F5F5]">
                {opState.model_version}
              </span>
            )}
            {opState?.dataset_type && (
              <span className="px-2 py-0.5 rounded-md font-mono text-[10px] bg-[#111111] border border-[#262626] text-[#888888] uppercase">
                {opState.dataset_type}
              </span>
            )}
            <span className={`px-2 py-0.5 rounded-md text-[10px] font-semibold border ${opState?.live_eligible ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' : 'bg-amber-500/10 text-[#FFB000] border-amber-500/30'}`}>
              {opState?.live_eligible ? 'MODEL VALIDATED' : 'MODEL UNAVAILABLE'}
            </span>
          </div>
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <span className="pulse-dot bg-[#FF3131]" style={{ color: '#FF3131' }} />
              <span className="text-xs text-[#888888]">Stage 1: Isolation Forest</span>
            </div>
            <div className="w-px h-4 bg-[#262626]" />
            <div className="flex items-center gap-2">
              <span className="pulse-dot bg-[#FF6B00]" style={{ color: '#FF6B00' }} />
              <span className="text-xs text-[#888888]">Stage 2: Random Forest</span>
            </div>
          </div>
        </div>

        {/* Page content */}
        <div className="flex-1 overflow-y-auto overflow-x-hidden">
          <Outlet />
        </div>
      </main>
    </div>
  );
}

function NavItem({ to, icon, label }: { to: string; icon: React.ReactNode; label: string }) {
  return (
    <NavLink to={to}
      className={({ isActive }) =>
        `flex items-center gap-3 px-3 py-2.5 rounded-xl transition-all duration-200 group ${isActive
          ? 'text-[#F5F5F5] bg-[#E50914]/15 border border-[#E50914]/40 font-semibold'
          : 'text-[#888888] hover:text-[#F5F5F5] hover:bg-[#181818] border border-transparent'}`
      }>
      {({ isActive }) => (
        <>
          <span className={`flex-shrink-0 transition-colors ${isActive ? 'text-[#FF3131]' : 'text-[#888888] group-hover:text-[#F5F5F5]'}`}>
            {icon}
          </span>
          <span className="text-sm font-medium">{label}</span>
          {isActive && <ChevronRight size={12} className="ml-auto text-[#FF3131]/70" />}
        </>
      )}
    </NavLink>
  );
}
