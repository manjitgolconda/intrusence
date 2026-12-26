import { Suspense, lazy } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider } from './components/ui/ToastContext';
import ErrorBoundary from './components/ui/ErrorBoundary';
import { PageSkeleton } from './components/ui/Skeleton';
import { useAppStore, type PrimarySection } from './store/useAppStore';
import Layout from './components/Layout';
import LoginPage from './pages/Login';

// Lazy-loaded section bundles for fast initial load
const Dashboard = lazy(() => import('./pages/Dashboard'));

const NetworkMonitorLayout = lazy(() => import('./pages/network/NetworkMonitorLayout'));
const CaptureSetupTab = lazy(() => import('./pages/network/CaptureSetupTab'));
const LiveTrafficTab = lazy(() => import('./pages/network/LiveTrafficTab'));
const NetworkFlowsTab = lazy(() => import('./pages/network/NetworkFlowsTab'));
const FlowInvestigationTab = lazy(() => import('./pages/network/FlowInvestigationTab'));
const NetworkMapTab = lazy(() => import('./pages/network/NetworkMapTab'));
const AssetsTab = lazy(() => import('./pages/network/AssetsTab'));

const SecurityCenterLayout = lazy(() => import('./pages/security/SecurityCenterLayout'));
const DetectionsTab = lazy(() => import('./pages/security/DetectionsTab'));
const AlertsTab = lazy(() => import('./pages/security/AlertsTab'));
const IncidentsTab = lazy(() => import('./pages/security/IncidentsTab'));
const EventHistoryTab = lazy(() => import('./pages/security/EventHistoryTab'));
const ThreatIntelligenceTab = lazy(() => import('./pages/security/ThreatIntelligenceTab'));

const AnalyticsReportsLayout = lazy(() => import('./pages/analytics/AnalyticsReportsLayout'));
const RiskAnalyticsTab = lazy(() => import('./pages/analytics/RiskAnalyticsTab'));
const TrafficAnalyticsTab = lazy(() => import('./pages/analytics/TrafficAnalyticsTab'));
const ReportsTab = lazy(() => import('./pages/analytics/ReportsTab'));

const AIResearchLayout = lazy(() => import('./pages/ai/AIResearchLayout'));
const ModelOverviewTab = lazy(() => import('./pages/ai/ModelOverviewTab'));
const ModelEvaluationTab = lazy(() => import('./pages/ai/ModelEvaluationTab'));
const DatasetsTab = lazy(() => import('./pages/ai/DatasetsTab'));
const ResearchTab = lazy(() => import('./pages/ai/ResearchTab'));
const ModelManagementTab = lazy(() => import('./pages/ai/ModelManagementTab'));

const SystemLayout = lazy(() => import('./pages/system/SystemLayout'));
const SystemHealthTab = lazy(() => import('./pages/system/SystemHealthTab'));
const AuditLogsTab = lazy(() => import('./pages/system/AuditLogsTab'));
const SettingsTab = lazy(() => import('./pages/system/SettingsTab'));

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading } = useAuth();
  if (isLoading) {
    return (
      <div className="flex h-screen items-center justify-center" style={{ background: 'var(--bg-app)' }}>
        <svg className="spinner w-8 h-8" style={{ color: 'var(--brand-coral)' }} viewBox="0 0 24 24" fill="none">
          <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" strokeOpacity="0.22" />
          <path d="M12 2a10 10 0 0 1 10 10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
        </svg>
      </div>
    );
  }
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

/** Redirects a section index route to the user's last remembered tab. */
function RememberedTabRedirect({ section, fallback }: { section: PrimarySection; fallback: string }) {
  const remembered = useAppStore((s) => s.lastTabs[section]);
  return <Navigate to={remembered || fallback} replace />;
}

/** Redirects legacy URLs while preserving any query string. */
function LegacyRedirect({ to }: { to: string }) {
  const { search } = useLocation();
  return <Navigate to={`${to}${search}`} replace />;
}

export function AppRoutes() {
  const { isAuthenticated } = useAuth();
  return (
    <Suspense fallback={<PageSkeleton />}>
      <Routes>
        <Route path="/login" element={isAuthenticated ? <Navigate to="/dashboard" replace /> : <LoginPage />} />
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <Layout />
            </ProtectedRoute>
          }
        >
          <Route index element={<Navigate to="/dashboard" replace />} />

          {/* 1. Dashboard */}
          <Route path="dashboard" element={<ErrorBoundary fallbackTitle="Dashboard failed to render"><Dashboard /></ErrorBoundary>} />

          {/* 2. Network Monitor */}
          <Route path="network-monitor" element={<ErrorBoundary fallbackTitle="Network Monitor failed to render"><NetworkMonitorLayout /></ErrorBoundary>}>
            <Route index element={<RememberedTabRedirect section="network-monitor" fallback="/network-monitor/capture" />} />
            <Route path="capture" element={<CaptureSetupTab />} />
            <Route path="live-traffic" element={<LiveTrafficTab />} />
            <Route path="flows" element={<NetworkFlowsTab />} />
            <Route path="investigation" element={<FlowInvestigationTab />} />
            <Route path="map" element={<NetworkMapTab />} />
            <Route path="assets" element={<AssetsTab />} />
          </Route>

          {/* 3. Security Center */}
          <Route path="security-center" element={<ErrorBoundary fallbackTitle="Security Center failed to render"><SecurityCenterLayout /></ErrorBoundary>}>
            <Route index element={<RememberedTabRedirect section="security-center" fallback="/security-center/alerts" />} />
            <Route path="detections" element={<DetectionsTab />} />
            <Route path="alerts" element={<AlertsTab />} />
            <Route path="incidents" element={<IncidentsTab />} />
            <Route path="history" element={<EventHistoryTab />} />
            <Route path="intelligence" element={<ThreatIntelligenceTab />} />
          </Route>

          {/* 4. Analytics & Reports */}
          <Route path="analytics-reports" element={<ErrorBoundary fallbackTitle="Analytics & Reports failed to render"><AnalyticsReportsLayout /></ErrorBoundary>}>
            <Route index element={<RememberedTabRedirect section="analytics-reports" fallback="/analytics-reports/risk" />} />
            <Route path="risk" element={<RiskAnalyticsTab />} />
            <Route path="traffic" element={<TrafficAnalyticsTab />} />
            <Route path="reports" element={<ReportsTab />} />
          </Route>

          {/* 5. AI & Research */}
          <Route path="ai-research" element={<ErrorBoundary fallbackTitle="AI & Research failed to render"><AIResearchLayout /></ErrorBoundary>}>
            <Route index element={<RememberedTabRedirect section="ai-research" fallback="/ai-research/overview" />} />
            <Route path="overview" element={<ModelOverviewTab />} />
            <Route path="evaluation" element={<ModelEvaluationTab />} />
            <Route path="datasets" element={<DatasetsTab />} />
            <Route path="research" element={<ResearchTab />} />
            <Route path="management" element={<ModelManagementTab />} />
          </Route>

          {/* 6. System */}
          <Route path="system" element={<ErrorBoundary fallbackTitle="System view failed to render"><SystemLayout /></ErrorBoundary>}>
            <Route index element={<RememberedTabRedirect section="system" fallback="/system/health" />} />
            <Route path="health" element={<SystemHealthTab />} />
            <Route path="audit-logs" element={<AuditLogsTab />} />
            <Route path="settings" element={<SettingsTab />} />
          </Route>

          {/* Legacy URL Redirects (100% backward compatible) */}
          <Route path="interfaces" element={<LegacyRedirect to="/network-monitor/capture" />} />
          <Route path="live-traffic" element={<LegacyRedirect to="/network-monitor/live-traffic" />} />
          <Route path="flows" element={<LegacyRedirect to="/network-monitor/flows" />} />
          <Route path="flow-investigation" element={<LegacyRedirect to="/network-monitor/investigation" />} />
          <Route path="topology" element={<LegacyRedirect to="/network-monitor/map" />} />
          <Route path="assets" element={<LegacyRedirect to="/network-monitor/assets" />} />
          <Route path="threats" element={<LegacyRedirect to="/security-center/detections" />} />
          <Route path="alerts" element={<LegacyRedirect to="/security-center/alerts" />} />
          <Route path="incidents" element={<LegacyRedirect to="/security-center/incidents" />} />
          <Route path="events" element={<LegacyRedirect to="/security-center/history" />} />
          <Route path="analytics" element={<LegacyRedirect to="/analytics-reports/risk" />} />
          <Route path="reports" element={<LegacyRedirect to="/analytics-reports/reports" />} />
          <Route path="ml-analytics" element={<LegacyRedirect to="/ai-research/evaluation" />} />
          <Route path="datasets" element={<LegacyRedirect to="/ai-research/datasets" />} />
          <Route path="research" element={<LegacyRedirect to="/ai-research/research" />} />
          <Route path="performance" element={<LegacyRedirect to="/system/health" />} />
          <Route path="audit-logs" element={<LegacyRedirect to="/system/audit-logs" />} />
          <Route path="settings" element={<LegacyRedirect to="/system/settings" />} />
        </Route>

        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Routes>
    </Suspense>
  );
}

export default function App() {
  return (
    <ErrorBoundary fallbackTitle="Intrusence encountered an unexpected error">
      <ToastProvider>
        <AuthProvider>
          <Router>
            <AppRoutes />
          </Router>
        </AuthProvider>
      </ToastProvider>
    </ErrorBoundary>
  );
}
