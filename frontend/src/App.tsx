import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import Layout from './components/Layout';
import LoginPage from './pages/Login';
import Dashboard from './pages/Dashboard';
import EventsPage from './pages/Events';
import AlertsPage from './pages/Alerts';
import AnalyticsPage from './pages/Analytics';
import SettingsPage from './pages/Settings';
import NetworkInterfacesPage from './pages/NetworkInterfaces';
import LiveTrafficPage from './pages/LiveTraffic';
import ActiveFlowsPage from './pages/ActiveFlows';
import ThreatDetectionPage from './pages/ThreatDetection';
import IncidentsPage from './pages/Incidents';
import AssetsPage from './pages/Assets';
import MLAnalyticsPage from './pages/MLAnalytics';
import ReportsPage from './pages/Reports';
import AuditLogsPage from './pages/AuditLogs';
import FlowInvestigationPage from './pages/FlowInvestigation';
import NetworkTopologyPage from './pages/NetworkTopology';
import DatasetManagementPage from './pages/DatasetManagement';
import ResearchEvaluationPage from './pages/ResearchEvaluation';
import SystemPerformancePage from './pages/SystemPerformance';

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading } = useAuth();
  if (isLoading) {
    return (
      <div className="flex h-screen items-center justify-center" style={{ background: '#080d17' }}>
        <svg className="spinner w-8 h-8 text-blue-500" viewBox="0 0 24 24" fill="none">
          <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" strokeOpacity="0.2" />
          <path d="M12 2a10 10 0 0 1 10 10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
        </svg>
      </div>
    );
  }
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

function AppRoutes() {
  const { isAuthenticated } = useAuth();
  return (
    <Routes>
      <Route path="/login" element={isAuthenticated ? <Navigate to="/dashboard" replace /> : <LoginPage />} />
      <Route path="/" element={
        <ProtectedRoute>
          <Layout />
        </ProtectedRoute>
      }>
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="dashboard" element={<Dashboard />} />
        <Route path="interfaces" element={<NetworkInterfacesPage />} />
        <Route path="live-traffic" element={<LiveTrafficPage />} />
        <Route path="flows" element={<ActiveFlowsPage />} />
        <Route path="flow-investigation" element={<FlowInvestigationPage />} />
        <Route path="topology" element={<NetworkTopologyPage />} />
        <Route path="threats" element={<ThreatDetectionPage />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="analytics" element={<AnalyticsPage />} />
        <Route path="ml-analytics" element={<MLAnalyticsPage />} />
        <Route path="datasets" element={<DatasetManagementPage />} />
        <Route path="research" element={<ResearchEvaluationPage />} />
        <Route path="performance" element={<SystemPerformancePage />} />
        <Route path="assets" element={<AssetsPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="audit-logs" element={<AuditLogsPage />} />
        <Route path="settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <Router>
        <AppRoutes />
      </Router>
    </AuthProvider>
  );
}
