import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, waitFor, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Routes, Route, Navigate } from 'react-router-dom';
import { useAppStore } from '../store/useAppStore';
import { wsHub } from '../services/wsHub';
import SecurityCenterLayout from '../pages/security/SecurityCenterLayout';
import AlertsTab from '../pages/security/AlertsTab';
import { ToastProvider } from '../components/ui/ToastContext';

const MOCK_ALERTS = [
  {
    id: 101,
    event_id: 1,
    timestamp: '2026-12-24T10:00:00Z',
    source_ip: '10.0.0.50',
    destination_ip: '10.0.0.10',
    attack_type: 'DDoS',
    severity: 'HIGH',
    confidence: 0.96,
    risk_score: 68,
    status: 'NEW',
    description: 'High severity live alert',
    occurrence_count: 3,
    data_source: 'live',
    updated_by: null,
    updated_at: '2026-12-24T10:00:00Z',
  },
  {
    id: 102,
    event_id: 2,
    timestamp: '2026-12-24T10:05:00Z',
    source_ip: '192.168.1.99',
    destination_ip: '10.0.0.10',
    attack_type: 'PortScan',
    severity: 'LOW',
    confidence: 0.72,
    risk_score: 18,
    status: 'RESOLVED',
    description: 'Low resolved demo alert',
    occurrence_count: 1,
    data_source: 'demo',
    updated_by: 'admin',
    updated_at: '2026-12-24T10:05:00Z',
  },
  {
    id: 103,
    event_id: 3,
    timestamp: '2026-12-24T10:10:00Z',
    source_ip: '10.0.0.77',
    destination_ip: '10.0.0.10',
    attack_type: 'SSH-Patator',
    severity: 'HIGH',
    confidence: 0.91,
    risk_score: 62,
    status: 'INVESTIGATING',
    description: 'High investigating live alert',
    occurrence_count: 2,
    data_source: 'live',
    updated_by: 'analyst',
    updated_at: '2026-12-24T10:10:00Z',
  },
];

vi.mock('../api/client', () => ({
  default: {
    get: vi.fn((url: string, cfg?: any) => {
      if (url === '/alerts') {
        const params = cfg?.params || {};
        const filtered = MOCK_ALERTS.filter((a) => {
          if (params.status && a.status !== params.status) return false;
          if (params.severity && a.severity !== params.severity) return false;
          if (params.data_source && a.data_source !== params.data_source) return false;
          return true;
        });
        return Promise.resolve({ data: filtered });
      }
      return Promise.resolve({ data: [] });
    }),
    patch: vi.fn(() => Promise.resolve({ data: {} })),
  },
}));

function TestHarness({ initialEntries = ['/security-center/alerts'] }: { initialEntries?: string[] }) {
  return (
    <ToastProvider>
      <MemoryRouter initialEntries={initialEntries}>
        <Routes>
          <Route path="/dashboard" element={<div>Dashboard View</div>} />
          <Route path="/network-monitor" element={<div>Network Monitor View</div>} />
          <Route path="/security-center" element={<SecurityCenterLayout />}>
            <Route index element={<Navigate to="/security-center/alerts" replace />} />
            <Route path="alerts" element={<AlertsTab />} />
            <Route path="detections" element={<div>Detections View</div>} />
          </Route>
        </Routes>
      </MemoryRouter>
    </ToastProvider>
  );
}

describe('Mandatory 16-Step Persistent Filter Lifecycle', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    window.localStorage.setItem('ainids_user', JSON.stringify({ username: 'tester', role: 'analyst' }));
    useAppStore.getState().hydrateForUser('tester');
  });

  it('persists filters across navigation, simulated refresh, WS updates, and chip removal', async () => {
    const user = userEvent.setup();

    // 1. Open Security Center > Alerts
    const firstRender = render(<TestHarness initialEntries={['/security-center/alerts']} />);
    await waitFor(() => expect(screen.getByText('10.0.0.50')).toBeInTheDocument());

    // 2-4. Select Live Capture, High severity, New status
    await user.selectOptions(screen.getByLabelText('Alert data source'), 'live');
    await user.selectOptions(screen.getByLabelText('Alert severity'), 'HIGH');
    await user.selectOptions(screen.getByLabelText('Alert status'), 'NEW');

    await waitFor(() => {
      expect(screen.getByText('10.0.0.50')).toBeInTheDocument();
      expect(screen.queryByText('192.168.1.99')).not.toBeInTheDocument();
      expect(screen.queryByText('10.0.0.77')).not.toBeInTheDocument();
    });

    // Verify all 3 removable filter chips exist
    expect(screen.getByTestId('chip-dataSource')).toHaveTextContent('Live Capture');
    expect(screen.getByTestId('chip-severity')).toHaveTextContent('High');
    expect(screen.getByTestId('chip-status')).toHaveTextContent('New');

    // 5-10. Navigate away (simulate unmount/remount across Network Monitor & Dashboard) and return
    firstRender.unmount();
    const nm = render(<TestHarness initialEntries={['/network-monitor']} />);
    expect(screen.getByText('Network Monitor View')).toBeInTheDocument();
    nm.unmount();

    const dash = render(<TestHarness initialEntries={['/dashboard']} />);
    expect(screen.getByText('Dashboard View')).toBeInTheDocument();
    dash.unmount();

    // 11-12. Simulate browser refresh: re-hydrate store from persisted storage & mount /security-center
    useAppStore.getState().hydrateForUser('tester');
    render(<TestHarness initialEntries={['/security-center']} />);

    await waitFor(() => {
      expect(screen.getByLabelText('Alert data source')).toHaveValue('live');
      expect(screen.getByLabelText('Alert severity')).toHaveValue('HIGH');
      expect(screen.getByLabelText('Alert status')).toHaveValue('NEW');
      expect(screen.getByText('10.0.0.50')).toBeInTheDocument();
      expect(screen.queryByText('192.168.1.99')).not.toBeInTheDocument();
    });

    // 13-14. Incoming real-time WebSocket alerts must respect active filters
    act(() => {
      wsHub.emit('alerts', {
        id: 201,
        event_id: 201,
        timestamp: '2026-12-24T10:15:00Z',
        source_ip: '10.0.0.201',
        destination_ip: '10.0.0.10',
        attack_type: 'DDoS',
        severity: 'HIGH',
        confidence: 0.99,
        risk_score: 70,
        status: 'NEW',
        description: 'Matching live alert',
        occurrence_count: 1,
        data_source: 'live',
        updated_by: null,
        updated_at: '2026-12-24T10:15:00Z',
      });
      // Non-matching alert (demo + LOW) must be ignored
      wsHub.emit('alerts', {
        id: 202,
        event_id: 202,
        timestamp: '2026-12-24T10:16:00Z',
        source_ip: '10.0.0.202',
        destination_ip: '10.0.0.10',
        attack_type: 'PortScan',
        severity: 'LOW',
        confidence: 0.5,
        risk_score: 12,
        status: 'RESOLVED',
        description: 'Should NOT appear',
        occurrence_count: 1,
        data_source: 'demo',
        updated_by: null,
        updated_at: '2026-12-24T10:16:00Z',
      });
    });

    await waitFor(() => {
      expect(screen.getByText('10.0.0.201')).toBeInTheDocument();
      expect(screen.queryByText('10.0.0.202')).not.toBeInTheDocument();
    });

    // 15-16. Remove one filter chip (status) and verify remaining two filters persist & widen results
    await user.click(screen.getByRole('button', { name: /Remove New filter/i }));
    await waitFor(() => {
      expect(screen.getByLabelText('Alert status')).toHaveValue('ALL');
      expect(screen.getByLabelText('Alert data source')).toHaveValue('live');
      expect(screen.getByLabelText('Alert severity')).toHaveValue('HIGH');
      expect(screen.getByText('10.0.0.77')).toBeInTheDocument();
      expect(screen.queryByText('192.168.1.99')).not.toBeInTheDocument();
    });
  });
});
