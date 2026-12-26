import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, act, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { NotificationProvider, useNotifications } from '../context/NotificationContext';
import SeverityPopupStack from '../components/notifications/SeverityPopupStack';
import { ToastProvider } from '../components/ui/ToastContext';
import { wsHub } from '../services/wsHub';
import client from '../api/client';

vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({
    isAuthenticated: true,
    isLoading: false,
    user: { username: 'analyst1', role: 'analyst' },
  }),
}));

vi.mock('../api/client', () => ({
  default: {
    get: vi.fn((url: string) => {
      if (url === '/notifications/preferences') {
        return Promise.resolve({
          data: {
            min_popup_severity: 'MEDIUM',
            sound_enabled: false,
            sound_volume: 0.5,
            medium_duration_sec: 8,
            high_duration_sec: 15,
            critical_persistent: true,
            max_visible_popups: 3,
            display_mode: 'detailed',
            browser_notifications_enabled: false,
            quiet_mode: false,
            critical_override_quiet: true,
          },
        });
      }
      if (url === '/notifications') {
        return Promise.resolve({ data: { items: [], unread_count: 0, latest_id: 0 } });
      }
      return Promise.resolve({ data: {} });
    }),
    post: vi.fn(() => Promise.resolve({ data: { ok: true, unread_count: 0 } })),
    patch: vi.fn(() => Promise.resolve({ data: { ok: true } })),
    put: vi.fn((_url: string, body: any) => Promise.resolve({ data: body })),
  },
}));

function Harness() {
  const { unreadCount, triggerPreview, queuedCount } = useNotifications();
  return (
    <div>
      <span data-testid="unread">{unreadCount}</span>
      <span data-testid="queued">{queuedCount}</span>
      <button type="button" onClick={() => triggerPreview('HIGH')}>Preview High</button>
      <SeverityPopupStack />
    </div>
  );
}

function makeWsFrame(notifId: number, alertId: number, severity: string, title: string, dataSource = 'live', eventType = 'ALERT_CREATED') {
  return {
    id: alertId,
    event_id: alertId,
    severity,
    risk_score: severity === 'CRITICAL' ? 90 : severity === 'HIGH' ? 65 : severity === 'MEDIUM' ? 38 : 10,
    status: 'NEW',
    attack_type: title,
    data_source: dataSource,
    timestamp: new Date().toISOString(),
    event_type: eventType,
    notification: {
      id: notifId,
      alert_id: alertId,
      event_type: eventType,
      severity,
      risk_score: severity === 'CRITICAL' ? 90 : severity === 'HIGH' ? 65 : severity === 'MEDIUM' ? 38 : 10,
      title,
      description: `${title} description`,
      source_ip: '10.0.0.1',
      destination_ip: '10.0.0.2',
      protocol: 'TCP',
      data_source: dataSource,
      occurrence_count: 1,
      is_live_popup_eligible: ['live', 'pcap'].includes(dataSource) && severity !== 'LOW',
      is_read: false,
      is_dismissed: false,
      created_at: new Date().toISOString(),
    },
  };
}

describe('Global Real-Time Severity-Based Notification System', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    wsHub.closeAll();
  });

  it('suppresses LOW and demo popups, prioritizes CRITICAL > HIGH > MEDIUM, caps at 3 visible, and prevents duplicates', async () => {
    render(
      <MemoryRouter>
        <ToastProvider>
          <NotificationProvider>
            <Harness />
          </NotificationProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await waitFor(() => expect(wsHub.getSubscriberCount('alerts')).toBeGreaterThan(0));

    act(() => {
      // LOW and demo must NEVER popup
      wsHub.emit('alerts', makeWsFrame(1, 10, 'LOW', 'Low Noise', 'live'));
      wsHub.emit('alerts', makeWsFrame(2, 11, 'CRITICAL', 'Demo Attack', 'demo'));
      // 4 live eligible popups -> max 3 visible, 1 queued, CRITICAL first
      wsHub.emit('alerts', makeWsFrame(3, 12, 'MEDIUM', 'Medium Probe', 'live'));
      wsHub.emit('alerts', makeWsFrame(4, 13, 'HIGH', 'High Brute Force', 'live'));
      wsHub.emit('alerts', makeWsFrame(5, 14, 'CRITICAL', 'Critical DDoS', 'live'));
      wsHub.emit('alerts', makeWsFrame(6, 15, 'MEDIUM', 'Second Medium', 'live'));
      // Duplicate notification id must be ignored
      wsHub.emit('alerts', makeWsFrame(5, 14, 'CRITICAL', 'Critical DDoS', 'live'));
    });

    await waitFor(() => {
      expect(screen.queryByText('Low Noise')).not.toBeInTheDocument();
      expect(screen.queryByText('Demo Attack')).not.toBeInTheDocument();
      expect(screen.getByText('Critical DDoS')).toBeInTheDocument();
      expect(screen.getByText('High Brute Force')).toBeInTheDocument();
      expect(screen.getByTestId('queued')).toHaveTextContent('1');
      // 6 unique notifications received (duplicate id=5 ignored)
      expect(screen.getByTestId('unread')).toHaveTextContent('6');
    });

    // Critical escalation updates existing alert in place without duplicating
    act(() => {
      wsHub.emit('alerts', makeWsFrame(7, 13, 'CRITICAL', 'High Brute Force Escalated', 'live', 'ALERT_ESCALATED'));
    });
    await waitFor(() => {
      expect(screen.getByText('High Brute Force Escalated')).toBeInTheDocument();
      expect(screen.queryByText('High Brute Force')).not.toBeInTheDocument();
    });
  });

  it('dismisses popup without acknowledging alert, and preview never calls backend mutations', async () => {
    render(
      <MemoryRouter>
        <ToastProvider>
          <NotificationProvider>
            <Harness />
          </NotificationProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await waitFor(() => expect(wsHub.getSubscriberCount('alerts')).toBeGreaterThan(0));

    // Preview button shows Preview — Not Real and triggers ZERO API mutations
    fireEvent.click(screen.getByText('Preview High'));
    await waitFor(() => expect(screen.getByText('Preview — Not Real')).toBeInTheDocument());
    expect(client.post).not.toHaveBeenCalled();
    expect(client.patch).not.toHaveBeenCalled();

    // Real live CRITICAL popup -> dismiss calls /notifications/{id}/dismiss, NOT /alerts/{id}/status
    act(() => {
      wsHub.emit('alerts', makeWsFrame(99, 999, 'CRITICAL', 'Critical Persistent', 'live'));
    });
    await waitFor(() => expect(screen.getByText('Critical Persistent')).toBeInTheDocument());
    const criticalCard = screen.getByText('Critical Persistent').closest('[data-testid="alert-popup-critical"]') as HTMLElement;
    const dismissBtn = criticalCard.querySelector('button[aria-label="Dismiss notification"]') as HTMLButtonElement;
    fireEvent.click(dismissBtn);

    await waitFor(() => {
      expect(client.post).toHaveBeenCalledWith('/notifications/99/dismiss');
      expect(client.patch).not.toHaveBeenCalled();
      expect(screen.queryByText('Critical Persistent')).not.toBeInTheDocument();
    });
  });
});
