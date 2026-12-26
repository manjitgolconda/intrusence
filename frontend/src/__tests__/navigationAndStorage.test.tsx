import { describe, it, expect, beforeEach } from 'vitest';
import { useAppStore } from '../store/useAppStore';
import { wsHub } from '../services/wsHub';
import { humanizeAuditAction, canonicalRiskLabel, canonicalRiskColor } from '../utils/terminology';

describe('User-Scoped Storage Isolation, Privacy & Resilience', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    useAppStore.getState().clearSensitiveOnLogout();
  });

  it('isolates saved filters and preferences between different users', () => {
    useAppStore.getState().hydrateForUser('admin');
    useAppStore.getState().setSectionFilters('alerts', { severity: 'CRITICAL', status: 'NEW', search: '10.9.9.9' });
    useAppStore.getState().setPreferences({ displayMode: 'advanced', sidebarCollapsed: true });

    useAppStore.getState().hydrateForUser('analyst');
    expect(useAppStore.getState().sections.alerts.severity).toBe('ALL');
    expect(useAppStore.getState().sections.alerts.search).toBe('');
    expect(useAppStore.getState().preferences.displayMode).toBe('standard');
    expect(useAppStore.getState().preferences.sidebarCollapsed).toBe(false);

    // Switch back to admin and confirm restored
    useAppStore.getState().hydrateForUser('admin');
    expect(useAppStore.getState().sections.alerts.severity).toBe('CRITICAL');
    expect(useAppStore.getState().sections.alerts.search).toBe('10.9.9.9');
    expect(useAppStore.getState().preferences.displayMode).toBe('advanced');
  });

  it('stores sensitive search terms in sessionStorage only and clears them on logout', () => {
    useAppStore.getState().hydrateForUser('analyst');
    useAppStore.getState().setSectionFilters('alerts', { severity: 'HIGH', search: '192.168.10.5' });

    const localRaw = window.localStorage.getItem('intrusence_ui_v2_analyst') || '';
    const sessionRaw = window.sessionStorage.getItem('intrusence_inv_v2_analyst') || '';
    expect(localRaw).not.toContain('192.168.10.5');
    expect(sessionRaw).toContain('192.168.10.5');

    useAppStore.getState().clearSensitiveOnLogout();
    expect(window.sessionStorage.getItem('intrusence_inv_v2_analyst')).toBeNull();
    expect(useAppStore.getState().sections.alerts.search).toBe('');
  });

  it('recovers gracefully from corrupted storage JSON', () => {
    window.localStorage.setItem('intrusence_ui_v2_broken', '{not valid json!!!');
    window.sessionStorage.setItem('intrusence_inv_v2_broken', '[[broken');
    expect(() => useAppStore.getState().hydrateForUser('broken')).not.toThrow();
    expect(useAppStore.getState().sections.alerts.severity).toBe('ALL');
    expect(window.localStorage.getItem('intrusence_ui_v2_broken')).toBeNull();
  });

  it('keeps offline research filters independent from global live filters', () => {
    useAppStore.getState().hydrateForUser('analyst');
    useAppStore.getState().setGlobalFilters({ dataSource: 'live', severity: 'CRITICAL' });
    expect(useAppStore.getState().sections.research.category).toBe('All');
    useAppStore.getState().setSectionFilters('research', { category: 'Model Evaluation', selectedGraph: '06_confusion_matrix' });
    useAppStore.getState().resetGlobalFilters();
    expect(useAppStore.getState().sections.research.category).toBe('Model Evaluation');
    expect(useAppStore.getState().sections.research.selectedGraph).toBe('06_confusion_matrix');
  });

  it('shares a single reference-counted subscription entry per WS channel', () => {
    const u1 = wsHub.subscribe('alerts', () => {});
    const u2 = wsHub.subscribe('alerts', () => {});
    expect(wsHub.getSubscriberCount('alerts')).toBe(2);
    expect(wsHub.getActiveChannels()).toEqual(['alerts']);
    u1();
    expect(wsHub.getSubscriberCount('alerts')).toBe(1);
    u2();
    expect(wsHub.getSubscriberCount('alerts')).toBe(0);
    expect(wsHub.getActiveChannels()).toEqual([]);
  });

  it('humanizes audit log actions and uses canonical 25/50/75 risk bands', () => {
    expect(humanizeAuditAction('MONITORING_START', 'standard')).toBe('Monitoring started');
    expect(humanizeAuditAction('MONITORING_START', 'advanced')).toBe('MONITORING_START');
    expect(canonicalRiskLabel(24)).toBe('LOW');
    expect(canonicalRiskLabel(25)).toBe('MEDIUM');
    expect(canonicalRiskLabel(50)).toBe('HIGH');
    expect(canonicalRiskLabel(75)).toBe('CRITICAL');
    expect(canonicalRiskColor(75)).toBe('#FF626B');
  });
});
