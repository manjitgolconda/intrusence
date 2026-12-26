import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import client from '../api/client';
import { wsHub } from '../services/wsHub';
import { useAuth } from './AuthContext';

export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface NotificationItem {
  id: number;
  alert_id: number;
  event_id?: number | null;
  incident_id?: number | null;
  event_type: string;
  severity: SeverityLevel;
  previous_severity?: string | null;
  risk_score: number;
  title: string;
  description?: string | null;
  source_ip?: string | null;
  destination_ip?: string | null;
  source_port?: number | null;
  destination_port?: number | null;
  protocol?: string | null;
  data_source: string;
  occurrence_count: number;
  is_live_popup_eligible: boolean;
  is_read: boolean;
  read_at?: string | null;
  is_dismissed: boolean;
  dismissed_at?: string | null;
  created_at: string;
  is_preview?: boolean;
}

export interface NotificationPreferences {
  min_popup_severity: SeverityLevel;
  sound_enabled: boolean;
  sound_volume: number;
  medium_duration_sec: number;
  high_duration_sec: number;
  critical_persistent: boolean;
  max_visible_popups: number;
  display_mode: 'compact' | 'detailed';
  browser_notifications_enabled: boolean;
  quiet_mode: boolean;
  critical_override_quiet: boolean;
}

export const DEFAULT_PREFS: NotificationPreferences = {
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
};

const SEV_RANK: Record<string, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

interface PopupEntry {
  notification: NotificationItem;
  remainingMs: number | null; // null = persistent until dismissed/acknowledged
  paused: boolean;
  enqueuedAt: number;
}

interface NotificationContextValue {
  notifications: NotificationItem[];
  unreadCount: number;
  visiblePopups: PopupEntry[];
  queuedCount: number;
  preferences: NotificationPreferences;
  drawerOpen: boolean;
  setDrawerOpen: (open: boolean) => void;
  investigatingAlertId: number | null;
  openAlertInvestigation: (alertId: number) => void;
  closeAlertInvestigation: () => void;
  markRead: (notificationId: number) => Promise<void>;
  markAllRead: () => Promise<void>;
  dismissPopup: (notificationId: number, alertId?: number) => Promise<void>;
  acknowledgeAlert: (alertId: number, notificationId?: number) => Promise<void>;
  setPopupPaused: (notificationId: number, paused: boolean) => void;
  updatePreferences: (patch: Partial<NotificationPreferences>) => Promise<void>;
  refreshNotifications: () => Promise<void>;
  triggerPreview: (severity: SeverityLevel) => void;
}

const NotificationContext = createContext<NotificationContextValue | undefined>(undefined);

function playSeverityTone(severity: SeverityLevel, volume: number) {
  if (typeof window === 'undefined') return;
  const AudioCtx = (window as any).AudioContext || (window as any).webkitAudioContext;
  if (!AudioCtx) return;
  try {
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.connect(gain);
    gain.connect(ctx.destination);
    const freq = severity === 'CRITICAL' ? 880 : severity === 'HIGH' ? 660 : 520;
    osc.frequency.setValueAtTime(freq, ctx.currentTime);
    osc.type = severity === 'CRITICAL' ? 'sawtooth' : 'sine';
    const vol = Math.max(0.01, Math.min(1, volume)) * 0.15;
    gain.gain.setValueAtTime(vol, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + (severity === 'CRITICAL' ? 0.35 : 0.18));
    osc.start();
    osc.stop(ctx.currentTime + (severity === 'CRITICAL' ? 0.36 : 0.2));
    if (severity === 'CRITICAL') {
      const osc2 = ctx.createOscillator();
      osc2.connect(gain);
      osc2.frequency.setValueAtTime(1040, ctx.currentTime + 0.16);
      osc2.type = 'sine';
      osc2.start(ctx.currentTime + 0.16);
      osc2.stop(ctx.currentTime + 0.36);
    }
    window.setTimeout(() => ctx.close?.().catch(() => {}), 500);
  } catch {
    // Browser autoplay restriction — fail silently without bypassing permissions
  }
}

export function NotificationProvider({ children }: { children: React.ReactNode }) {
  const { user, isAuthenticated } = useAuth();
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [preferences, setPreferences] = useState<NotificationPreferences>(DEFAULT_PREFS);
  const [popupQueue, setPopupQueue] = useState<PopupEntry[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [investigatingAlertId, setInvestigatingAlertId] = useState<number | null>(null);

  const lastIdRef = useRef<number>(0);
  const seenNotifIdsRef = useRef<Set<number>>(new Set());
  const lastSoundAtRef = useRef<number>(0);
  const prefsRef = useRef<NotificationPreferences>(DEFAULT_PREFS);
  const bcRef = useRef<BroadcastChannel | null>(null);
  const previewCounterRef = useRef<number>(-1);

  prefsRef.current = preferences;

  const durationFor = useCallback((sev: SeverityLevel, prefs: NotificationPreferences): number | null => {
    if (sev === 'CRITICAL') {
      return prefs.critical_persistent ? null : Math.max(5, prefs.high_duration_sec) * 1000;
    }
    if (sev === 'HIGH') return Math.max(5, prefs.high_duration_sec) * 1000;
    if (sev === 'MEDIUM') return Math.max(3, prefs.medium_duration_sec) * 1000;
    return 5000;
  }, []);

  const shouldPopup = useCallback((notif: NotificationItem, prefs: NotificationPreferences): boolean => {
    if (notif.is_preview) return true;
    const sev = (notif.severity || 'LOW').toUpperCase() as SeverityLevel;
    if (sev === 'LOW') return false;
    if (!notif.is_live_popup_eligible) return false;
    if (notif.data_source && !['live', 'pcap'].includes(notif.data_source.toLowerCase())) return false;
    const minRank = SEV_RANK[prefs.min_popup_severity] ?? 2;
    const curRank = SEV_RANK[sev] ?? 1;
    if (curRank < minRank) return false;
    if (prefs.quiet_mode && !(sev === 'CRITICAL' && prefs.critical_override_quiet)) return false;
    return true;
  }, []);

  const maybeNotifySideEffects = useCallback((notif: NotificationItem, prefs: NotificationPreferences) => {
    if (notif.is_preview) {
      if (prefs.sound_enabled) {
        playSeverityTone(notif.severity, prefs.sound_volume);
      }
      return;
    }
    const now = Date.now();
    if (prefs.sound_enabled && notif.severity !== 'LOW' && now - lastSoundAtRef.current >= 3000) {
      lastSoundAtRef.current = now;
      playSeverityTone(notif.severity, prefs.sound_volume);
    }
    if (
      prefs.browser_notifications_enabled &&
      typeof window !== 'undefined' &&
      'Notification' in window &&
      window.Notification.permission === 'granted' &&
      document.hidden
    ) {
      try {
        new window.Notification(`[${notif.severity}] ${notif.title}`, {
          body: notif.description || `Risk ${notif.risk_score}/100 · ${notif.source_ip || ''}`,
          tag: `intrusence-alert-${notif.alert_id}`,
        });
      } catch {
        // Ignore browser notification errors
      }
    }
  }, []);

  const enqueuePopup = useCallback(
    (notif: NotificationItem) => {
      const prefs = prefsRef.current;
      if (!shouldPopup(notif, prefs)) return;

      const dur = durationFor(notif.severity, prefs);
      setPopupQueue((prev) => {
        // Group / update in-place by alert_id (except separate previews)
        const existingIdx = !notif.is_preview
          ? prev.findIndex((p) => !p.notification.is_preview && p.notification.alert_id === notif.alert_id)
          : -1;
        let next: PopupEntry[];
        if (existingIdx >= 0) {
          next = [...prev];
          next[existingIdx] = {
            notification: notif,
            remainingMs: dur,
            paused: prev[existingIdx].paused,
            enqueuedAt: Date.now(),
          };
        } else {
          next = [
            ...prev,
            {
              notification: notif,
              remainingMs: dur,
              paused: false,
              enqueuedAt: Date.now(),
            },
          ];
        }
        // Severity-prioritized queue: CRITICAL > HIGH > MEDIUM, newest first within same tier
        next.sort((a, b) => {
          const ra = SEV_RANK[a.notification.severity] ?? 1;
          const rb = SEV_RANK[b.notification.severity] ?? 1;
          if (rb !== ra) return rb - ra;
          return b.enqueuedAt - a.enqueuedAt;
        });
        // Cap backlog while NEVER silently dropping CRITICAL alerts
        const maxBacklog = 20;
        if (next.length > maxBacklog) {
          const criticals = next.filter((e) => e.notification.severity === 'CRITICAL');
          const others = next.filter((e) => e.notification.severity !== 'CRITICAL').slice(0, Math.max(0, maxBacklog - criticals.length));
          next = [...criticals, ...others];
        }
        return next;
      });
      maybeNotifySideEffects(notif, prefs);
    },
    [durationFor, maybeNotifySideEffects, shouldPopup]
  );

  const refreshNotifications = useCallback(async () => {
    if (!isAuthenticated) return;
    try {
      const res = await client.get('/notifications', { params: { limit: 60 } });
      const items: NotificationItem[] = res.data?.items || [];
      setNotifications(items);
      setUnreadCount(Number(res.data?.unread_count ?? 0));
      const latestId = Number(res.data?.latest_id ?? 0);
      if (latestId > lastIdRef.current) lastIdRef.current = latestId;
      items.forEach((n) => seenNotifIdsRef.current.add(n.id));
    } catch {
      // Non-fatal on transient offline state
    }
  }, [isAuthenticated]);

  const recoverMissed = useCallback(async () => {
    if (!isAuthenticated) return;
    const sinceId = lastIdRef.current;
    if (!sinceId) {
      await refreshNotifications();
      return;
    }
    try {
      const res = await client.get('/notifications', { params: { since_id: sinceId, limit: 50 } });
      const missed: NotificationItem[] = (res.data?.items || []).slice().reverse();
      if (res.data?.latest_id && Number(res.data.latest_id) > lastIdRef.current) {
        lastIdRef.current = Number(res.data.latest_id);
      }
      if (typeof res.data?.unread_count === 'number') {
        setUnreadCount(res.data.unread_count);
      }
      missed.forEach((n) => {
        if (seenNotifIdsRef.current.has(n.id)) return;
        seenNotifIdsRef.current.add(n.id);
        setNotifications((prev) => (prev.some((x) => x.id === n.id) ? prev : [n, ...prev].slice(0, 120)));
        if (!n.is_dismissed && n.is_live_popup_eligible) {
          enqueuePopup(n);
        }
      });
    } catch {
      // Ignore transient network errors during recovery
    }
  }, [enqueuePopup, isAuthenticated, refreshNotifications]);

  // Initial load of preferences and notification history per authenticated user
  useEffect(() => {
    if (!isAuthenticated) {
      setNotifications([]);
      setUnreadCount(0);
      setPopupQueue([]);
      lastIdRef.current = 0;
      seenNotifIdsRef.current.clear();
      return;
    }
    let active = true;
    client.get('/notifications/preferences')
      .then((res) => {
        if (active && res.data) {
          setPreferences({ ...DEFAULT_PREFS, ...res.data });
        }
      })
      .catch(() => {});
    refreshNotifications();
    return () => {
      active = false;
    };
  }, [isAuthenticated, user?.username, refreshNotifications]);

  // Cross-tab deduplication via BroadcastChannel
  useEffect(() => {
    if (typeof window === 'undefined' || typeof BroadcastChannel === 'undefined') return;
    const bc = new BroadcastChannel('intrusence_notifications_v1');
    bcRef.current = bc;
    bc.onmessage = (evt) => {
      const msg = evt.data;
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === 'READ' && typeof msg.notificationId === 'number') {
        setNotifications((prev) => prev.map((n) => (n.id === msg.notificationId ? { ...n, is_read: true } : n)));
        if (typeof msg.unreadCount === 'number') setUnreadCount(msg.unreadCount);
      } else if (msg.type === 'READ_ALL') {
        setNotifications((prev) => prev.map((n) => ({ ...n, is_read: true })));
        setUnreadCount(0);
      } else if (msg.type === 'DISMISS' && typeof msg.notificationId === 'number') {
        setPopupQueue((prev) => prev.filter((p) => p.notification.id !== msg.notificationId));
      } else if (msg.type === 'SEEN_WS' && typeof msg.notificationId === 'number') {
        seenNotifIdsRef.current.add(msg.notificationId);
      }
    };
    return () => {
      bc.close();
      bcRef.current = null;
    };
  }, []);

  // Subscribe to existing authenticated `/ws/alerts` channel WITHOUT stale replay
  useEffect(() => {
    if (!isAuthenticated) return;
    const unsub = wsHub.subscribe<any>(
      'alerts',
      (payload) => {
        if (!payload || typeof payload !== 'object') return;
        const notif: NotificationItem | undefined = payload.notification;
        if (notif && typeof notif.id === 'number') {
          if (seenNotifIdsRef.current.has(notif.id)) return;
          seenNotifIdsRef.current.add(notif.id);
          if (notif.id > lastIdRef.current) lastIdRef.current = notif.id;
          bcRef.current?.postMessage({ type: 'SEEN_WS', notificationId: notif.id });

          setNotifications((prev) => [notif, ...prev.filter((x) => x.id !== notif.id)].slice(0, 120));
          setUnreadCount((c) => c + 1);
          if (notif.event_type !== 'ALERT_STATUS_CHANGED') {
            enqueuePopup(notif);
          } else {
            // If the alert was acknowledged/resolved elsewhere, clear matching popup cleanly
            if (['ACKNOWLEDGED', 'RESOLVED', 'FALSE_POSITIVE'].includes((payload.status || '').toUpperCase())) {
              setPopupQueue((prev) => prev.filter((p) => p.notification.alert_id !== notif.alert_id));
            }
          }
          return;
        }
        // Fallback compatibility for direct alert payloads without notification envelope
        if (payload.id != null) {
          const sev = (payload.severity || 'LOW').toUpperCase() as SeverityLevel;
          const src = (payload.data_source || 'live').toLowerCase();
          const synthId = Number(payload.id) * 100000 + Number(payload.occurrence_count || 1);
          if (seenNotifIdsRef.current.has(synthId)) return;
          seenNotifIdsRef.current.add(synthId);
          const fallbackNotif: NotificationItem = {
            id: synthId,
            alert_id: Number(payload.id),
            event_id: payload.event_id ?? null,
            incident_id: payload.incident_id ?? null,
            event_type: payload.event_type || 'ALERT_CREATED',
            severity: sev,
            risk_score: Number(payload.risk_score || 0),
            title: payload.attack_type || 'Security Alert',
            description: payload.description || null,
            source_ip: payload.source_ip || null,
            destination_ip: payload.destination_ip || null,
            source_port: payload.source_port ?? null,
            destination_port: payload.destination_port ?? null,
            protocol: payload.protocol ?? null,
            data_source: src,
            occurrence_count: Number(payload.occurrence_count || 1),
            is_live_popup_eligible: ['live', 'pcap'].includes(src) && ['MEDIUM', 'HIGH', 'CRITICAL'].includes(sev),
            is_read: false,
            is_dismissed: false,
            created_at: payload.timestamp || new Date().toISOString(),
          };
          setNotifications((prev) => [fallbackNotif, ...prev].slice(0, 120));
          setUnreadCount((c) => c + 1);
          enqueuePopup(fallbackNotif);
        }
      },
      undefined,
      { skipReplay: true, onReconnect: recoverMissed }
    );
    return () => unsub();
  }, [isAuthenticated, enqueuePopup, recoverMissed]);

  // Countdown tick for auto-dismissing visible popups (paused on hover/focus)
  const maxVisible = Math.max(1, Math.min(6, preferences.max_visible_popups || 3));
  useEffect(() => {
    if (popupQueue.length === 0) return;
    const timer = window.setInterval(() => {
      setPopupQueue((prev) => {
        if (prev.length === 0) return prev;
        let changed = false;
        const next: PopupEntry[] = [];
        prev.forEach((entry, idx) => {
          // Only tick visible popups so queued items start their full timer once visible
          if (idx >= maxVisible || entry.remainingMs === null || entry.paused) {
            next.push(entry);
            return;
          }
          const rem = entry.remainingMs - 250;
          changed = true;
          if (rem > 0) {
            next.push({ ...entry, remainingMs: rem });
          }
        });
        return changed ? next : prev;
      });
    }, 250);
    return () => window.clearInterval(timer);
  }, [popupQueue.length, maxVisible]);

  const setPopupPaused = useCallback((notificationId: number, paused: boolean) => {
    setPopupQueue((prev) =>
      prev.map((e) => (e.notification.id === notificationId ? { ...e, paused } : e))
    );
  }, []);

  const markRead = useCallback(async (notificationId: number) => {
    setNotifications((prev) => prev.map((n) => (n.id === notificationId ? { ...n, is_read: true } : n)));
    if (notificationId < 0) return;
    try {
      const res = await client.post(`/notifications/${notificationId}/read`);
      const nextUnread = Number(res.data?.unread_count ?? 0);
      setUnreadCount(nextUnread);
      bcRef.current?.postMessage({ type: 'READ', notificationId, unreadCount: nextUnread });
    } catch {
      await refreshNotifications();
    }
  }, [refreshNotifications]);

  const markAllRead = useCallback(async () => {
    setNotifications((prev) => prev.map((n) => ({ ...n, is_read: true })));
    setUnreadCount(0);
    try {
      await client.post('/notifications/read-all');
      bcRef.current?.postMessage({ type: 'READ_ALL' });
    } catch {
      await refreshNotifications();
    }
  }, [refreshNotifications]);

  const dismissPopup = useCallback(async (notificationId: number) => {
    // Dismiss ONLY removes popup from screen — NEVER acknowledges, resolves, or deletes Alert
    setPopupQueue((prev) => prev.filter((p) => p.notification.id !== notificationId));
    if (notificationId < 0) return;
    bcRef.current?.postMessage({ type: 'DISMISS', notificationId });
    try {
      await client.post(`/notifications/${notificationId}/dismiss`);
      setNotifications((prev) => prev.map((n) => (n.id === notificationId ? { ...n, is_dismissed: true } : n)));
    } catch {
      // Non-fatal
    }
  }, []);

  const acknowledgeAlert = useCallback(async (alertId: number, notificationId?: number) => {
    await client.patch(`/alerts/${alertId}/status`, { status: 'ACKNOWLEDGED' });
    setPopupQueue((prev) => prev.filter((p) => p.notification.alert_id !== alertId));
    if (notificationId && notificationId > 0) {
      await markRead(notificationId);
    }
  }, [markRead]);

  const updatePreferences = useCallback(async (patch: Partial<NotificationPreferences>) => {
    const next = { ...prefsRef.current, ...patch };
    setPreferences(next);
    const res = await client.put('/notifications/preferences', patch);
    if (res.data) setPreferences({ ...DEFAULT_PREFS, ...res.data });
  }, []);

  const triggerPreview = useCallback((severity: SeverityLevel) => {
    // Purely local UI preview — NEVER hits backend API or contaminates alerts/reports
    const pid = previewCounterRef.current;
    previewCounterRef.current -= 1;
    const risk = severity === 'CRITICAL' ? 88 : severity === 'HIGH' ? 64 : severity === 'MEDIUM' ? 38 : 12;
    const preview: NotificationItem = {
      id: pid,
      alert_id: pid,
      event_type: 'PREVIEW',
      severity,
      risk_score: risk,
      title: `Sample ${severity} Alert`,
      description: 'PREVIEW — NOT A REAL ALERT. Demonstrates popup appearance, priority stacking, and timer behaviour without affecting database records or reports.',
      source_ip: '198.51.100.10',
      destination_ip: '203.0.113.20',
      source_port: 52100,
      destination_port: 443,
      protocol: 'TCP',
      data_source: 'preview',
      occurrence_count: 1,
      is_live_popup_eligible: true,
      is_read: true,
      is_dismissed: false,
      created_at: new Date().toISOString(),
      is_preview: true,
    };
    enqueuePopup(preview);
  }, [enqueuePopup]);

  const visiblePopups = popupQueue.slice(0, maxVisible);
  const queuedCount = Math.max(0, popupQueue.length - visiblePopups.length);

  return (
    <NotificationContext.Provider
      value={{
        notifications,
        unreadCount,
        visiblePopups,
        queuedCount,
        preferences,
        drawerOpen,
        setDrawerOpen,
        investigatingAlertId,
        openAlertInvestigation: (alertId) => setInvestigatingAlertId(alertId),
        closeAlertInvestigation: () => setInvestigatingAlertId(null),
        markRead,
        markAllRead,
        dismissPopup,
        acknowledgeAlert,
        setPopupPaused,
        updatePreferences,
        refreshNotifications,
        triggerPreview,
      }}
    >
      {children}
    </NotificationContext.Provider>
  );
}

export function useNotifications(): NotificationContextValue {
  const ctx = useContext(NotificationContext);
  if (!ctx) {
    throw new Error('useNotifications must be used inside NotificationProvider');
  }
  return ctx;
}
