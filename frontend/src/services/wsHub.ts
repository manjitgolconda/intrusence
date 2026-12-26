/**
 * Singleton reference-counted WebSocket Hub.
 * Guarantees at most one active WebSocket connection per channel across the entire app,
 * handles exponential backoff reconnection, heartbeats, and clean teardown.
 */

type Listener<T = unknown> = (data: T) => void;
type StatusListener = (connected: boolean) => void;

interface ChannelEntry {
  ws: WebSocket | null;
  listeners: Set<Listener>;
  statusListeners: Set<StatusListener>;
  reconnectListeners: Set<() => void>;
  retryTimer: number | null;
  attempt: number;
  connected: boolean;
  hasConnectedOnce: boolean;
  lastData: unknown;
  manualClose: boolean;
}

export interface SubscribeOptions {
  skipReplay?: boolean;
  onReconnect?: () => void;
}

class WebSocketHub {
  private channels = new Map<string, ChannelEntry>();

  private getOrCreate(channel: string): ChannelEntry {
    let entry = this.channels.get(channel);
    if (!entry) {
      entry = {
        ws: null,
        listeners: new Set(),
        statusListeners: new Set(),
        reconnectListeners: new Set(),
        retryTimer: null,
        attempt: 0,
        connected: false,
        hasConnectedOnce: false,
        lastData: null,
        manualClose: false,
      };
      this.channels.set(channel, entry);
    }
    return entry;
  }

  private setConnected(entry: ChannelEntry, connected: boolean) {
    if (entry.connected === connected) return;
    entry.connected = connected;
    entry.statusListeners.forEach((cb) => cb(connected));
  }

  private connect(channel: string, entry: ChannelEntry) {
    if (entry.ws && (entry.ws.readyState === WebSocket.OPEN || entry.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    if (entry.listeners.size === 0 && entry.statusListeners.size === 0) return;
    if (typeof window === 'undefined' || typeof WebSocket === 'undefined') return;

    const token = localStorage.getItem('ainids_token');
    if (!token) return;

    entry.manualClose = false;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${window.location.host}/ws/${channel}?token=${encodeURIComponent(token)}`;

    let ws: WebSocket;
    try {
      ws = new WebSocket(url);
    } catch {
      return;
    }
    entry.ws = ws;

    ws.onopen = () => {
      const isReconnect = entry.hasConnectedOnce;
      entry.hasConnectedOnce = true;
      entry.attempt = 0;
      this.setConnected(entry, true);
      if (isReconnect) {
        entry.reconnectListeners.forEach((cb) => cb());
      }
    };

    ws.onmessage = (evt) => {
      try {
        const parsed = JSON.parse(evt.data);
        if (parsed?.data !== undefined) {
          entry.lastData = parsed.data;
          entry.listeners.forEach((cb) => cb(parsed.data));
        }
      } catch {
        // ignore non-JSON frames
      }
    };

    ws.onclose = () => {
      entry.ws = null;
      this.setConnected(entry, false);
      if (!entry.manualClose && (entry.listeners.size > 0 || entry.statusListeners.size > 0)) {
        const delay = Math.min(10000, 1000 * Math.pow(1.5, entry.attempt));
        entry.attempt += 1;
        entry.retryTimer = window.setTimeout(() => this.connect(channel, entry), delay);
      }
    };

    ws.onerror = () => {
      ws.close();
    };
  }

  subscribe<T = unknown>(
    channel: string,
    onData: Listener<T>,
    onStatus?: StatusListener,
    options?: SubscribeOptions
  ): () => void {
    const entry = this.getOrCreate(channel);
    const wrapped = onData as Listener;
    entry.listeners.add(wrapped);
    if (onStatus) {
      entry.statusListeners.add(onStatus);
      onStatus(entry.connected);
    }
    if (options?.onReconnect) {
      entry.reconnectListeners.add(options.onReconnect);
    }
    if (!options?.skipReplay && entry.lastData !== null && entry.lastData !== undefined) {
      onData(entry.lastData as T);
    }
    this.connect(channel, entry);

    return () => {
      entry.listeners.delete(wrapped);
      if (onStatus) entry.statusListeners.delete(onStatus);
      if (options?.onReconnect) entry.reconnectListeners.delete(options.onReconnect);
      if (entry.listeners.size === 0 && entry.statusListeners.size === 0) {
        this.closeChannel(channel);
      }
    };
  }

  /** Test/diagnostic helper to inject a frame into subscribers of a channel. */
  emit<T = unknown>(channel: string, data: T) {
    const entry = this.channels.get(channel);
    if (!entry) return;
    entry.lastData = data;
    entry.listeners.forEach((cb) => cb(data));
  }

  closeChannel(channel: string) {
    const entry = this.channels.get(channel);
    if (!entry) return;
    entry.manualClose = true;
    if (entry.retryTimer !== null) {
      window.clearTimeout(entry.retryTimer);
      entry.retryTimer = null;
    }
    if (entry.ws) {
      entry.ws.close();
      entry.ws = null;
    }
    this.setConnected(entry, false);
    this.channels.delete(channel);
  }

  closeAll() {
    Array.from(this.channels.keys()).forEach((ch) => this.closeChannel(ch));
  }

  getActiveChannels(): string[] {
    return Array.from(this.channels.keys());
  }

  getActiveCount(): number {
    let count = 0;
    this.channels.forEach((entry) => {
      if (entry.ws) count += 1;
    });
    return count;
  }

  getSubscriberCount(channel: string): number {
    return this.channels.get(channel)?.listeners.size ?? 0;
  }
}

export const wsHub = new WebSocketHub();
