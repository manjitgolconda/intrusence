import { useEffect, useRef, useState } from 'react';

export function useWebSocket<T = any>(channel: string, enabled = true) {
  const [data, setData] = useState<T | null>(null);
  const [connected, setConnected] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);
  const retryRef = useRef<number | null>(null);

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    let attempt = 0;

    const connect = () => {
      const token = localStorage.getItem('ainids_token');
      if (!token || cancelled) return;

      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = `${proto}//${window.location.host}/ws/${channel}?token=${encodeURIComponent(token)}`;
      const ws = new WebSocket(url);
      wsRef.current = ws;

      ws.onopen = () => {
        attempt = 0;
        setConnected(true);
      };

      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data);
          if (parsed?.data !== undefined) {
            setData(parsed.data as T);
          }
        } catch {
          // ignore non-JSON frames
        }
      };

      ws.onclose = () => {
        setConnected(false);
        if (!cancelled) {
          const delay = Math.min(10000, 1000 * Math.pow(1.5, attempt));
          attempt += 1;
          retryRef.current = window.setTimeout(connect, delay);
        }
      };

      ws.onerror = () => {
        ws.close();
      };
    };

    connect();

    return () => {
      cancelled = true;
      if (retryRef.current !== null) clearTimeout(retryRef.current);
      if (wsRef.current) wsRef.current.close();
    };
  }, [channel, enabled]);

  return { data, connected };
}
