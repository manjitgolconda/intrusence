import { useEffect, useState } from 'react';
import { wsHub } from '../services/wsHub';

/**
 * Subscribe to a backend WebSocket channel via the singleton reference-counted wsHub.
 * Multiple components subscribing to the same channel share a single socket connection.
 */
export function useWebSocket<T = any>(channel: string, enabled = true) {
  const [data, setData] = useState<T | null>(null);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    if (!enabled) {
      setConnected(false);
      return;
    }
    const unsubscribe = wsHub.subscribe<T>(
      channel,
      (payload) => setData(payload),
      (isConnected) => setConnected(isConnected)
    );
    return () => {
      unsubscribe();
    };
  }, [channel, enabled]);

  return { data, connected };
}
