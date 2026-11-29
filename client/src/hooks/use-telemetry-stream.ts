import { useEffect, useRef, useState } from 'react';
import type { HostTelemetry, NodeMonitoringMetrics } from '@/types';

export interface TelemetryStreamPayload {
  host: HostTelemetry;
  node?: {
    nodeId: string;
    metrics: NodeMonitoringMetrics;
  } | null;
}

export function useTelemetryStream(
  nodeId: string | undefined,
  enabled: boolean,
  onTelemetry: (payload: TelemetryStreamPayload) => void,
): boolean {
  const [connected, setConnected] = useState(false);
  const cbRef = useRef(onTelemetry);
  cbRef.current = onTelemetry;

  useEffect(() => {
    if (!enabled || typeof EventSource === 'undefined') {
      setConnected(false);
      return;
    }

    let es: EventSource | null = null;
    let closed = false;

    const connect = () => {
      if (closed || document.visibilityState === 'hidden' || es) return;
      const qs = nodeId ? `?nodeId=${encodeURIComponent(nodeId)}` : '';
      const source = new EventSource(`/api/v1/monitoring/stream${qs}`, {
        withCredentials: true,
      });
      es = source;

      source.onopen = () => {
        if (!closed) setConnected(true);
      };

      source.addEventListener('telemetry', (evt) => {
        try {
          const parsed = JSON.parse((evt as MessageEvent<string>).data) as TelemetryStreamPayload;
          cbRef.current(parsed);
        } catch {
          // ignore malformed event
        }
      });

      source.onerror = () => {
        if (!closed) setConnected(false);
      };
    };

    const disconnect = () => {
      if (es) {
        es.close();
        es = null;
      }
      setConnected(false);
    };

    const handleVisibility = () => {
      if (document.visibilityState === 'hidden') disconnect();
      else connect();
    };

    connect();
    document.addEventListener('visibilitychange', handleVisibility);
    return () => {
      closed = true;
      document.removeEventListener('visibilitychange', handleVisibility);
      disconnect();
    };
  }, [nodeId, enabled]);

  return connected;
}
