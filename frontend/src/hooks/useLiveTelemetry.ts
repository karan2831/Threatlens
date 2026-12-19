import { useEffect, useRef } from 'react';
import { useSOCStore } from '../lib/store';
import { TelemetryWebSocketClient } from '../lib/telemetry-ws';

export function useLiveTelemetry() {
  const authToken = useSOCStore(state => state.authToken);
  const settings = useSOCStore(state => state.settings);
  const ingestLiveAlert = useSOCStore(state => state.ingestLiveAlert);
  const addTelemetryEvent = useSOCStore(state => state.addTelemetryEvent);
  const setWSStatus = useSOCStore(state => state.setWSStatus);
  const setTelemetryQueueSize = useSOCStore(state => state.setTelemetryQueueSize);

  // Sync operations from Zustand store
  const fetchAlertsFromBackend = useSOCStore(state => state.fetchAlertsFromBackend);
  const fetchIncidentsFromBackend = useSOCStore(state => state.fetchIncidentsFromBackend);
  const fetchAssetsFromBackend = useSOCStore(state => state.fetchAssetsFromBackend);
  const fetchThreatIntelFromBackend = useSOCStore(state => state.fetchThreatIntelFromBackend);

  const clientRef = useRef<TelemetryWebSocketClient | null>(null);

  // Sync baseline states once the session access token is hydrated
  useEffect(() => {
    if (!authToken) return;
    const initData = async () => {
      await fetchAlertsFromBackend();
      await fetchIncidentsFromBackend();
      await fetchAssetsFromBackend();
      await fetchThreatIntelFromBackend();
    };
    initData();
  }, [authToken, fetchAlertsFromBackend, fetchIncidentsFromBackend, fetchAssetsFromBackend, fetchThreatIntelFromBackend]);

  useEffect(() => {
    // Instantiate WebSocket Client linked directly to settings thresholds and Yara rule enables
    const client = new TelemetryWebSocketClient(settings.alertThreshold, settings.yaraRules);
    clientRef.current = client;

    // Listeners for WebSocket packets
    client.on('status', (status) => {
      setWSStatus(status);
    });

    client.on('queueSize', (size) => {
      setTelemetryQueueSize(size);
    });

    client.on('telemetry', (event) => {
      addTelemetryEvent(event);
    });

    client.on('alert', async (alert) => {
      // Ingest dynamically detected alerts to trigger reactive store cascades
      ingestLiveAlert({
        title: alert.title,
        severity: alert.severity,
        host: alert.host,
        ip: alert.ip,
        cve: alert.cve || 'N/A',
        mitre: alert.mitre
      });

      // Synchronize database records state locally on the frontend
      await fetchAlertsFromBackend();
      await fetchIncidentsFromBackend();
      await fetchAssetsFromBackend();
      await fetchThreatIntelFromBackend();
    });

    // Establish dynamic connection
    client.connect();

    return () => {
      client.disconnect();
    };
  }, [
    settings.alertThreshold, 
    settings.yaraRules, 
    ingestLiveAlert, 
    addTelemetryEvent, 
    setWSStatus, 
    setTelemetryQueueSize,
    fetchAlertsFromBackend,
    fetchIncidentsFromBackend,
    fetchAssetsFromBackend,
    fetchThreatIntelFromBackend
  ]);
}
