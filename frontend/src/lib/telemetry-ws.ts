import { TelemetryEvent } from '@/types/soc';
import { processTelemetryEvent } from '@/lib/detection-engine';
import { getWsBaseUrl } from '@/lib/api-config';

export type WSStatus = 'CONNECTING' | 'OPEN' | 'CLOSED' | 'RECONNECTING';

export interface WSEventMap {
  status: (status: WSStatus) => void;
  telemetry: (event: TelemetryEvent) => void;
  alert: (alert: any) => void;
  queueSize: (size: number) => void;
}

export class TelemetryWebSocketClient {
  private url = `${getWsBaseUrl()}/ws/telemetry`;
  private socket: WebSocket | null = null;
  private status: WSStatus = 'CLOSED';
  private listeners: Partial<WSEventMap> = {};
  private eventQueue: TelemetryEvent[] = [];
  private isProcessing = false;
  private reconnectTimeout: NodeJS.Timeout | null = null;
  private retryCount = 0;
  private maxRetries = 12;

  constructor(private alertThreshold: number, private yaraRules: any[]) {
    this.status = 'CLOSED';
  }

  public on<K extends keyof WSEventMap>(event: K, callback: WSEventMap[K]) {
    this.listeners[event] = callback as any;
  }

  private trigger<K extends keyof WSEventMap>(event: K, ...args: Parameters<WSEventMap[K]>) {
    const callback = this.listeners[event];
    if (callback) {
      (callback as any)(...args);
    }
  }

  public connect() {
    if (this.status === 'OPEN' || this.status === 'CONNECTING') return;

    this.setStatus('CONNECTING');

    try {
      this.socket = new WebSocket(this.url);

      this.socket.onopen = () => {
        this.setStatus('OPEN');
        this.retryCount = 0;
        if (this.reconnectTimeout) {
          clearTimeout(this.reconnectTimeout);
          this.reconnectTimeout = null;
        }
      };

      this.socket.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data);
          
          if (payload.type === 'RAW_TELEMETRY') {
            const rawEvent = payload.event;
            // Map Python backend fields to fully enriched frontend TelemetryEvent structures
            const telemetryEvent: TelemetryEvent = this.mapRawEventToTelemetry(rawEvent);
            this.enqueue(telemetryEvent);
          } else if (payload.type === 'CORRELATED_ALERT') {
            const alert = payload.alert;
            // Broadcast correlated alert to store to trigger reactive alarms
            this.trigger('alert', {
              id: alert.id,
              title: alert.title,
              severity: alert.severity,
              host: alert.host,
              ip: alert.ip,
              cve: alert.cve || 'N/A',
              mitre: alert.mitre
            });
          }
        } catch (e) {
          console.error('Failed to parse incoming Python WS event payload:', e);
        }
      };

      this.socket.onerror = (err) => {
        console.warn('WebSocket connection error encountered:', err);
      };

      this.socket.onclose = () => {
        this.socket = null;
        if (this.status !== 'CLOSED') {
          this.handleReconnect();
        }
      };
    } catch (e) {
      console.error('Failed to instantiate WebSocket connection:', e);
      this.handleReconnect();
    }
  }

  private mapRawEventToTelemetry(raw: any): TelemetryEvent {
    const type = raw.event_type;
    const host = raw.hostname;
    const user = raw.username || 'unknown';
    
    let source: TelemetryEvent['source'] = 'endpoint';
    let category = 'SECURITY_AUDIT';
    let message = `Security telemetry log trace recorded for service on host ${host}`;
    const details: TelemetryEvent['details'] = {
      username: user,
      destinationIp: raw.destination_ip || undefined,
      source_ip: raw.source_ip
    } as any;

    if (type === 'failed_login') {
      source = 'auth';
      category = 'USER_AUTHENTICATION';
      message = `Failed SSH login attempt detected on target host ${host} for credential principal: ${user}`;
      details.authStatus = 'FAILURE';
      details.protocol = 'SSH';
    } else if (type === 'brute_force_attempt') {
      source = 'auth';
      category = 'USER_AUTHENTICATION';
      message = `AuthSpray brute force sequence triggered on ${host}. Multiple failures from IP: ${raw.source_ip}`;
      details.authStatus = 'FAILURE';
      details.protocol = 'RDP';
    } else if (type === 'privilege_escalation') {
      source = 'syslog';
      category = 'DIRECTORY_SERVICE';
      message = `Shadow admin privilege elevation added to domain admins for user: ${user}`;
      details.mitreTechnique = 'T1098 - Account Manipulation';
    } else if (type === 'port_scan') {
      source = 'network';
      category = 'CONNECTION_OUTBOUND';
      message = `Horizontal network probe sweeping multiple ports on segment from scanner ${raw.source_ip}`;
      details.destinationPort = 4444; // Triggers multi-port rule scanning
      details.protocol = 'TCP';
    } else if (type === 'suspicious_process_execution') {
      source = 'endpoint';
      category = 'PROCESS_EXECUTION';
      message = `EDR Alert: execution of obfuscated command script by account ${user} on node ${host}`;
      details.processName = 'powershell.exe';
      details.commandLine = 'powershell.exe -enc bypass -w hidden mimikatz.exe lsass dump comsvcs.dll';
      details.parentProcessName = 'cmd.exe';
    } else if (type === 'ransomware_indicator') {
      source = 'file';
      category = 'CREATE';
      message = `Mass rapid encryption file write detected: volume ${host}/shares/finance.lockbit`;
      details.filePaths = [`/shares/finance/ledger.xlsx.lockbit`];
    } else if (type === 'unusual_outbound_traffic') {
      source = 'network';
      category = 'CONNECTION_OUTBOUND';
      message = `Data egress alarm: high volume connection initiated from ${host} to external endpoint ${raw.destination_ip}`;
      details.destinationIp = raw.destination_ip;
      details.destinationPort = '185.190.140.22' === raw.destination_ip ? 443 : 44544; // cobalt CS port or similar
      details.bytesTransferred = 8740120;
    } else if (type === 'lateral_movement_attempt') {
      source = 'endpoint';
      category = 'PROCESS_EXECUTION';
      message = `Suspicious RPC lateral propagation target ${raw.destination_ip} initiated from agent ${host}`;
      details.destinationIp = raw.destination_ip;
      details.commandLine = `psexec.exe \\\\${raw.destination_ip} cmd.exe`;
    }

    return {
      id: raw.id,
      timestamp: raw.timestamp,
      source,
      hostname: host,
      ipAddress: raw.source_ip,
      category,
      severity: raw.severity,
      message,
      details
    };
  }

  public disconnect() {
    this.setStatus('CLOSED');
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
    if (this.reconnectTimeout) {
      clearTimeout(this.reconnectTimeout);
      this.reconnectTimeout = null;
    }
    this.eventQueue = [];
    this.trigger('queueSize', 0);
  }

  private setStatus(newStatus: WSStatus) {
    this.status = newStatus;
    this.trigger('status', newStatus);
  }

  private enqueue(event: TelemetryEvent) {
    this.eventQueue.push(event);
    this.trigger('queueSize', this.eventQueue.length);

    if (!this.isProcessing) {
      this.processQueue();
    }
  }

  private async processQueue() {
    this.isProcessing = true;

    while (this.eventQueue.length > 0) {
      const event = this.eventQueue.shift();
      this.trigger('queueSize', this.eventQueue.length);

      if (event) {
        // Stream telemetry event to state listeners
        this.trigger('telemetry', event);

        // Feed event to active sliding-correlation engine (optional frontend fallback)
        const result = processTelemetryEvent(event, this.alertThreshold, this.yaraRules);
        if (result.triggeredAlert) {
          // Broadcast local fallback correlated alert reactive callback if needed
          // (Frontend uses backend-driven alerts as primary source now)
        }
      }

      // Small delay simulating packet transport lag in SIEM broker
      await new Promise((resolve) => setTimeout(resolve, 800));
    }

    this.isProcessing = false;
  }

  private handleReconnect() {
    if (this.retryCount >= this.maxRetries) {
      console.error('WebSocket maximum reconnect attempts reached.');
      this.setStatus('CLOSED');
      return;
    }

    this.setStatus('RECONNECTING');
    this.retryCount++;

    const delay = Math.min(10000, 1000 * Math.pow(2, this.retryCount));

    this.reconnectTimeout = setTimeout(() => {
      this.connect();
    }, delay);
  }
}
