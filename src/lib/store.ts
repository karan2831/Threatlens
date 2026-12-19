import { create } from 'zustand';
import { TelemetryEvent } from '@/types/soc';
import { signOut } from 'next-auth/react';
import { getApiBaseUrl } from '@/lib/api-config';

export interface User {
  name: string;
  role: string;
  avatar: string;
}

export interface SystemStatus {
  logCollectors: 'healthy' | 'warning' | 'critical';
  threatFeeds: 'healthy' | 'warning' | 'critical';
  cloudAgents: 'healthy' | 'warning' | 'critical';
  netflowSensors: 'healthy' | 'warning' | 'critical';
  edrHooking: 'healthy' | 'warning' | 'critical';
  siemArchive: 'healthy' | 'warning' | 'critical';
}

export interface YaraRule {
  id: string;
  name: string;
  enabled: boolean;
  category: string;
  author: string;
}

export interface Settings {
  alertThreshold: number;
  autoEscalate: boolean;
  mlDetectionRules: boolean;
  correlationEngine: boolean;
  packetCapture: boolean;
  yaraRules: YaraRule[];
}

export interface Notification {
  id: string;
  text: string;
  type: 'error' | 'warning' | 'info';
  time: string;
  unread: boolean;
}

export interface RelatedAlert {
  id: string;
  name: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  source: string;
}

export interface ActivityLog {
  user: string;
  action: string;
  time: string;
}

export interface Incident {
  id: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: 'New' | 'In Review' | 'Pending' | 'Resolved' | 'Escalated';
  assignee: string;
  targetIp: string;
  targetAsset: string;
  attackerIp: string;
  detectedAt: string;
  riskScore: number;
  mitreMapping: string[];
  aiExplanation: string;
  timeline: { time: string; icon: string; text: string }[];
  relatedAlerts: RelatedAlert[];
  activityLog: ActivityLog[];
}

export interface Asset {
  name: string;
  type: string;
  os: string;
  ip: string;
  criticality: 'MISSION_CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  owner: string;
  status: 'Online' | 'Offline' | 'Isolated';
  alerts: number;
}

export interface IOC {
  type: 'IPv4' | 'SHA-256' | 'Domain';
  value: string;
  threatType: string;
  confidence: string;
  source: string;
  status: 'Active' | 'Monitored' | 'Investigating';
}

export interface Actor {
  name: string;
  country: string;
  targeting: string;
  technique: string;
  active: boolean;
}

export interface AttackVector {
  source: string;
  target: string;
  value: number;
  type: string;
}

export interface ThreatIntel {
  iocs: IOC[];
  actors: Actor[];
  attackVectors: AttackVector[];
}

export interface Report {
  id: string;
  title: string;
  type: string;
  period: string;
  generatedAt: string;
  format: 'PDF' | 'Excel';
  status: 'Completed' | 'Pending';
}

export interface SOCState {
  // Authentication-ready placeholders
  isAuthenticated: boolean;
  currentUser: User;
  userRole: 'L1' | 'L2' | 'L3' | 'Admin' | 'SOC Analyst' | 'Team Lead';
  authToken: string | null;

  // System Telemetry Metrics
  wsConnected: boolean;
  wsStatus: 'CONNECTING' | 'OPEN' | 'CLOSED' | 'RECONNECTING';
  telemetryQueueSize: number;
  recentTelemetryEvents: TelemetryEvent[];
  riskScore: number;
  systemStatus: SystemStatus;

  // Real-Time Notification Stream
  notifications: Notification[];

  // Incident, Asset, Intel repositories
  alerts: any[];
  incidents: Incident[];
  assets: Asset[];
  threatIntel: ThreatIntel;
  cves: any[];
  investigations: any[];
  activeInvestigationId: string | null;
  investigationGraph: { nodes: any[]; relationships: any[] } | null;
  investigationTimeline: any[];
  investigationEvidence: any[];
  reports: Report[];
  settings: Settings;

  // Actions / Workflows
  login: (user: User, role: 'L1' | 'L2' | 'L3' | 'Admin' | 'SOC Analyst' | 'Team Lead', token?: string | null) => void;
  logout: () => void;
  setAuthToken: (token: string | null, role: string | null, username: string | null) => void;
  toggleWS: () => void;
  setWSStatus: (status: 'CONNECTING' | 'OPEN' | 'CLOSED' | 'RECONNECTING') => void;
  setTelemetryQueueSize: (size: number) => void;
  addTelemetryEvent: (event: TelemetryEvent) => void;
  addNotification: (notification: Omit<Notification, 'id' | 'unread'>) => void;
  assignIncident: (incidentId: string, analystName: string) => void;
  escalateIncident: (incidentId: string, authorName: string) => void;
  resolveIncident: (incidentId: string, comment?: string) => void;
  addIncidentComment: (incidentId: string, commentText: string) => void;
  updateSettings: (newSettings: Partial<Settings>) => void;
  generateReport: (title: string, type: string, period: string) => void;
  toggleYaraRule: (id: string) => void;
  isolateAsset: (assetName: string) => void;
  reconnectAsset: (assetName: string) => void;
  blockThreatIp: (ipAddress: string) => void;
  ingestLiveAlert: (chosen: { title: string; severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'; host: string; ip: string; cve: string; mitre: string }) => void;
  clearNotifications: () => void;
  fetchAlertsFromBackend: () => Promise<void>;
  fetchIncidentsFromBackend: () => Promise<void>;
  fetchAssetsFromBackend: () => Promise<void>;
  fetchThreatIntelFromBackend: () => Promise<void>;
  fetchInvestigationsFromBackend: () => Promise<void>;
  fetchInvestigationDetails: (id: string) => Promise<void>;
  setActiveInvestigationId: (id: string | null) => void;
  actionHistory: any[];
  fetchActionHistory: () => Promise<void>;
  triggerSOARAction: (endpoint: string, payload: any) => Promise<boolean>;
  connectors: any[];
  fetchConnectorsFromBackend: () => Promise<void>;
  toggleConnector: (id: string, enable: boolean) => Promise<boolean>;
  simulationHistory: any[];
  fetchSimulationHistory: () => Promise<void>;
  runSimulation: (scenario: string) => Promise<boolean>;
  systemPerformance: any;
  fetchSystemPerformance: () => Promise<void>;
  apiErrors: Record<string, string | null>;
}

export const useSOCStore = create<SOCState>((set, get) => ({
  isAuthenticated: false,
  currentUser: {
    name: 'Guest User',
    role: 'Deauthorized',
    avatar: ''
  },
  userRole: 'SOC Analyst',
  authToken: null,
  wsConnected: true,
  wsStatus: 'OPEN',
  telemetryQueueSize: 0,
  recentTelemetryEvents: [],
  riskScore: 68,

  systemStatus: {
    logCollectors: 'healthy',
    threatFeeds: 'healthy',
    cloudAgents: 'healthy',
    netflowSensors: 'healthy',
    edrHooking: 'healthy',
    siemArchive: 'warning'
  },

  cves: [],
  investigations: [],
  activeInvestigationId: null,
  investigationGraph: null,
  investigationTimeline: [],
  investigationEvidence: [],
  actionHistory: [],
  connectors: [],
  simulationHistory: [],
  systemPerformance: null,
  apiErrors: {},

  settings: {
    alertThreshold: 75,
    autoEscalate: true,
    mlDetectionRules: true,
    correlationEngine: true,
    packetCapture: false,
    yaraRules: [
      { id: 'YARA-001', name: 'CobaltStrike_Beacon_Pattern', enabled: true, category: 'APT', author: 'SOC_Core' },
      { id: 'YARA-002', name: 'Log4Shell_Exploit_Attempt', enabled: true, category: 'Exploit', author: 'AlienVault' },
      { id: 'YARA-003', name: 'Mimikatz_Lsass_Dump', enabled: true, category: 'CredentialAccess', author: 'Microsoft_Sec' }
    ]
  },

  notifications: [],
  alerts: [],
  incidents: [],

  assets: [],

  threatIntel: {
    iocs: [],
    actors: [],
    attackVectors: []
  },

  reports: [],

  // Actions
  login: (user, role, token = null) => set({ isAuthenticated: true, currentUser: user, userRole: role, authToken: token }),
  logout: () => set({ isAuthenticated: false, authToken: null, currentUser: { name: 'Guest User', role: 'Deauthorized', avatar: '' } }),
  setAuthToken: (token, role, username) => {
    if (!token) {
      set({ authToken: null, isAuthenticated: false, userRole: 'SOC Analyst' });
      return;
    }
    set({
      authToken: token,
      isAuthenticated: true,
      userRole: role as any,
      currentUser: {
        name: username || 'A. Petrov',
        role: role || 'SOC Analyst',
        avatar: 'https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&w=100&q=80'
      }
    });
  },
  toggleWS: () => set(state => {
    const nextConnected = !state.wsConnected;
    return {
      wsConnected: nextConnected,
      wsStatus: nextConnected ? 'OPEN' : 'CLOSED'
    };
  }),

  assignIncident: async (incidentId, analystName) => {
    set(state => {
      const updatedIncidents = state.incidents.map(inc => {
        if (inc.id === incidentId) {
          return {
            ...inc,
            assignee: analystName,
            status: 'In Review' as const,
            activityLog: [
              {
                user: state.currentUser.name,
                action: `Assigned incident ${incidentId} to ${analystName}`,
                time: new Date().toISOString().replace('T', ' ').substring(0, 19)
              },
              ...inc.activityLog
            ]
          };
        }
        return inc;
      });
      return { incidents: updatedIncidents };
    });

    try {
      const inc = get().incidents.find(i => i.id === incidentId);
      const associatedAlertId = inc?.relatedAlerts?.[0]?.id;
      const token = get().authToken;
      const headers: any = { 'Content-Type': 'application/json' };
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }

      if (associatedAlertId) {
        await fetch(`${getApiBaseUrl()}/alerts/${associatedAlertId}/assign`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ analyst_name: analystName })
        });
      } else {
        await fetch(`${getApiBaseUrl()}/incidents/${incidentId}/status`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ status: 'In Review' })
        });
      }
      get().fetchIncidentsFromBackend();
      get().fetchAlertsFromBackend();
    } catch (e) {
      console.error('Failed to assign incident on backend:', e);
    }
  },

  escalateIncident: (incidentId, authorName) => set(state => {
    const updatedIncidents = state.incidents.map(inc => {
      if (inc.id === incidentId) {
        return {
          ...inc,
          status: 'Escalated' as const,
          severity: 'CRITICAL' as const,
          riskScore: Math.min(100, inc.riskScore + 10),
          activityLog: [
            {
              user: authorName,
              action: `Escalated incident to Level 3 Tier and increased risk severity.`,
              time: new Date().toISOString().replace('T', ' ').substring(0, 19)
            },
            ...inc.activityLog
          ]
        };
      }
      return inc;
    });

    const newNotification: Notification = {
      id: 'n_esc_' + Date.now(),
      text: `Incident ${incidentId} has been formally ESCALATED by ${authorName}`,
      type: 'error',
      time: 'Just now',
      unread: true
    };

    return {
      incidents: updatedIncidents,
      notifications: [newNotification, ...state.notifications]
    };
  }),

  resolveIncident: async (incidentId, comment = 'Mitigated via local policy enforcement.') => {
    set(state => {
      const updatedIncidents = state.incidents.map(inc => {
        if (inc.id === incidentId) {
          return {
            ...inc,
            status: 'Resolved' as const,
            activityLog: [
              {
                user: state.currentUser.name,
                action: `Resolved Incident. Mitigation details: ${comment}`,
                time: new Date().toISOString().replace('T', ' ').substring(0, 19)
              },
              ...inc.activityLog
            ]
          };
        }
        return inc;
      });
      return { incidents: updatedIncidents };
    });

    try {
      const inc = get().incidents.find(i => i.id === incidentId);
      const associatedAlertId = inc?.relatedAlerts?.[0]?.id;
      const token = get().authToken;
      const headers: any = { 'Content-Type': 'application/json' };
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }

      if (associatedAlertId) {
        await fetch(`${getApiBaseUrl()}/alerts/${associatedAlertId}/resolve`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ resolution_details: comment })
        });
      } else {
        await fetch(`${getApiBaseUrl()}/incidents/${incidentId}/status`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ status: 'Resolved' })
        });
      }
      get().fetchIncidentsFromBackend();
      get().fetchAlertsFromBackend();
    } catch (e) {
      console.error('Failed to resolve incident on backend:', e);
    }
  },

  addIncidentComment: (incidentId, commentText) => set(state => {
    if (!commentText.trim()) return {};
    const updatedIncidents = state.incidents.map(inc => {
      if (inc.id === incidentId) {
        return {
          ...inc,
          activityLog: [
            {
              user: state.currentUser.name,
              action: `Comment added: "${commentText}"`,
              time: new Date().toISOString().replace('T', ' ').substring(0, 19)
            },
            ...inc.activityLog
          ]
        };
      }
      return inc;
    });
    return { incidents: updatedIncidents };
  }),

  updateSettings: (newSettings) => set(state => {
    const updatedSettings = { ...state.settings, ...newSettings };
    let score = state.riskScore;
    if (newSettings.alertThreshold) {
      score = Math.round((newSettings.alertThreshold / 100) * 90);
    }
    return { settings: updatedSettings, riskScore: score };
  }),

  generateReport: (title, type, period) => set(state => {
    const newReport: Report = {
      id: `REP-${Math.floor(Math.random() * 900) + 200}`,
      title,
      type,
      period,
      generatedAt: new Date().toISOString().replace('T', ' ').substring(0, 19),
      format: 'PDF',
      status: 'Completed'
    };

    const newNotification: Notification = {
      id: 'n_rep_' + Date.now(),
      text: `Report "${title}" successfully compiled and ready.`,
      type: 'info',
      time: 'Just now',
      unread: true
    };

    return {
      reports: [newReport, ...state.reports],
      notifications: [newNotification, ...state.notifications]
    };
  }),

  toggleYaraRule: (id) => set(state => {
    const updatedRules = state.settings.yaraRules.map(rule => {
      if (rule.id === id) {
        return { ...rule, enabled: !rule.enabled };
      }
      return rule;
    });
    return {
      settings: { ...state.settings, yaraRules: updatedRules }
    };
  }),

  isolateAsset: (assetName) => set(state => {
    const updatedAssets = state.assets.map(ast => {
      if (ast.name === assetName) {
        return { ...ast, status: 'Isolated' as const };
      }
      return ast;
    });

    // Log active isolation action inside related incidents
    const updatedIncidents = state.incidents.map(inc => {
      if (inc.targetAsset.includes(assetName)) {
        return {
          ...inc,
          activityLog: [
            {
              user: 'System (Orchestrator)',
              action: `EDR network isolation agent executed successfully on target ${assetName}.`,
              time: new Date().toISOString().replace('T', ' ').substring(0, 19)
            },
            ...inc.activityLog
          ]
        };
      }
      return inc;
    });

    const notif: Notification = {
      id: 'n_iso_' + Date.now(),
      text: `EDR ORCHESTRATION: Asset ${assetName} has been isolated from the network structure.`,
      type: 'warning',
      time: 'Just now',
      unread: true
    };

    return {
      assets: updatedAssets,
      incidents: updatedIncidents,
      notifications: [notif, ...state.notifications]
    };
  }),

  reconnectAsset: (assetName) => set(state => {
    const updatedAssets = state.assets.map(ast => {
      if (ast.name === assetName) {
        return { ...ast, status: 'Online' as const };
      }
      return ast;
    });

    const updatedIncidents = state.incidents.map(inc => {
      if (inc.targetAsset.includes(assetName)) {
        return {
          ...inc,
          activityLog: [
            {
              user: 'System (Orchestrator)',
              action: `EDR network reconnect agent executed successfully on target ${assetName}.`,
              time: new Date().toISOString().replace('T', ' ').substring(0, 19)
            },
            ...inc.activityLog
          ]
        };
      }
      return inc;
    });

    const notif: Notification = {
      id: 'n_rec_' + Date.now(),
      text: `EDR ORCHESTRATION: Asset ${assetName} network interfaces re-enabled.`,
      type: 'info',
      time: 'Just now',
      unread: true
    };

    return {
      assets: updatedAssets,
      incidents: updatedIncidents,
      notifications: [notif, ...state.notifications]
    };
  }),

  blockThreatIp: (ipAddress) => set(state => {
    // Add block action inside all corresponding incidents activityLogs
    const updatedIncidents = state.incidents.map(inc => {
      if (inc.attackerIp === ipAddress) {
        return {
          ...inc,
          activityLog: [
            {
              user: 'System (Firewall)',
              action: `Border router blocked outbound TCP traffic to hostile host ${ipAddress} successfully.`,
              time: new Date().toISOString().replace('T', ' ').substring(0, 19)
            },
            ...inc.activityLog
          ]
        };
      }
      return inc;
    });

    // Update IOC status to "Investigating" / "Monitored"
    const updatedIOCs = state.threatIntel.iocs.map(ioc => {
      if (ioc.value === ipAddress) {
        return { ...ioc, status: 'Active' as const, threatType: `${ioc.threatType} (BLOCKED)` };
      }
      return ioc;
    });

    const notif: Notification = {
      id: 'n_blk_' + Date.now(),
      text: `EDGE ROUTER: Blacklist applied on IP Address ${ipAddress}. Outbound WAN egress dropped.`,
      type: 'error',
      time: 'Just now',
      unread: true
    };

    return {
      incidents: updatedIncidents,
      threatIntel: { ...state.threatIntel, iocs: updatedIOCs },
      notifications: [notif, ...state.notifications]
    };
  }),

  ingestLiveAlert: (chosen) => set(state => {
    const newNotification: Notification = {
      id: `n_dyn_${Date.now()}`,
      text: `Telemetry Alarm: ${chosen.title} detected on ${chosen.host}`,
      type: chosen.severity === 'CRITICAL' || chosen.severity === 'HIGH' ? 'error' : 'warning',
      time: 'Just now',
      unread: true
    };

    return {
      notifications: [newNotification, ...state.notifications]
    };
  }),

  setWSStatus: (status) => set(state => ({
    wsStatus: status,
    wsConnected: status === 'OPEN'
  })),

  setTelemetryQueueSize: (size) => set({ telemetryQueueSize: size }),

  addTelemetryEvent: (event) => set(state => {
    const updated = [event, ...state.recentTelemetryEvents].slice(0, 25);
    return { recentTelemetryEvents: updated };
  }),

  addNotification: (notification) => set(state => {
    const newNotif: Notification = {
      id: 'n_' + Date.now() + Math.floor(Math.random() * 100),
      unread: true,
      ...notification
    };
    return { notifications: [newNotif, ...state.notifications] };
  }),

  clearNotifications: () => set({ notifications: [] }),

  fetchAlertsFromBackend: async () => {
    try {
      const token = get().authToken;
      if (!token) {
        // No token yet — silently bail; middleware handles redirect to /login
        return;
      }
      const headers: any = {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json'
      };

      const res = await fetch(`${getApiBaseUrl()}/alerts`, { headers });

      console.log(`[API Diagnostic] GET /alerts | Auth present: ${!!token} | Token length: ${token ? token.length : 0} | Status: ${res.status}`);

      if (!res.ok) {
        const text = await res.text();
        console.error(`[API ERROR] Endpoint: GET /alerts | Status: ${res.status} | Body: ${text}`);
        let message = 'Backend unavailable';
        if (res.status === 401) {
          message = 'Unauthorized';
          get().logout();
          if (typeof window !== 'undefined') {
            console.log("redirect reason", "Backend API returned 401 Unauthorized during alerts fetch");
            signOut({ callbackUrl: '/login' });
          }
        }
        if (res.status === 403) message = 'Insufficient permissions';
        set(state => ({ apiErrors: { ...state.apiErrors, alerts: message } }));
        return;
      }

      set(state => ({ apiErrors: { ...state.apiErrors, alerts: null } }));
      const data = await res.json();
      const mapped = data.map((dbAlert: any) => ({
        id: dbAlert.id,
        timestamp: dbAlert.created_at,
        title: dbAlert.title,
        severity: dbAlert.severity,
        status: dbAlert.status === 'Review' ? 'Review' : dbAlert.status === 'Resolved' ? 'Resolved' : dbAlert.status === 'Escalated' ? 'Escalated' : 'New',
        host: dbAlert.hostname,
        ip: dbAlert.source_ip,
        source: 'SIEM-Correlation-Engine',
        mitre: dbAlert.mitre_technique || 'N/A',
        description: `Correlated EDR alert on host: ${dbAlert.hostname}. MITRE technique: ${dbAlert.mitre_technique || 'N/A'}.`,
        correlatedEventIds: []
      }));
      set({ alerts: mapped });
    } catch (e: any) {
      console.error(`[API ERROR] Endpoint: GET /alerts | Network Exception:`, e.message);
      set(state => ({ apiErrors: { ...state.apiErrors, alerts: 'Backend unavailable' } }));
    }
  },

  fetchIncidentsFromBackend: async () => {
    try {
      const token = get().authToken;
      if (!token) {
        return;
      }
      const headers: any = {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json'
      };

      const res = await fetch(`${getApiBaseUrl()}/incidents`, { headers });

      console.log(`[API Diagnostic] GET /incidents | Auth present: ${!!token} | Token length: ${token ? token.length : 0} | Status: ${res.status}`);

      if (!res.ok) {
        const text = await res.text();
        console.error(`[API ERROR] Endpoint: GET /incidents | Status: ${res.status} | Body: ${text}`);
        let message = 'Backend unavailable';
        if (res.status === 401) {
          message = 'Unauthorized';
          get().logout();
          if (typeof window !== 'undefined') {
            console.log("redirect reason", "Backend API returned 401 Unauthorized during incidents fetch");
            signOut({ callbackUrl: '/login' });
          }
        }
        if (res.status === 403) message = 'Insufficient permissions';
        set(state => ({ apiErrors: { ...state.apiErrors, incidents: message } }));
        return;
      }

      set(state => ({ apiErrors: { ...state.apiErrors, incidents: null } }));
      const data = await res.json();

      // Attempt to link incident to its first mapped alert to extract IPs
      const currentAlerts = get().alerts || [];

      const mapped = data.map((dbInc: any) => {
        const priority = dbInc.priority;

        let targetIp = 'Unknown IP';
        let targetAsset = 'Unknown Asset';
        let attackerIp = 'Unknown Source';

        // Find the first alert associated with this incident
        if (dbInc.alert_ids && dbInc.alert_ids.length > 0) {
          const firstAlertId = dbInc.alert_ids[0];
          const matchedAlert = currentAlerts.find((a: any) => a.id === firstAlertId);
          if (matchedAlert) {
            targetIp = matchedAlert.ip || targetIp;
            targetAsset = matchedAlert.host || targetAsset;
            attackerIp = 'External (Correlated)'; // or another logic based on alert type
          }
        }

        return {
          id: dbInc.id,
          title: `Correlated Alert Incident Class: ${priority}`,
          severity: priority,
          status: dbInc.status,
          assignee: dbInc.owner,
          targetIp,
          targetAsset,
          attackerIp,
          detectedAt: dbInc.created_at,
          riskScore: priority === 'CRITICAL' ? 95 : priority === 'HIGH' ? 82 : priority === 'MEDIUM' ? 64 : 35,
          mitreMapping: [],
          aiExplanation: `Incident automatically scoped by backend database correlation. Contains alerts: ${dbInc.alert_ids ? dbInc.alert_ids.join(', ') : 'N/A'}.`,
          timeline: dbInc.timeline || [],
          relatedAlerts: (dbInc.alert_ids || []).map((aid: string) => {
            const matched = currentAlerts.find((a: any) => a.id === aid);
            return {
              id: aid,
              name: matched ? matched.title : 'Correlated SIEM Sub-Alert',
              severity: matched ? matched.severity : priority,
              source: matched ? matched.source : 'SIEM-Correlator'
            };
          }),
          activityLog: (dbInc.timeline || []).map((tl: any) => ({
            user: 'System (Database)',
            action: tl.text,
            time: tl.time
          }))
        };
      });
      set({ incidents: mapped });
    } catch (e: any) {
      console.error(`[API ERROR] Endpoint: GET /incidents | Network Exception:`, e.message);
      set(state => ({ apiErrors: { ...state.apiErrors, incidents: 'Backend unavailable' } }));
    }
  },

  fetchAssetsFromBackend: async () => {
    try {
      const token = get().authToken;
      if (!token) {
        return;
      }
      const headers: any = {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json'
      };

      const res = await fetch(`${getApiBaseUrl()}/assets`, { headers });

      console.log(`[API Diagnostic] GET /assets | Auth present: ${!!token} | Token length: ${token ? token.length : 0} | Status: ${res.status}`);

      if (!res.ok) {
        const text = await res.text();
        console.error(`[API ERROR] Endpoint: GET /assets | Status: ${res.status} | Body: ${text}`);
        let message = 'Backend unavailable';
        if (res.status === 401) {
          message = 'Unauthorized';
          get().logout();
          if (typeof window !== 'undefined') {
            console.log("redirect reason", "Backend API returned 401 Unauthorized during assets fetch");
            signOut({ callbackUrl: '/login' });
          }
        }
        if (res.status === 403) message = 'Insufficient permissions';
        set(state => ({ apiErrors: { ...state.apiErrors, assets: message } }));
        return;
      }

      set(state => ({ apiErrors: { ...state.apiErrors, assets: null } }));
      const data = await res.json();
      const mapped = data.map((dbAsset: any) => ({
        name: dbAsset.hostname,
        type: dbAsset.hostname.includes('SRV') ? 'Server Node' : dbAsset.hostname.includes('FW') ? 'Edge Gateway' : 'User Host',
        os: dbAsset.os,
        ip: dbAsset.hostname === 'FINANCE-SRV-01' ? '10.0.12.15' : dbAsset.hostname === 'HR-LAPTOP-17' ? '192.168.10.45' : dbAsset.hostname === 'DB-NODE-02' ? '10.0.4.88' : dbAsset.hostname === 'DC-PROD-01' ? '172.16.1.10' : '10.0.12.15',
        criticality: dbAsset.hostname.includes('SRV') || dbAsset.hostname.includes('DC') ? 'MISSION_CRITICAL' : 'HIGH',
        owner: dbAsset.owner,
        status: dbAsset.status,
        alerts: dbAsset.risk_score > 75 ? 3 : dbAsset.risk_score > 40 ? 1 : 0
      }));
      set({ assets: mapped });
    } catch (e: any) {
      console.error(`[API ERROR] Endpoint: GET /assets | Network Exception:`, e.message);
      set(state => ({ apiErrors: { ...state.apiErrors, assets: 'Backend unavailable' } }));
    }
  },

  fetchThreatIntelFromBackend: async () => {
    try {
      const token = get().authToken;
      if (!token) {
        return;
      }
      const headers: any = {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json'
      };

      // 1. Fetch IOCs
      const iocsRes = await fetch(`${getApiBaseUrl()}/threat-intelligence/iocs`, { headers });
      console.log(`[API Diagnostic] GET /threat-intelligence/iocs | Auth present: ${!!token} | Token length: ${token ? token.length : 0} | Status: ${iocsRes.status}`);
      let fetchedIOCs = [];
      if (iocsRes.ok) {
        const iocsData = await iocsRes.json();
        // Map to frontend interface structure
        fetchedIOCs = iocsData.map((ioc: any) => ({
          type: ioc.type,
          value: ioc.value,
          threatType: ioc.threat_category,
          confidence: ioc.confidence,
          source: ioc.threat_source,
          status: ioc.status
        }));
      }

      // 2. Fetch CVEs
      const cvesRes = await fetch(`${getApiBaseUrl()}/threat-intelligence/cves`, { headers });
      console.log(`[API Diagnostic] GET /threat-intelligence/cves | Auth present: ${!!token} | Token length: ${token ? token.length : 0} | Status: ${cvesRes.status}`);
      let fetchedCVEs = [];
      if (cvesRes.ok) {
        const cvesData = await cvesRes.json();
        // Map to frontend interface structure
        fetchedCVEs = cvesData.map((cve: any) => ({
          id: cve.id,
          vendor: cve.affected_product,
          severity: cve.severity,
          score: String(cve.base_score),
          summary: cve.description,
          date: cve.date_discovered
        }));
      }

      set(state => ({
        threatIntel: {
          ...state.threatIntel,
          iocs: fetchedIOCs.length > 0 ? fetchedIOCs : state.threatIntel.iocs
        },
        cves: fetchedCVEs.length > 0 ? fetchedCVEs : state.cves
      }));
    } catch (e) {
      console.error('Failed to sync threat intelligence from backend:', e);
    }
  },

  setActiveInvestigationId: (id) => set({ activeInvestigationId: id }),

  fetchInvestigationsFromBackend: async () => {
    try {
      const token = get().authToken;
      if (!token) {
        return;
      }
      const headers: any = {
        'Authorization': `Bearer ${token}`
      };

      const res = await fetch(`${getApiBaseUrl()}/investigations`, { headers });
      if (!res.ok) throw new Error('Fetch failed');
      const data = await res.json();
      set({ investigations: data });
    } catch (e) {
      console.error('Failed to fetch investigations:', e);
    }
  },

  fetchInvestigationDetails: async (id) => {
    try {
      const token = get().authToken;
      if (!token) {
        return;
      }
      const headers: any = {
        'Authorization': `Bearer ${token}`
      };

      // 1. Fetch Graph
      const graphRes = await fetch(`${getApiBaseUrl()}/investigations/${id}/graph`, { headers });
      console.log('[Investigation Details] requested ID:', id);
      console.log('[Investigation Details] graph URL:', `${getApiBaseUrl()}/investigations/${id}/graph`);
      console.log('[Investigation Details] graph status:', graphRes.status);
      console.log('[Investigation Details] graph ok:', graphRes.ok);
      let graphData = null;
      if (graphRes.ok) {
        graphData = await graphRes.json();
      }
      console.log('[Investigation Details] graph data:', graphData);

      // 2. Fetch Timeline
      const timelineRes = await fetch(`${getApiBaseUrl()}/investigations/${id}/timeline`, { headers });
      let timelineData = [];
      if (timelineRes.ok) {
        timelineData = await timelineRes.json();
      }

      // 3. Fetch Evidence
      const evidenceRes = await fetch(`${getApiBaseUrl()}/investigations/${id}/evidence`, { headers });
      let evidenceData = [];
      if (evidenceRes.ok) {
        evidenceData = await evidenceRes.json();
      }

      set({
        investigationGraph: graphData,
        investigationTimeline: timelineData,
        investigationEvidence: evidenceData
      });
    } catch (e) {
      console.error(`Failed to fetch details for investigation ${id}:`, e);
    }
  },

  fetchActionHistory: async () => {
    try {
      const token = get().authToken;
      if (!token) {
        return;
      }
      const headers: any = {
        'Authorization': `Bearer ${token}`
      };

      const res = await fetch(`${getApiBaseUrl()}/response/history`, { headers });
      if (!res.ok) throw new Error('Fetch failed');
      const data = await res.json();
      set({ actionHistory: data });
    } catch (e) {
      console.error('Failed to fetch SOAR action history:', e);
    }
  },

  triggerSOARAction: async (endpoint: string, payload: any) => {
    try {
      const token = get().authToken;
      if (!token) return false;
      const headers: any = { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` };

      const res = await fetch(`${getApiBaseUrl()}/response/${endpoint}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload)
      });

      if (!res.ok) {
        console.error(`SOAR action ${endpoint} failed`);
        return false;
      }

      // Refresh history & active investigations timeline
      get().fetchActionHistory();
      const activeInv = get().activeInvestigationId;
      if (activeInv) {
        get().fetchInvestigationDetails(activeInv);
      }
      return true;
    } catch (e) {
      console.error(`SOAR action ${endpoint} error:`, e);
      return false;
    }
  },

  fetchConnectorsFromBackend: async () => {
    try {
      const token = get().authToken;
      if (!token) return;
      const headers: any = { 'Authorization': `Bearer ${token}` };

      const res = await fetch(`${getApiBaseUrl()}/connectors`, { headers });
      if (!res.ok) throw new Error('Fetch failed');
      const data = await res.json();
      set({ connectors: data });
    } catch (e) {
      console.error('Failed to fetch connectors:', e);
    }
  },

  toggleConnector: async (id: string, enable: boolean) => {
    try {
      const token = get().authToken;
      if (!token) return false;
      const headers: any = { 'Authorization': `Bearer ${token}` };

      const endpoint = enable ? 'enable' : 'disable';
      const res = await fetch(`${getApiBaseUrl()}/connectors/${id}/${endpoint}`, {
        method: 'POST',
        headers
      });

      if (!res.ok) return false;
      get().fetchConnectorsFromBackend();
      return true;
    } catch (e) {
      console.error(`Failed to toggle connector ${id}:`, e);
      return false;
    }
  },

  fetchSimulationHistory: async () => {
    try {
      const token = get().authToken;
      if (!token) return;
      const headers: any = { 'Authorization': `Bearer ${token}` };

      const res = await fetch(`${getApiBaseUrl()}/simulations/history`, { headers });
      if (!res.ok) throw new Error('Fetch failed');
      const data = await res.json();
      set({ simulationHistory: data });
    } catch (e) {
      console.error('Failed to fetch simulation history:', e);
    }
  },

  runSimulation: async (scenario: string) => {
    try {
      const token = get().authToken;
      if (!token) return false;
      const headers: any = { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` };

      const res = await fetch(`${getApiBaseUrl()}/simulations/run`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ scenario_name: scenario })
      });
      if (!res.ok) return false;
      get().fetchSimulationHistory();
      return true;
    } catch (e) {
      console.error(`Failed to run simulation ${scenario}:`, e);
      return false;
    }
  },

  fetchSystemPerformance: async () => {
    try {
      const token = get().authToken;
      if (!token) return;
      const headers: any = { 'Authorization': `Bearer ${token}` };

      const res = await fetch(`${getApiBaseUrl()}/system/performance`, { headers });
      if (!res.ok) throw new Error('Fetch failed');
      const data = await res.json();
      set({ systemPerformance: data });
    } catch (e) {
      console.error('Failed to fetch system performance:', e);
    }
  }
}));
