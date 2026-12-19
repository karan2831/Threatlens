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
  timestamp?: string;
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

export interface TelemetryEvent {
  id: string;
  timestamp: string;
  source: 'syslog' | 'endpoint' | 'firewall' | 'auth' | 'network' | 'file';
  hostname: string;
  ipAddress: string;
  category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  message: string;
  details: {
    username?: string;
    processName?: string;
    processPath?: string;
    parentProcessName?: string;
    commandLine?: string;
    destinationIp?: string;
    destinationPort?: number;
    bytesTransferred?: number;
    fileCount?: number;
    filePaths?: string[];
    cveId?: string;
    mitreTechnique?: string;
    signatureId?: string;
    authStatus?: 'SUCCESS' | 'FAILURE';
    protocol?: string;
  };
}

export interface Alert {
  id: string;
  timestamp: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: 'New' | 'Review' | 'Escalated' | 'Resolved';
  host: string;
  ip: string;
  source: string;
  mitre: string;
  cve?: string;
  description: string;
  correlatedEventIds: string[];
}
