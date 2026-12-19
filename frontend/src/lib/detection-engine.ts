import { TelemetryEvent, Alert } from '@/types/soc';

// Simple sliding window memory for event correlation
class EventCorrelationMemory {
  private events: TelemetryEvent[] = [];
  private maxAgeMs = 15000; // 15-second correlation window

  public push(event: TelemetryEvent) {
    this.events.push(event);
    this.cleanup();
  }

  private cleanup() {
    const cutoff = Date.now() - this.maxAgeMs;
    this.events = this.events.filter(e => new Date(e.timestamp).getTime() > cutoff);
  }

  public getRecentAuthFailures(username: string, ipAddress: string): TelemetryEvent[] {
    return this.events.filter(e => 
      e.source === 'auth' && 
      e.details.authStatus === 'FAILURE' &&
      (e.details.username === username || e.ipAddress === ipAddress)
    );
  }

  public getRecentPortScans(ipAddress: string): TelemetryEvent[] {
    return this.events.filter(e => 
      e.source === 'network' && 
      e.ipAddress === ipAddress
    );
  }

  public getRecentFileModifications(hostname: string): TelemetryEvent[] {
    return this.events.filter(e => 
      e.source === 'file' && 
      e.hostname === hostname &&
      (e.category === 'CREATE' || e.category === 'RENAME' || e.category === 'DELETE')
    );
  }
}

export const correlationMemory = new EventCorrelationMemory();

export interface DetectionEngineResult {
  triggeredAlert: Alert | null;
  ruleMatched?: string;
  mitre?: string;
  severityScore: number;
}

export function processTelemetryEvent(
  event: TelemetryEvent,
  alertThreshold: number,
  yaraRules: { id: string; name: string; enabled: boolean }[]
): DetectionEngineResult {
  correlationMemory.push(event);

  let triggeredAlert: Alert | null = null;
  let ruleMatched = '';
  let mitre = '';
  let severityScore = 0;

  // 1. RULE-BASED: Suspicious Process Execution
  if (event.source === 'endpoint' && event.category === 'PROCESS_EXECUTION') {
    const commandLine = (event.details.commandLine || '').toLowerCase();
    const processName = (event.details.processName || '').toLowerCase();

    // Check custom signature rules or yara patterns
    const isLsassDump = commandLine.includes('lsass') || commandLine.includes('mimikatz') || commandLine.includes('comsvcs.dll');
    const isPowershellObfuscated = processName.includes('powershell') && (commandLine.includes('-enc') || commandLine.includes('bypass') || commandLine.includes('-w hidden'));
    
    // Check YARA integration
    const cobaltStrikeYara = yaraRules.find(r => r.name === 'CobaltStrike_Beacon_Pattern' && r.enabled);
    const mimikatzYara = yaraRules.find(r => r.name === 'Mimikatz_Lsass_Dump' && r.enabled);

    if (isLsassDump || (mimikatzYara && commandLine.includes('dump'))) {
      ruleMatched = 'Credential Scraping Attempt (Mimikatz)';
      mitre = 'T1003.001 - OS Credential Dumping: LSASS Memory';
      severityScore = 95;
    } else if (isPowershellObfuscated || (cobaltStrikeYara && commandLine.includes('beacon'))) {
      ruleMatched = 'Obfuscated PowerShell Execution';
      mitre = 'T1059.001 - Command and Scripting Interpreter: PowerShell';
      severityScore = 82;
    }
  }

  // 2. CORRELATION: Brute Force Detection (Repeated Failed Logins)
  if (event.source === 'auth' && event.details.authStatus === 'FAILURE') {
    const recentFailures = correlationMemory.getRecentAuthFailures(
      event.details.username || '', 
      event.ipAddress
    );

    // If more than 3 failures within 15 seconds, trigger Brute Force
    if (recentFailures.length >= 3) {
      ruleMatched = 'SSH / RDP Authentication Spraying (Brute Force)';
      mitre = 'T1110 - Brute Force';
      severityScore = 78;
    }
  }

  // 3. ANOMALY: Privilege Escalation
  if (event.source === 'syslog' && event.category === 'DIRECTORY_SERVICE') {
    const message = event.message.toLowerCase();
    if (message.includes('added to domain admins') || message.includes('privilege elevation') || message.includes('shadow admin')) {
      ruleMatched = 'Active Directory Security Group Manipulation';
      mitre = 'T1098 - Account Manipulation';
      severityScore = 96;
    }
  }

  // 4. ANOMALY: Ransomware Activity
  if (event.source === 'file') {
    const recentModifications = correlationMemory.getRecentFileModifications(event.hostname);
    const ransomwareExtensions = ['.lockbit', '.locked', '.crypt', '.ransom'];
    const hasRansomExtension = ransomwareExtensions.some(ext => event.message.toLowerCase().includes(ext));

    if (hasRansomExtension || recentModifications.length >= 6) {
      ruleMatched = 'Mass Rapid File Encryption Anomaly (Ransomware)';
      mitre = 'T1486 - Data Encrypted for Impact';
      severityScore = 98;
    }
  }

  // 5. RULE-BASED: Unexpected Outbound Traffic / C2 Beaconing
  if (event.source === 'network' && event.category === 'CONNECTION_OUTBOUND') {
    const destPort = event.details.destinationPort || 0;
    const destIp = event.details.destinationIp || '';
    
    // Core WAN correlation: unusual ports or known suspicious destinations
    const isSuspiciousPort = destPort === 44544 || destPort === 4444 || destPort === 1337;
    const isKnownBadIp = destIp === '45.22.110.12' || destIp === '185.190.140.22';

    if (isKnownBadIp) {
      ruleMatched = 'Active Cobalt Strike Beacon Command & Control Route';
      mitre = 'T1071.001 - Application Layer Protocol: Web Protocols';
      severityScore = 92;
    } else if (isSuspiciousPort) {
      ruleMatched = 'Suspicious High-Port Outbound Socket Connection';
      mitre = 'T1048 - Exfiltration Over Alternative Protocol';
      severityScore = 65;
    }
  }

  // 6. CORRELATION: Port Scanning Activity
  if (event.source === 'network') {
    const recentRequests = correlationMemory.getRecentPortScans(event.ipAddress);
    const uniquePorts = new Set(recentRequests.map(r => r.details.destinationPort).filter(Boolean));

    if (uniquePorts.size >= 4) {
      ruleMatched = 'Horizontal / Vertical Port Scan Telemetry Trigger';
      mitre = 'T1046 - Network Service Discovery';
      severityScore = 54;
    }
  }

  // Generate Alert object if severity exceeds configured threshold and rule matches
  if (ruleMatched && severityScore >= alertThreshold) {
    triggeredAlert = {
      id: `ALT-${Math.floor(Math.random() * 900) + 100}`,
      timestamp: event.timestamp,
      title: ruleMatched,
      severity: severityScore >= 90 ? 'CRITICAL' : severityScore >= 75 ? 'HIGH' : severityScore >= 50 ? 'MEDIUM' : 'LOW',
      status: 'New',
      host: event.hostname,
      ip: event.ipAddress,
      source: event.source === 'endpoint' ? 'EDR-Agent' : event.source === 'network' ? 'Netflow-Sensor' : event.source === 'auth' ? 'Syslog-Ingress' : 'SIEM-Correlator',
      mitre,
      description: `Ingestion engine correlated telemetry signature. Host: ${event.hostname}. Message detail: ${event.message}`,
      correlatedEventIds: [event.id]
    };
  }

  return {
    triggeredAlert,
    ruleMatched,
    mitre,
    severityScore
  };
}
