'use client';

import React, { useState, useEffect, useRef, useMemo } from 'react';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

interface CVE {
  id: string;
  vendor: string;
  severity: string;
  score: string;
  summary: string;
  date: string;
}

interface MITRETechnique {
  code: string;
  name: string;
  count: number;
  phase: string;
  severity: string;
}

export default function ThreatIntelPage() {
  const { threatIntel, cves: backendCves, fetchThreatIntelFromBackend, settings, currentUser, toggleYaraRule, addYaraRule } = useSOCStore();

  const [selectedActorName, setSelectedActorName] = useState<string>(threatIntel.actors[0]?.name || '');
  const [activeTab, setActiveTab] = useState<'iocs' | 'cves' | 'yara'>('iocs');

  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    fetchThreatIntelFromBackend();
  }, [fetchThreatIntelFromBackend]);

  const selectedActor = useMemo(() => {
    return threatIntel.actors.find(a => a.name === selectedActorName) || threatIntel.actors[0];
  }, [threatIntel.actors, selectedActorName]);

  const fallbackCves: CVE[] = useMemo(() => [
    { id: 'CVE-2024-3094', vendor: 'XZ Utils', severity: 'CRITICAL', score: '10.0', summary: 'Malicious code injection backdoor discovered in upstream sshd authentication pipelines. Enables remote unauthenticated execution.', date: '2024-03-29' },
    { id: 'CVE-2023-38606', vendor: 'Apple iOS', severity: 'HIGH', score: '8.8', summary: 'Kernel privilege escalation state flaw. Active zero-day exploit chain observed in spyware deployment campaigns.', date: '2023-07-24' },
    { id: 'CVE-2021-44228', vendor: 'Apache Log4j', severity: 'CRITICAL', score: '10.0', summary: 'Unauthenticated remote code execution vulnerability through LDAP vector JNDI lookup strings. Globally exploited utility.', date: '2021-12-10' },
    { id: 'CVE-2024-21626', vendor: 'runc container', severity: 'HIGH', score: '8.6', summary: 'Directory traversal escaping file descriptor flaw allowing raw host filesystem write access from within container.', date: '2024-01-31' }
  ], []);

  const cves = useMemo(() => {
    return backendCves && backendCves.length > 0 ? backendCves : fallbackCves;
  }, [backendCves, fallbackCves]);

  const mitreTechniques: MITRETechnique[] = useMemo(() => [
    { code: 'T1071.001', name: 'Web Protocols C2 Channel', count: 19, phase: 'Command and Control', severity: 'critical' },
    { code: 'T1059.001', name: 'PowerShell Interpreter Abuse', count: 14, phase: 'Execution', severity: 'high' },
    { code: 'T1003.001', name: 'LSASS Memory Dumping', count: 12, phase: 'Credential Access', severity: 'high' },
    { code: 'T1110.001', name: 'SSH Password Brute Force', count: 8, phase: 'Credential Access', severity: 'medium' },
    { code: 'T1567.002', name: 'Exfiltration over Web Service', count: 5, phase: 'Exfiltration', severity: 'low' }
  ], []);

  // Deploy custom YARA rule signature
  const handleDeployYaraRule = () => {
    const rName = prompt('Enter YARA Rule Signature Name:', 'APT_Backdoor_Implant');
    if (rName) {
      addYaraRule({
        id: `YARA-00${settings.yaraRules.length + 1}`,
        name: rName,
        enabled: true,
        category: 'Malware',
        author: currentUser.name
      });
      alert(`YARA Rule Signature "${rName}" deployed successfully across all network SIEM nodes.`);
    }
  };

  // Map canvas interactive attack path arcs loop
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animFrameId: number;

    const handleResize = () => {
      if (canvas.parentElement) {
        canvas.width = canvas.parentElement.clientWidth;
        canvas.height = canvas.parentElement.clientHeight || 180;
      }
    };

    handleResize();
    window.addEventListener('resize', handleResize);

    const locations = {
      usa: { x: canvas.width * 0.25, y: canvas.height * 0.45, label: 'Main Gate (US)' },
      europe: { x: canvas.width * 0.55, y: canvas.height * 0.35, label: 'DNS Hub (EU)' },
      asia: { x: canvas.width * 0.82, y: canvas.height * 0.48, label: 'Origin (CN)' },
      eastEurope: { x: canvas.width * 0.64, y: canvas.height * 0.40, label: 'Origin (RU)' },
      southAm: { x: canvas.width * 0.35, y: canvas.height * 0.72, label: 'Origin (BR)' }
    };

    const streams = [
      { from: locations.asia, to: locations.usa, progress: 0, speed: 0.008, color: '#F85149' },
      { from: locations.eastEurope, to: locations.usa, progress: 0, speed: 0.012, color: '#F85149' },
      { from: locations.eastEurope, to: locations.europe, progress: 0, speed: 0.01, color: '#ffba42' }
    ];

    const drawMapFrame = () => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      // Draw dotted world grid points
      ctx.fillStyle = 'rgba(28, 32, 38, 0.4)';
      for (let i = 0; i < canvas.width; i += 20) {
        for (let j = 0; j < canvas.height; j += 15) {
          ctx.beginPath();
          ctx.arc(i, j, 1, 0, 2 * Math.PI);
          ctx.fill();
        }
      }

      // Draw target hub points
      Object.keys(locations).forEach(key => {
        const loc = locations[key as keyof typeof locations];
        if (!loc) return;

        ctx.beginPath();
        ctx.arc(loc.x, loc.y, 4, 0, 2 * Math.PI);
        ctx.fillStyle = key === 'usa' || key === 'europe' ? 'rgba(88, 166, 255, 0.7)' : 'rgba(248, 81, 73, 0.7)';
        ctx.fill();

        ctx.beginPath();
        ctx.arc(loc.x, loc.y, 10, 0, 2 * Math.PI);
        ctx.strokeStyle = key === 'usa' || key === 'europe' ? 'rgba(88, 166, 255, 0.2)' : 'rgba(248, 81, 73, 0.2)';
        ctx.lineWidth = 1;
        ctx.stroke();
      });

      // Draw active quadratic Bezier curves
      streams.forEach(stream => {
        const controlX = (stream.from.x + stream.to.x) / 2;
        const controlY = Math.min(stream.from.y, stream.to.y) - 60;

        ctx.beginPath();
        ctx.moveTo(stream.from.x, stream.from.y);
        ctx.quadraticCurveTo(controlX, controlY, stream.to.x, stream.to.y);
        ctx.strokeStyle = 'rgba(65, 71, 82, 0.3)';
        ctx.lineWidth = 1;
        ctx.stroke();

        const t = stream.progress;
        const pX = (1 - t) * (1 - t) * stream.from.x + 2 * (1 - t) * t * controlX + t * t * stream.to.x;
        const pY = (1 - t) * (1 - t) * stream.from.y + 2 * (1 - t) * t * controlY + t * t * stream.to.y;

        ctx.beginPath();
        ctx.arc(pX, pY, 3, 0, 2 * Math.PI);
        ctx.fillStyle = stream.color;
        ctx.shadowColor = stream.color;
        ctx.shadowBlur = 8;
        ctx.fill();
        ctx.shadowBlur = 0;

        stream.progress += stream.speed;
        if (stream.progress >= 1) {
          stream.progress = 0;
        }
      });

      animFrameId = requestAnimationFrame(drawMapFrame);
    };

    drawMapFrame();

    return () => {
      window.removeEventListener('resize', handleResize);
      cancelAnimationFrame(animFrameId);
    };
  }, []);

  return (
    <PageTransition layout="threatintel">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
        
        {/* Interactive Top Map & Trend Panel */}
        <div style={{ display: 'grid', gridTemplateColumns: '7fr 3fr', gap: 'var(--spacing-gutter)' }}>
          
          {/* Top stylized threat map container */}
          <div className="soc-card" style={{ minHeight: '250px', display: 'flex', flexDirection: 'column' }}>
            <div className="soc-card-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
                <span className="material-symbols-outlined" style={{ color: 'var(--color-critical)' }}>public</span>
                <span className="text-label-caps">Global Ingress Attack Vectors (SIEM Telemetry Map)</span>
              </div>
              <span className="font-mono text-muted" style={{ fontSize: '10px' }}>Active threat telemetry packet streams</span>
            </div>
            <div className="soc-card-body" style={{ padding: 0, flex: 1, position: 'relative' }}>
              <div className="map-canvas-container" style={{ height: '100%' }}>
                <canvas ref={canvasRef} style={{ width: '100%', height: '180px', display: 'block' }}></canvas>
              </div>
            </div>
          </div>

          {/* Trend Chart Container */}
          <div className="soc-card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">INTEL INGEST TRENDS</span>
            </div>
            <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <p style={{ fontSize: '11px', color: 'var(--text-on-surface-variant)' }}>
                Ingress indicators ingestion volume over the last 30 days. Showing an increase in high-severity campaigns.
              </p>
              
              {/* Ingress Indicators Trend Visualizer */}
              <div style={{ height: '100px', display: 'flex', alignItems: 'flex-end', gap: '4px', paddingTop: 'var(--spacing-sm)' }}>
                <div style={{ flex: 1, height: '20%', backgroundColor: 'var(--outline-variant)', borderRadius: 'var(--border-radius-sm)' }} title="Day 1: 12"></div>
                <div style={{ flex: 1, height: '28%', backgroundColor: 'var(--outline-variant)', borderRadius: 'var(--border-radius-sm)' }} title="Day 2: 18"></div>
                <div style={{ flex: 1, height: '35%', backgroundColor: 'var(--outline-variant)', borderRadius: 'var(--border-radius-sm)' }} title="Day 3: 24"></div>
                <div style={{ flex: 1, height: '30%', backgroundColor: 'var(--outline-variant)', borderRadius: 'var(--border-radius-sm)' }} title="Day 4: 21"></div>
                <div style={{ flex: 1, height: '45%', backgroundColor: 'var(--color-primary)', borderRadius: 'var(--border-radius-sm)' }} title="Day 5: 35"></div>
                <div style={{ flex: 1, height: '50%', backgroundColor: 'var(--color-primary)', borderRadius: 'var(--border-radius-sm)' }} title="Day 6: 40"></div>
                <div style={{ flex: 1, height: '42%', backgroundColor: 'var(--color-primary)', borderRadius: 'var(--border-radius-sm)' }} title="Day 7: 32"></div>
                <div style={{ flex: 1, height: '65%', backgroundColor: 'var(--color-tertiary)', borderRadius: 'var(--border-radius-sm)' }} title="Day 8: 52"></div>
                <div style={{ flex: 1, height: '80%', backgroundColor: 'var(--color-critical)', borderRadius: 'var(--border-radius-sm)' }} title="Day 9: 78"></div>
                <div style={{ flex: 1, height: '95%', backgroundColor: 'var(--color-critical)', borderRadius: 'var(--border-radius-sm)' }} title="Day 10: 92"></div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontFamily: 'var(--font-mono)', fontSize: '9px', color: 'var(--text-on-surface-variant)' }}>
                <span>30d ago</span>
                <span>Current</span>
              </div>
            </div>
          </div>
        </div>
        
        {/* Bottom Row: IOCs/CVEs/Yara, Actors & MITRE matrix */}
        <div className="grid-split-pane" style={{ display: 'grid', gridTemplateColumns: '7fr 5fr', gap: 'var(--spacing-gutter)' }}>
          
          {/* Left Column: IOCs, CVEs, Yara Rules */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
            {/* Section tabs selection */}
            <div style={{ display: 'flex', gap: 'var(--spacing-sm)' }}>
              <button className={`soc-btn ${activeTab === 'iocs' ? 'primary' : ''}`} onClick={() => setActiveTab('iocs')}>IOC Indicators</button>
              <button className={`soc-btn ${activeTab === 'cves' ? 'primary' : ''}`} onClick={() => setActiveTab('cves')}>Vulnerabilities (CVE)</button>
              <button className={`soc-btn ${activeTab === 'yara' ? 'primary' : ''}`} onClick={() => setActiveTab('yara')}>YARA Rules Engine</button>
            </div>
            
            {/* IOCs table pane */}
            {activeTab === 'iocs' && (
              <div className="soc-card">
                <div className="soc-card-header">
                  <span className="text-label-caps text-muted">COMPROMISED HOST INDICATORS OF COMPROMISE (IOC)</span>
                </div>
                <div className="soc-card-body" style={{ padding: 0 }}>
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>IOC TYPE</th>
                        <th>INDICATOR TELEMETRY VALUE</th>
                        <th>CORRELATED THREAT</th>
                        <th>CONFIDENCE</th>
                      </tr>
                    </thead>
                    <tbody>
                      {threatIntel.iocs.map((ioc, idx) => (
                        <tr key={idx}>
                          <td><span className="font-mono text-muted" style={{ fontSize: '10px' }}>{ioc.type}</span></td>
                          <td className="font-mono" style={{ fontWeight: 700, color: 'var(--color-primary)', fontSize: '11px' }}>{ioc.value}</td>
                          <td>{ioc.threatType}</td>
                          <td>
                            <span style={{ fontWeight: 700, color: parseInt(ioc.confidence) > 90 ? 'var(--color-critical)' : 'var(--color-high)' }}>
                              {ioc.confidence}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* CVEs Vulnerabilities pane */}
            {activeTab === 'cves' && (
              <div className="soc-card">
                <div className="soc-card-header">
                  <span className="text-label-caps text-muted">VULNERABILITY INTELLIGENCE CATALOGUE</span>
                </div>
                <div className="soc-card-body" style={{ padding: 0 }}>
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>CVE ID</th>
                        <th>VENDOR</th>
                        <th>SCORE</th>
                        <th>THREAT EXPLANATION SUMMARY</th>
                        <th>RELEASED</th>
                      </tr>
                    </thead>
                    <tbody>
                      {cves.map(cve => (
                        <tr key={cve.id}>
                          <td className="font-mono" style={{ fontWeight: 700, color: 'var(--color-critical)' }}>{cve.id}</td>
                          <td><span style={{ fontWeight: 700 }}>{cve.vendor}</span></td>
                          <td><span className={`severity-badge ${cve.severity.toLowerCase()}`}>{cve.score}</span></td>
                          <td style={{ fontSize: '11.5px', maxWidth: '250px', whiteSpace: 'normal', lineHeight: 1.3 }}>{cve.summary}</td>
                          <td className="text-muted font-mono" style={{ fontSize: '10px' }}>{cve.date}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
            
            {/* Yara Rules Engine pane */}
            {activeTab === 'yara' && (
              <div className="soc-card">
                <div className="soc-card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="text-label-caps text-muted">CUSTOM ACTIVE DETECTIVE YARA ENGINE</span>
                  <button className="soc-btn" onClick={handleDeployYaraRule}>Deploy Rule</button>
                </div>
                <div className="soc-card-body">
                  <div className="rules-list">
                    {settings.yaraRules.map(rule => (
                      <div className="rule-item" key={rule.id}>
                        <div>
                          <div style={{ fontWeight: 700, fontSize: '12px', color: 'var(--text-on-background)' }}>{rule.name}</div>
                          <div style={{ fontSize: '10px', color: 'var(--text-on-surface-variant)', marginTop: '1px' }}>
                            ID: <span className="font-mono">{rule.id}</span> | Category: <span>{rule.category}</span> | Author: <span>{rule.author}</span>
                          </div>
                        </div>
                        <label className="switch">
                          <input 
                            type="checkbox" 
                            checked={rule.enabled} 
                            onChange={() => toggleYaraRule(rule.id)} 
                          />
                          <span className="slider"></span>
                        </label>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
          
          {/* Right Column: Threat Actor Profiles & ATT&CK techniques */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
            
            {/* Threat Actor profiles card */}
            <div className="soc-card">
              <div className="soc-card-header">
                <span className="text-label-caps text-muted">APT CAMPAIGN THREAT ACTOR FILES</span>
              </div>
              <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-md)' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-sm)' }}>
                  {threatIntel.actors.map(act => (
                    <div 
                      key={act.name}
                      className="rule-item actor-profile-item" 
                      onClick={() => setSelectedActorName(act.name)}
                      style={{ 
                        cursor: 'pointer', 
                        borderLeft: `2px solid ${selectedActor?.name === act.name ? 'var(--color-primary)' : 'transparent'}`, 
                        backgroundColor: selectedActor?.name === act.name ? 'var(--bg-surface-container)' : 'var(--bg-dark)' 
                      }}
                    >
                      <div>
                        <div style={{ fontWeight: 700 }}>{act.name}</div>
                        <div style={{ fontSize: '10px', color: 'var(--text-on-surface-variant)' }}>{act.country}</div>
                      </div>
                      <span className="material-symbols-outlined" style={{ fontSize: '16px', color: 'var(--text-on-surface-variant)' }}>arrow_forward_ios</span>
                    </div>
                  ))}
                </div>

                {/* Selected Actor Detail */}
                {selectedActor && (
                  <div style={{ backgroundColor: 'var(--bg-dark)', border: '1px solid var(--outline-variant)', borderRadius: 'var(--border-radius-md)', padding: 'var(--spacing-md)' }}>
                    <h3 style={{ fontWeight: 700, color: 'var(--color-primary)', fontSize: '13px', marginBottom: 'var(--spacing-xs)' }}>{selectedActor.name}</h3>
                    <div style={{ fontSize: '11px', display: 'flex', flexDirection: 'column', gap: '4px', lineHeight: 1.4 }}>
                      <div><span className="text-muted">Origin State:</span> <span style={{ fontWeight: 700 }}>{selectedActor.country}</span></div>
                      <div><span className="text-muted">Sector Targeting:</span> <span>{selectedActor.targeting}</span></div>
                      <div><span className="text-muted">Signature Tactics:</span> <span className="font-mono" style={{ fontSize: '10px', color: 'var(--color-tertiary)' }}>{selectedActor.technique}</span></div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '4px', marginTop: '4px' }}>
                        <span className={`status-badge ${selectedActor.active ? 'resolved' : 'pending'}`} style={{ fontSize: '9px' }}>
                          {selectedActor.active ? 'ACTIVE CAMPAIGN' : 'INACTIVE'}
                        </span>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Mapped MITRE ATT&CK breakdown */}
            <div className="soc-card">
              <div className="soc-card-header">
                <span className="text-label-caps text-muted">MAPPED ATT&CK TACTICAL HEATMATRIX</span>
              </div>
              <div className="soc-card-body" style={{ padding: 0 }}>
                <table className="soc-table" style={{ fontSize: '11px' }}>
                  <thead>
                    <tr>
                      <th>TECHNIQUE</th>
                      <th>TACTIC PHASE</th>
                      <th>VECTORS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {mitreTechniques.map((tech, idx) => (
                      <tr key={idx}>
                        <td style={{ fontWeight: 700 }}><span className="font-mono" style={{ color: 'var(--color-primary)', fontSize: '10px', marginRight: '4px' }}>{tech.code}</span>{tech.name}</td>
                        <td className="text-muted" style={{ fontSize: '10px' }}>{tech.phase}</td>
                        <td><span className={`severity-badge ${tech.severity}`}>{tech.count} instances</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

          </div>
          
        </div>
        
      </div>
    </PageTransition>
  );
}
