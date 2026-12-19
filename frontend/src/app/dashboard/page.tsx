'use client';

import React, { useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

export default function DashboardPage() {
  const router = useRouter();
  const { incidents, riskScore, systemStatus, recentTelemetryEvents, telemetryQueueSize, wsStatus, authToken, fetchAlertsFromBackend, fetchIncidentsFromBackend, fetchAssetsFromBackend } = useSOCStore();

  // Refresh all key data on mount (and when auth token changes)
  useEffect(() => {
    if (!authToken) return;
    fetchAlertsFromBackend().then(() => fetchIncidentsFromBackend());
    fetchAssetsFromBackend();
  }, [authToken, fetchAlertsFromBackend, fetchIncidentsFromBackend, fetchAssetsFromBackend]);

  const activeIncidents = incidents.filter(i => i.status !== 'Resolved');
  const activeIncidentsCount = activeIncidents.length;
  const criticalCount = incidents.filter(i => i.severity === 'CRITICAL' && i.status !== 'Resolved').length;

  const petrovCases = incidents.filter(i => i.assignee === 'A. Petrov' && i.status !== 'Resolved').length;
  const chenCases = incidents.filter(i => i.assignee === 'L. Chen' && i.status !== 'Resolved').length;
  const unassignedCases = incidents.filter(i => i.assignee === 'Unassigned' && i.status !== 'Resolved').length;

  return (
    <PageTransition layout="dashboard">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
        
        {/* Top Security KPI Metrics Row */}
        <div className="dashboard-grid">
          {/* Active Incidents */}
          <div 
            className="soc-card kpi-card" 
            id="kpi-active" 
            style={{ cursor: 'pointer' }}
            onClick={() => router.push('/alerts?filter=active')}
          >
            <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', height: '100%' }}>
              <div>
                <p className="text-label-caps text-muted">ACTIVE INCIDENTS</p>
                <p className="text-display font-mono" style={{ color: 'var(--color-primary)', marginTop: 'var(--spacing-xs)' }}>
                  {activeIncidentsCount}
                </p>
              </div>
              <div className="kpi-sparkline">
                <svg viewBox="0 0 100 40" style={{ width: '100%', height: '100%', fill: 'none', stroke: 'var(--color-primary)', strokeWidth: 2 }}>
                  <path d="M0 35 Q10 20 20 30 T40 15 T60 25 T80 5 T100 20" />
                </svg>
              </div>
            </div>
          </div>
          
          {/* MTTR */}
          <div className="soc-card kpi-card">
            <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', height: '100%' }}>
              <div>
                <p className="text-label-caps text-muted">MTTR (MEAN TIME)</p>
                <p className="text-display font-mono" style={{ color: 'var(--color-tertiary)', marginTop: 'var(--spacing-xs)' }}>4.2m</p>
              </div>
              <p style={{ fontSize: '10px', color: 'var(--color-low)', display: 'flex', alignItems: 'center', gap: '2px' }}>
                <span className="material-symbols-outlined" style={{ fontSize: '12px' }}>trending_down</span>
                12% reduction past 24h
              </p>
            </div>
          </div>
          
          {/* Ingestion EPS */}
          <div className="soc-card kpi-card">
            <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', height: '100%' }}>
              <div>
                <p className="text-label-caps text-muted">EPS (INGESTION RATE)</p>
                <p className="text-display font-mono" style={{ color: 'var(--text-on-background)', marginTop: 'var(--spacing-xs)' }}>
                  {wsStatus === 'OPEN' ? (1204 + recentTelemetryEvents.length * 8 + telemetryQueueSize * 15) : 0}
                </p>
              </div>
              <div style={{ backgroundColor: 'var(--bg-surface-container-highest)', height: '4px', borderRadius: 'var(--border-radius-full)', overflow: 'hidden' }}>
                <div style={{ backgroundColor: wsStatus === 'OPEN' ? 'var(--color-primary)' : 'var(--outline-variant)', width: wsStatus === 'OPEN' ? '78%' : '0%', height: '100%', transition: 'width 0.4s ease' }}></div>
              </div>
            </div>
          </div>
          
          {/* Critical Alerts */}
          <div 
            className="soc-card kpi-card" 
            id="kpi-critical" 
            style={{ cursor: 'pointer', borderLeft: '3px solid var(--color-critical)' }}
            onClick={() => router.push('/alerts?severity=CRITICAL')}
          >
            <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', height: '100%' }}>
              <div>
                <p className="text-label-caps text-muted" style={{ color: 'var(--color-critical)' }}>CRITICAL THREATS</p>
                <p className="text-display font-mono" style={{ color: 'var(--color-critical)', marginTop: 'var(--spacing-xs)' }}>
                  {criticalCount}
                </p>
              </div>
              <p style={{ fontSize: '10px', color: 'var(--color-critical)', display: 'flex', alignItems: 'center', gap: '2px' }}>
                <span className="material-symbols-outlined" style={{ fontSize: '12px' }}>priority_high</span>
                Action Required Immediately
              </p>
            </div>
          </div>
        </div>
        
        {/* Middle Row: Interactive Risk Dial & Ingress Threat Volume Timeline */}
        <div className="dashboard-middle-row">
          {/* Risk Dial */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">SYSTEM RISK SCORE</span>
            </div>
            <div className="soc-card-body risk-dial-container">
              <div style={{ position: 'relative', width: '140px', height: '140px' }}>
                <svg width="140" height="140" style={{ transform: 'rotate(-90deg)' }}>
                  <circle cx="70" cy="70" r="58" fill="none" stroke="var(--bg-surface-container-highest)" strokeWidth="10" />
                  <circle 
                    cx="70" 
                    cy="70" 
                    r="58" 
                    fill="none" 
                    stroke={riskScore > 75 ? 'var(--color-critical)' : 'var(--color-high)'} 
                    strokeWidth="10" 
                    strokeLinecap="round"
                    strokeDasharray="364.4" 
                    strokeDashoffset={364.4 - (364.4 * riskScore) / 100} 
                  />
                </svg>
                <div style={{ position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
                  <span className="font-mono" style={{ fontSize: '32px', fontWeight: 700, lineHeight: 1 }}>{riskScore}</span>
                  <span className="text-label-caps" style={{ color: riskScore > 75 ? 'var(--color-critical)' : 'var(--color-high)', fontSize: '9px', marginTop: '4px' }}>
                    {riskScore > 75 ? 'CRITICAL' : 'ELEVATED'}
                  </span>
                </div>
              </div>
              <p style={{ fontSize: '11px', color: 'var(--text-on-surface-variant)', textAlign: 'center', marginTop: 'var(--spacing-md)', lineHeight: 1.4 }}>
                System risk indicators are {riskScore > 75 ? 'highly compromised' : 'elevated'} based on active ingress anomalous vectors.
              </p>
            </div>
          </div>
          
          {/* Ingress Threat Timeline */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">LIVE INGRESS THREAT TIMELINE (24H VOLUME)</span>
              <div style={{ display: 'flex', gap: 'var(--spacing-sm)' }}>
                <span className="text-label-caps" style={{ fontSize: '9px', color: 'var(--color-critical)', display: 'flex', alignItems: 'center', gap: '2px' }}>
                  <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: 'var(--color-critical)' }}></span> Attack Spikes
                </span>
              </div>
            </div>
            <div className="soc-card-body">
              <div className="spark-bars">
                <div className="spark-bar" style={{ height: '15%' }}></div>
                <div className="spark-bar" style={{ height: '25%' }}></div>
                <div className="spark-bar" style={{ height: '35%' }}></div>
                <div className="spark-bar" style={{ height: '48%' }}></div>
                <div className="spark-bar" style={{ height: '42%' }}></div>
                <div className="spark-bar" style={{ height: '55%' }}></div>
                <div className="spark-bar" style={{ height: '38%' }}></div>
                <div className="spark-bar" style={{ height: '50%' }}></div>
                <div className="spark-bar high-val" style={{ height: '72%' }}></div>
                <div className="spark-bar crit-val" style={{ height: '94%' }}></div>
                <div className="spark-bar crit-val" style={{ height: '82%' }}></div>
                <div className="spark-bar high-val" style={{ height: '68%' }}></div>
                <div className="spark-bar" style={{ height: '52%' }}></div>
                <div className="spark-bar" style={{ height: '38%' }}></div>
                <div className="spark-bar" style={{ height: '24%' }}></div>
                <div className="spark-bar" style={{ height: '18%' }}></div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontFamily: 'var(--font-mono)', fontSize: '9px', color: 'var(--text-on-surface-variant)', marginTop: 'var(--spacing-sm)' }}>
                <span>00:00 (UTC)</span>
                <span>12:00</span>
                <span>23:59</span>
              </div>
            </div>
          </div>
        </div>
        
        {/* Bottom Row: Workload & Status & Live Alert Queue */}
        <div className="dashboard-bottom-row">
          {/* Analyst Workload & Live Services */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
            {/* Workload Distribution */}
            <div className="soc-card">
              <div className="soc-card-header">
                <span className="text-label-caps text-muted">ANALYST CASE WORKLOAD</span>
              </div>
              <div className="soc-card-body" style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-md)' }}>
                <div style={{ position: 'relative', width: '80px', height: '80px' }}>
                  <svg width="80" height="80" style={{ transform: 'rotate(-90deg)' }}>
                    <circle cx="40" cy="40" r="32" fill="none" stroke="var(--color-primary)" strokeWidth="8" strokeDasharray="201" strokeDashoffset="67" />
                    <circle cx="40" cy="40" r="32" fill="none" stroke="var(--color-tertiary)" strokeWidth="8" strokeDasharray="201" strokeDashoffset="140" />
                    <circle cx="40" cy="40" r="32" fill="none" stroke="var(--bg-surface-container-highest)" strokeWidth="8" strokeDasharray="201" strokeDashoffset="175" />
                  </svg>
                </div>
                <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '11px' }}>
                      <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: 'var(--color-primary)' }}></span> Petrov
                    </span>
                    <span className="font-mono" style={{ fontSize: '11px' }}>{petrovCases} cases</span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '11px' }}>
                      <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: 'var(--color-tertiary)' }}></span> Chen
                    </span>
                    <span className="font-mono" style={{ fontSize: '11px' }}>{chenCases} cases</span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '11px' }}>
                      <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: 'var(--outline-variant)' }}></span> Unassigned
                    </span>
                    <span className="font-mono" style={{ color: 'var(--color-critical)', fontSize: '11px' }}>{unassignedCases} cases</span>
                  </div>
                </div>
              </div>
            </div>
            
            {/* Real-Time System Status Integrations */}
            <div className="soc-card">
              <div className="soc-card-header">
                <span className="text-label-caps text-muted">REAL-TIME SYSTEM MONITOR</span>
              </div>
              <div className="soc-card-body status-grid">
                <div className="status-widget">
                  <div className="status-widget-left">
                    <span className="material-symbols-outlined" style={{ fontSize: '14px', color: 'var(--color-primary)' }}>storage</span>
                    <span style={{ fontSize: '10px' }}>Collectors</span>
                  </div>
                  <div className={`status-widget-dot ${systemStatus.logCollectors}`}></div>
                </div>
                <div className="status-widget">
                  <div className="status-widget-left">
                    <span className="material-symbols-outlined" style={{ fontSize: '14px', color: 'var(--color-primary)' }}>rss_feed</span>
                    <span style={{ fontSize: '10px' }}>Threats</span>
                  </div>
                  <div className={`status-widget-dot ${systemStatus.threatFeeds}`}></div>
                </div>
                <div className="status-widget">
                  <div className="status-widget-left">
                    <span className="material-symbols-outlined" style={{ fontSize: '14px', color: 'var(--color-primary)' }}>cloud</span>
                    <span style={{ fontSize: '10px' }}>Cloud</span>
                  </div>
                  <div className={`status-widget-dot ${systemStatus.cloudAgents}`}></div>
                </div>
                <div className="status-widget">
                  <div className="status-widget-left">
                    <span className="material-symbols-outlined" style={{ fontSize: '14px', color: 'var(--color-primary)' }}>router</span>
                    <span style={{ fontSize: '10px' }}>Netflow</span>
                  </div>
                  <div className={`status-widget-dot ${systemStatus.netflowSensors}`}></div>
                </div>
                <div className="status-widget">
                  <div className="status-widget-left">
                    <span className="material-symbols-outlined" style={{ fontSize: '14px', color: 'var(--color-primary)' }}>terminal</span>
                    <span style={{ fontSize: '10px' }}>EDR Hooks</span>
                  </div>
                  <div className={`status-widget-dot ${systemStatus.edrHooking}`}></div>
                </div>
                <div className="status-widget">
                  <div className="status-widget-left">
                    <span className="material-symbols-outlined" style={{ fontSize: '14px', color: 'var(--color-primary)' }}>database</span>
                    <span style={{ fontSize: '10px' }}>Archives</span>
                  </div>
                  <div className={`status-widget-dot ${systemStatus.siemArchive}`}></div>
                </div>
              </div>
            </div>
            
            {/* Live Telemetry Ticker Card */}
            <div className="soc-card" style={{ minWidth: 0 }}>
              <div className="soc-card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
                  <span className={`ws-dot ${wsStatus === 'OPEN' ? 'pulse' : 'offline'}`} style={{ backgroundColor: wsStatus === 'OPEN' ? 'var(--color-low)' : wsStatus === 'RECONNECTING' ? 'var(--color-high)' : '#8B919D' }}></span>
                  <span className="text-label-caps text-muted">LIVE TELEMETRY INGESTION STREAM</span>
                </div>
                <span className="font-mono text-muted" style={{ fontSize: '10px' }}>
                  BUFFER: {telemetryQueueSize} | STATUS: {wsStatus}
                </span>
              </div>
              <div className="soc-card-body" style={{ maxHeight: '200px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '6px', fontFamily: 'var(--font-mono)', fontSize: '10px', padding: 'var(--spacing-sm)' }}>
                {recentTelemetryEvents.length === 0 ? (
                  <div style={{ color: 'var(--text-on-surface-variant)', textAlign: 'center', padding: 'var(--spacing-md)', fontSize: '11px' }}>
                    Waiting for WebSocket stream packets... (/api/ws/telemetry)
                  </div>
                ) : (
                  recentTelemetryEvents.map((evt) => (
                    <div key={evt.id} style={{ display: 'flex', flexDirection: 'column', gap: '2px', padding: '6px', backgroundColor: 'var(--bg-surface-container-highest)', borderRadius: '4px', borderLeft: `3px solid ${evt.severity === 'CRITICAL' ? 'var(--color-critical)' : evt.severity === 'HIGH' ? 'var(--color-high)' : evt.severity === 'MEDIUM' ? 'var(--color-medium)' : 'var(--color-low)'}` }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 'bold' }}>
                        <span style={{ color: evt.severity === 'CRITICAL' ? 'var(--color-critical)' : evt.severity === 'HIGH' ? 'var(--color-high)' : evt.severity === 'MEDIUM' ? 'var(--color-medium)' : 'var(--color-low)' }}>
                          [{evt.source.toUpperCase()}] {evt.category}
                        </span>
                        <span style={{ opacity: 0.6 }}>{new Date(evt.timestamp).toLocaleTimeString()}</span>
                      </div>
                      <div style={{ color: '#E2E8F0', marginTop: '2px' }}>{evt.message}</div>
                      {evt.details && Object.keys(evt.details).length > 0 && (
                        <div style={{ color: 'var(--color-primary)', fontSize: '9px', opacity: 0.8, marginTop: '2px', wordBreak: 'break-all' }}>
                          Payload: {JSON.stringify(evt.details)}
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
          
          {/* Live Alert Queue */}
          <div className="soc-card" style={{ minWidth: 0 }}>
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">LIVE INCIDENTS QUEUE (ACTIVE TARGETS)</span>
              <button className="soc-btn" id="go-to-alerts" onClick={() => router.push('/alerts')}>
                <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>open_in_new</span>
                Full Alerts Center
              </button>
            </div>

            <div className="soc-card-body soc-table-wrapper" style={{ padding: 0 }}>
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>SEVERITY</th>
                    <th>INCIDENT / THREAT NAME</th>
                    <th>SOURCE TARGET</th>
                    <th>TIMESTAMP</th>
                    <th>ASSIGNEE</th>
                    <th>STATUS</th>
                  </tr>
                </thead>
                <tbody>
                  {activeIncidents.length === 0 ? (
                    <tr>
                      <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-on-surface-variant)', padding: 'var(--spacing-lg)' }}>
                        No active unresolved incidents recorded. Ingestion environment healthy.
                      </td>
                    </tr>
                  ) : (
                    activeIncidents.slice(0, 5).map(inc => (
                      <tr 
                        key={inc.id} 
                        className={`border-${inc.severity.toLowerCase()}`}
                        onClick={() => router.push(`/incidents?id=${inc.id}`)}
                        style={{ cursor: 'pointer' }}
                      >
                        <td>
                          <span className={`severity-badge ${inc.severity.toLowerCase()}`}>{inc.severity}</span>
                        </td>
                        <td style={{ fontWeight: 700 }}>{inc.title}</td>
                        <td className="font-mono text-muted" style={{ fontSize: '11px' }}>{inc.targetIp}</td>
                        <td className="text-muted">{inc.detectedAt}</td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-xs)' }}>
                            <div style={{ width: '14px', height: '14px', borderRadius: '50%', backgroundColor: 'var(--bg-surface-container-highest)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '8px', fontWeight: 700, color: 'var(--text-on-surface-variant)' }}>
                              {inc.assignee === 'Unassigned' ? 'U' : inc.assignee.substring(0, 1)}
                            </div>
                            <span style={{ fontSize: '11px' }}>{inc.assignee}</span>
                          </div>
                        </td>
                        <td>
                          <span className={`status-badge ${inc.status.toLowerCase().replace(' ', '-')}`}>{inc.status}</span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
        
      </div>
    </PageTransition>
  );
}
