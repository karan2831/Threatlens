'use client';

import React, { useState, Suspense, useEffect } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

function IncidentDetailsContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  
  const { 
    incidents, 
    assignIncident, 
    escalateIncident, 
    resolveIncident, 
    addIncidentComment,
    currentUser,
    authToken,
    fetchAlertsFromBackend,
    fetchIncidentsFromBackend
  } = useSOCStore();

  // Refresh incident data on mount (and when auth token changes)
  useEffect(() => {
    if (!authToken) return;
    fetchAlertsFromBackend().then(() => fetchIncidentsFromBackend());
  }, [authToken, fetchAlertsFromBackend, fetchIncidentsFromBackend]);

  const activeId = searchParams.get('id') || 'INC-8924';
  
  const inc = incidents.find(i => i.id === activeId) || incidents[0];

  const [commentText, setCommentText] = useState('');

  if (!inc) {
    return (
      <div className="soc-card text-center text-muted" style={{ padding: 'var(--spacing-lg)' }}>
        No security incident records cataloged inside the local datastore.
      </div>
    );
  }

  const handlePostComment = () => {
    if (!commentText.trim()) return;
    addIncidentComment(inc.id, commentText);
    setCommentText('');
  };

  const handleAssigneeChange = (val: string) => {
    assignIncident(inc.id, val);
    alert(`Incident owner modified to: ${val}`);
  };

  const handleEscalate = () => {
    const confirmEsc = confirm(`Are you sure you want to escalate ${inc.id} to L3 engineering Tier? This triggers high-priority alerts across communication systems.`);
    if (confirmEsc) {
      escalateIncident(inc.id, currentUser.name);
    }
  };

  const handleResolve = () => {
    const comment = prompt('Provide final incident mitigation summary for audit logs:', 'Host isolated. Rogue credentials purged. Active C2 beaconing socket terminated.');
    if (comment !== null) {
      resolveIncident(inc.id, comment);
    }
  };

  return (
    <PageTransition layout="split">
      <div className="incident-details-layout">
        
        {/* Left Side: Dense Incident Intel */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)', minWidth: 0 }}>
          
          {/* Incident Header block */}
          <div className="soc-card">
            <div className="soc-card-body" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 'var(--spacing-md)', flexWrap: 'wrap' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)', marginBottom: 'var(--spacing-xs)' }}>
                  <span className="font-mono text-muted" style={{ fontSize: '11px', fontWeight: 700, color: 'var(--color-primary)' }}>{inc.id}</span>
                  <span className={`severity-badge ${inc.severity.toLowerCase()}`}>{inc.severity}</span>
                  <span className={`status-badge ${inc.status.toLowerCase().replace(' ', '-')}`}>{inc.status}</span>
                </div>
                <h2 className="text-headline" style={{ color: 'var(--text-on-background)', fontSize: '18px', marginBottom: '2px' }}>{inc.title}</h2>
                <p className="text-muted" style={{ fontSize: '11px' }}>
                  Detected Target IP: <span className="font-mono" style={{ color: 'var(--text-on-background)' }}>{inc.targetIp}</span> | Asset: <span style={{ color: 'var(--text-on-background)' }}>{inc.targetAsset}</span>
                </p>
              </div>
              <div style={{ display: 'flex', gap: 'var(--spacing-sm)' }}>
                <button 
                  className="soc-btn" 
                  onClick={() => router.push(`/investigations?id=${inc.id}`)}
                  style={{ borderColor: 'var(--color-secondary)', color: 'var(--color-secondary)' }}
                >
                  <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>search_insights</span>
                  Investigate Graph
                </button>
                <button className="soc-btn" onClick={() => router.push('/alerts')}>
                  <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>arrow_back</span>
                  Back to Alerts
                </button>
              </div>
            </div>
          </div>
          
          {/* MITRE ATT&CK Tactics Card */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">MITRE ATT&CK TACTICS & TECHNIQUES MAPPING</span>
            </div>
            <div className="soc-card-body">
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                {inc.mitreMapping.map((tag, idx) => (
                  <span key={idx} className="mitre-badge">{tag}</span>
                ))}
              </div>
            </div>
          </div>

          {/* AI Explanation */}
          <div className="soc-card" style={{ borderLeft: '3px solid var(--color-primary)' }}>
            <div className="soc-card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="text-label-caps" style={{ color: 'var(--color-primary)', display: 'flex', alignItems: 'center', gap: '4px' }}>
                <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>psychology</span>
                AI-GENERATED COGNITIVE THREAT EXPLANATION
              </span>
              <span className="font-mono text-muted" style={{ fontSize: '9px' }}>Powered by Sentinel LLM-v3</span>
            </div>
            <div className="soc-card-body">
              <p style={{ fontSize: '12px', lineHeight: 1.5, color: '#cbd5e1' }}>{inc.aiExplanation}</p>
            </div>
          </div>

          {/* Related Aggregate Alerts */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">AGGREGATED CORRELATED ALERTS ({inc.relatedAlerts.length})</span>
            </div>
            <div className="soc-card-body" style={{ padding: 0 }}>
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>ALERT ID</th>
                    <th>SEVERITY</th>
                    <th>DETECTION SIGNAME</th>
                    <th>SENSOR ORIGIN SOURCE</th>
                  </tr>
                </thead>
                <tbody>
                  {inc.relatedAlerts.map(alt => (
                    <tr key={alt.id}>
                      <td className="font-mono text-muted" style={{ fontSize: '10px' }}>{alt.id}</td>
                      <td><span className={`severity-badge ${alt.severity.toLowerCase()}`}>{alt.severity}</span></td>
                      <td style={{ fontWeight: 700 }}>{alt.name}</td>
                      <td className="text-muted font-mono" style={{ fontSize: '11px' }}>{alt.source}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Event Sequence Timeline */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">CRITICAL LOG SEQUENCE HISTORICAL TIMELINE</span>
            </div>
            <div className="soc-card-body">
              <div className="incident-timeline">
                {inc.timeline.map((evt, idx) => (
                  <div key={idx} className={`timeline-event ${idx === 0 ? 'critical' : 'high'}`}>
                    <div className="timeline-event-node">
                      <span className="material-symbols-outlined">{evt.icon}</span>
                    </div>
                    <div className="timeline-header">
                      <span style={{ fontWeight: 700 }}>{evt.text}</span>
                      <span className="font-mono text-muted" style={{ fontSize: '10px' }}>{evt.time}</span>
                    </div>
                    <p className="text-muted" style={{ fontSize: '11px' }}>Verification checksum validated at sensor interface. Package telemetry saved.</p>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Collaborative Analyst Activity Logs */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">COLLABORATIVE ANALYST OPERATIONS ACTIVITY LOG</span>
            </div>
            <div className="soc-card-body">
              {/* Comment Input Area */}
              <div style={{ display: 'flex', gap: 'var(--spacing-sm)', marginBottom: 'var(--spacing-md)' }}>
                <input 
                  type="text" 
                  className="soc-input" 
                  placeholder="Add custom notes, observations or actions..." 
                  value={commentText}
                  onChange={e => setCommentText(e.target.value)}
                  onKeyDown={e => { if (e.key === 'Enter') handlePostComment(); }}
                  style={{ flex: 1, fontSize: '12px' }} 
                />
                <button className="soc-btn primary" onClick={handlePostComment}>Post Notes</button>
              </div>
              
              {/* Feed */}
              <div className="activity-log">
                {inc.activityLog.map((log, idx) => (
                  <div key={idx} className="log-entry">
                    <div className="log-entry-meta">
                      <span style={{ fontWeight: 700, color: 'var(--color-primary)' }}>{log.user}</span>
                      <span className="font-mono">{log.time}</span>
                    </div>
                    <p style={{ color: 'var(--text-on-background)', fontSize: '11px' }}>{log.action}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>

        </div>

        {/* Right Side: Workflow Response Control Panel */}
        <div className="sidebar-actions-panel">
          
          {/* Lifecycle State */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">INCIDENT LIFECYCLE MANAGEMENT</span>
            </div>
            <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-md)' }}>
              
              {/* Case Risk Gauge */}
              <div>
                <div style={{ display: 'flex', justifycontent: 'space-between', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2px' }}>
                  <span className="text-label-caps" style={{ fontSize: '9px', color: 'var(--text-on-surface-variant)' }}>CRITICALITY RISK WEIGHT</span>
                  <span className="font-mono" style={{ fontWeight: 700, color: 'var(--color-critical)' }}>{inc.riskScore}%</span>
                </div>
                <div style={{ height: '6px', backgroundColor: 'var(--bg-surface-container-highest)', borderRadius: 'var(--border-radius-full)', overflow: 'hidden' }}>
                  <div style={{ width: `${inc.riskScore}%`, backgroundColor: 'var(--color-critical)', height: '100%' }}></div>
                </div>
              </div>

              {/* Case Owner */}
              <div>
                <label className="text-label-caps" style={{ fontSize: '9px', color: 'var(--text-on-surface-variant)', display: 'block', marginBottom: '4px' }}>CASE ASSIGNED OWNER</label>
                <select 
                  className="soc-select" 
                  value={inc.assignee}
                  onChange={e => handleAssigneeChange(e.target.value)}
                  style={{ width: '100%', fontSize: '12px', padding: '6px var(--spacing-sm)' }}
                >
                  <option value="Unassigned">Unassigned</option>
                  <option value="A. Petrov">A. Petrov (L3)</option>
                  <option value="L. Chen">L. Chen (L2)</option>
                  <option value="J. Doe">J. Doe (L1)</option>
                </select>
              </div>

              {/* Primary Mitigation Triggers */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-sm)', marginTop: 'var(--spacing-sm)' }}>
                
                <button 
                  className="soc-btn danger" 
                  onClick={handleEscalate}
                  style={{ width: '100%', padding: '8px var(--spacing-md)', justifyContent: 'center', fontSize: '12px', fontWeight: 700 }} 
                  disabled={inc.status === 'Escalated' || inc.status === 'Resolved'}
                >
                  <span className="material-symbols-outlined" style={{ fontSize: '16px' }}>priority_high</span>
                  Escalate to Tier 3
                </button>
                
                <button 
                  className="soc-btn" 
                  onClick={handleResolve}
                  style={{ width: '100%', padding: '8px var(--spacing-md)', justifyContent: 'center', fontSize: '12px', fontWeight: 700, borderColor: 'var(--color-low)', color: 'var(--color-low)' }} 
                  disabled={inc.status === 'Resolved'}
                >
                  <span className="material-symbols-outlined" style={{ fontSize: '16px' }}>check_circle</span>
                  Resolve & Mitigate
                </button>
                
              </div>
            </div>
          </div>
          
          {/* Threat Origin Context */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">ATTACK ORIGIN GEOLOCATION</span>
            </div>
            <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-sm)' }}>
              <div style={{ display: 'flex', justifycontent: 'space-between', justifyContent: 'space-between' }}>
                <span className="text-muted">Origin Node IP:</span>
                <span className="font-mono" style={{ fontWeight: 700 }}>{inc.attackerIp}</span>
              </div>
              <div style={{ display: 'flex', justifycontent: 'space-between', justifyContent: 'space-between' }}>
                <span className="text-muted">Reputation Score:</span>
                <span className="font-mono" style={{ color: 'var(--color-critical)', fontWeight: 700 }}>HIGH-RISK (10/100)</span>
              </div>
              <div style={{ display: 'flex', justifycontent: 'space-between', justifyContent: 'space-between' }}>
                <span className="text-muted">Hosting Service:</span>
                <span>AS-EASTERN-NETS</span>
              </div>
              <div style={{ display: 'flex', justifycontent: 'space-between', justifyContent: 'space-between' }}>
                <span className="text-muted">Geographical City:</span>
                <span>Sofia, Bulgaria</span>
              </div>
            </div>
          </div>

        </div>

      </div>
    </PageTransition>
  );
}

export default function IncidentDetailsPage() {
  return (
    <Suspense fallback={<div className="text-muted font-mono" style={{ fontSize: '11px' }}>Loading case files...</div>}>
      <IncidentDetailsContent />
    </Suspense>
  );
}
