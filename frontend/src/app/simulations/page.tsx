'use client';

import React, { useEffect, useState } from 'react';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

export default function SimulationsPage() {
  const { simulationHistory, fetchSimulationHistory, runSimulation, authToken } = useSOCStore();
  const [selectedScenario, setSelectedScenario] = useState('Brute Force -> Credential Dump');
  const [isRunning, setIsRunning] = useState(false);

  useEffect(() => {
    fetchSimulationHistory();
  }, [fetchSimulationHistory, authToken]);

  const handleRun = async () => {
    setIsRunning(true);
    await runSimulation(selectedScenario);
    
    // Simulate frontend delay for the attack to execute and propagate through pipelines
    setTimeout(() => {
      fetchSimulationHistory();
      setIsRunning(false);
    }, 2500);
  };

  const scenarios = [
    "Brute Force -> Credential Dump",
    "Ransomware Encryption Burst",
    "C2 Beacon -> Lateral Movement"
  ];

  return (
    <PageTransition layout="simulations">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
        
        {/* Header Panel */}
        <div className="soc-card">
          <div className="soc-card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
              <span className="material-symbols-outlined" style={{ color: 'var(--color-critical)' }}>bug_report</span>
              <span className="text-label-caps">Attack Simulation Lab</span>
            </div>
            <span className="font-mono text-muted" style={{ fontSize: '10px' }}>Deterministic SIEM validation and detection efficacy testing</span>
          </div>
          <div className="soc-card-body" style={{ display: 'flex', gap: 'var(--spacing-md)', alignItems: 'center' }}>
            <select 
              className="soc-input" 
              style={{ flex: 1, padding: '8px', fontSize: '14px', backgroundColor: 'var(--bg-surface-container)' }}
              value={selectedScenario}
              onChange={(e) => setSelectedScenario(e.target.value)}
            >
              {scenarios.map(s => <option key={s} value={s}>{s}</option>)}
            </select>
            <button 
              className={`soc-btn ${isRunning ? '' : 'danger'}`} 
              onClick={handleRun}
              disabled={isRunning}
              style={{ padding: '8px 24px', fontWeight: 600 }}
            >
              {isRunning ? 'INJECTING PAYLOAD...' : 'FIRE SIMULATION'}
            </button>
          </div>
        </div>

        {/* Results Timeline */}
        <div className="soc-card">
          <div className="soc-card-header">
            <span className="text-label-caps text-muted">VALIDATION HISTORY & EFFICACY SCORES</span>
          </div>
          <div className="soc-card-body" style={{ padding: 0 }}>
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Scenario Vector</th>
                  <th>Analyst</th>
                  <th>Time-to-Detect (TTD)</th>
                  <th>Alerts Fired</th>
                  <th>MITRE Coverage</th>
                  <th>SOAR Triggered</th>
                  <th style={{ textAlign: 'right' }}>Execution Time</th>
                </tr>
              </thead>
              <tbody>
                {simulationHistory.length === 0 ? (
                  <tr>
                    <td colSpan={8} style={{ textAlign: 'center', padding: 'var(--spacing-xl)' }} className="text-muted">
                      No simulations run yet. Select a scenario vector and fire to begin validation.
                    </td>
                  </tr>
                ) : (
                  simulationHistory.map(run => (
                    <tr key={run.id}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span 
                            className="status-indicator" 
                            style={{ 
                              backgroundColor: run.status === 'Completed' ? 'var(--color-low)' : 'var(--color-warning)',
                              boxShadow: run.status === 'Completed' ? '0 0 8px var(--color-low)' : 'none'
                            }} 
                          />
                          <span className="font-mono text-muted" style={{ fontSize: '10px' }}>
                            {run.status.toUpperCase()}
                          </span>
                        </div>
                      </td>
                      <td style={{ fontWeight: 600 }}>{run.scenario_name}</td>
                      <td className="text-muted font-mono" style={{ fontSize: '10px' }}>{run.triggered_by}</td>
                      <td className="font-mono" style={{ color: run.results?.time_to_detect_ms < 500 ? 'var(--color-low)' : 'var(--color-warning)' }}>
                        {run.results ? `${run.results.time_to_detect_ms.toFixed(1)} ms` : '---'}
                      </td>
                      <td className="font-mono">{run.results?.alerts_generated || 0}</td>
                      <td>
                        <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                          {run.results?.mitre_techniques?.length > 0 ? (
                             run.results.mitre_techniques.map((t: string) => (
                              <span key={t} className="soc-badge" style={{ backgroundColor: 'var(--bg-surface-container-highest)', border: '1px solid var(--border-color)', fontSize: '9px' }}>{t}</span>
                            ))
                          ) : <span className="text-muted font-mono" style={{ fontSize: '10px' }}>PENDING</span>}
                        </div>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                          {run.results?.playbooks_executed?.length > 0 ? (
                             run.results.playbooks_executed.map((p: string) => (
                              <span key={p} className="soc-badge" style={{ backgroundColor: 'var(--color-low-alpha)', color: 'var(--color-low)', border: '1px solid var(--color-low)', fontSize: '9px' }}>{p}</span>
                            ))
                          ) : <span className="text-muted font-mono" style={{ fontSize: '10px' }}>NONE</span>}
                        </div>
                      </td>
                      <td className="font-mono text-muted" style={{ textAlign: 'right', fontSize: '10px' }}>
                        {new Date(run.start_time).toLocaleString()}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

      </div>
    </PageTransition>
  );
}
