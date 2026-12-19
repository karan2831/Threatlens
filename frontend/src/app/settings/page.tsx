'use client';

import React, { useState } from 'react';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

export default function SettingsPage() {
  const { settings, updateSettings, toggleYaraRule, addNotification } = useSOCStore();

  const [alertThreshold, setAlertThreshold] = useState(settings.alertThreshold);
  const [autoEscalate, setAutoEscalate] = useState(settings.autoEscalate);
  const [mlDetectionRules, setMlDetectionRules] = useState(settings.mlDetectionRules);
  const [correlationEngine, setCorrelationEngine] = useState(settings.correlationEngine);
  const [packetCapture, setPacketCapture] = useState(settings.packetCapture);

  const [isSaving, setIsSaving] = useState(false);

  const handleSaveSettings = () => {
    setIsSaving(true);

    // Simulate edge sensor network synchronization latency (1.5 seconds)
    setTimeout(() => {
      updateSettings({
        alertThreshold,
        autoEscalate,
        mlDetectionRules,
        correlationEngine,
        packetCapture
      });

      // Add audit feedback notification to central Zustand state
      addNotification({
        text: `Configurations synced: 5 edge network sensors updated successfully.`,
        type: 'info',
        time: 'Just now'
      });

      setIsSaving(false);
      alert(`Sensor Synchronization Complete!\nPlatform detection parameters have been propagated successfully across 5 edge log collectors.`);
    }, 1500);
  };

  return (
    <PageTransition layout="settings">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
        
        {/* Top bar info */}
        <div className="soc-card">
          <div className="soc-card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
              <span className="material-symbols-outlined" style={{ color: 'var(--color-primary)' }}>settings</span>
              <span className="text-label-caps">Platform Sensor Controls & Rule Configuration</span>
            </div>
            <span className="font-mono text-muted" style={{ fontSize: '10px' }}>Security parameters sync center</span>
          </div>
        </div>

        {/* Layout Grid */}
        <div style={{ display: 'grid', gridTemplateColumns: '7fr 5fr', gap: 'var(--spacing-gutter)', alignItems: 'start' }}>
          
          {/* Left Column: Primary detection engine switches and sliders */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
            {/* Ranges and sliders */}
            <div className="soc-card">
              <div className="soc-card-header">
                <span className="text-label-caps text-muted">DETECTION ENGINE CORRELATION THRESHOLD</span>
              </div>
              <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-md)' }}>
                
                {/* Range 1 */}
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--spacing-xs)' }}>
                    <span style={{ fontWeight: 700 }}>Alert Sensitivity Threshold</span>
                    <span className="font-mono text-muted" style={{ fontWeight: 700, color: 'var(--color-primary)' }}>{alertThreshold}%</span>
                  </div>
                  <input 
                    type="range" 
                    className="soc-range" 
                    min="30" 
                    max="95" 
                    value={alertThreshold}
                    onChange={e => setAlertThreshold(parseInt(e.target.value))}
                  />
                  <p className="text-muted" style={{ fontSize: '10px', marginTop: 'var(--spacing-xs)', lineHeight: 1.3 }}>
                    Determines the base confidence ratio required before an active alert cascades into an incident record. Lowering this increases raw alert count, elevating overall risk indices.
                  </p>
                </div>

              </div>
            </div>

            {/* Toggles and parameters */}
            <div className="soc-card">
              <div className="soc-card-header">
                <span className="text-label-caps text-muted">ACTIVE COLLECTOR INTEGRATION ENGINES</span>
              </div>
              <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-md)' }}>
                
                {/* Toggle 1 */}
                <div className="rule-item">
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '12px' }}>Auto-Escalate Critical Threats</div>
                    <div style={{ fontSize: '10px', color: 'var(--text-on-surface-variant)', marginTop: '1px' }}>
                      Instantly alerts Level 3 personnel on high-confidence Cobalt Strike triggers.
                    </div>
                  </div>
                  <label className="switch">
                    <input 
                      type="checkbox" 
                      checked={autoEscalate} 
                      onChange={e => setAutoEscalate(e.target.checked)} 
                    />
                    <span className="slider"></span>
                  </label>
                </div>

                {/* Toggle 2 */}
                <div className="rule-item">
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '12px' }}>Cognitive Machine Learning Rules</div>
                    <div style={{ fontSize: '10px', color: 'var(--text-on-surface-variant)', marginTop: '1px' }}>
                      Leverages local LLM models to analyze commands and predict compromise scopes.
                    </div>
                  </div>
                  <label className="switch">
                    <input 
                      type="checkbox" 
                      checked={mlDetectionRules} 
                      onChange={e => setMlDetectionRules(e.target.checked)} 
                    />
                    <span className="slider"></span>
                  </label>
                </div>

                {/* Toggle 3 */}
                <div className="rule-item">
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '12px' }}>Active Directory Correlation Engine</div>
                    <div style={{ fontSize: '10px', color: 'var(--text-on-surface-variant)', marginTop: '1px' }}>
                      Monitors Directory service configurations to intercept unauthorized privilege elevations.
                    </div>
                  </div>
                  <label className="switch">
                    <input 
                      type="checkbox" 
                      checked={correlationEngine} 
                      onChange={e => setCorrelationEngine(e.target.checked)} 
                    />
                    <span className="slider"></span>
                  </label>
                </div>

                {/* Toggle 4 */}
                <div className="rule-item">
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '12px' }}>Raw PCAP Packet Capture Storage</div>
                    <div style={{ fontSize: '10px', color: 'var(--text-on-surface-variant)', marginTop: '1px' }}>
                      Enables physical packet capture storage on perimeter WAN interfaces (High Storage Overhead).
                    </div>
                  </div>
                  <label className="switch">
                    <input 
                      type="checkbox" 
                      checked={packetCapture} 
                      onChange={e => setPacketCapture(e.target.checked)} 
                    />
                    <span className="slider"></span>
                  </label>
                </div>

                {/* Action Commit Buttons */}
                <div style={{ display: 'flex', gap: 'var(--spacing-sm)', justifyContent: 'flex-end', marginTop: 'var(--spacing-xs)' }}>
                  <button 
                    className="soc-btn primary" 
                    onClick={handleSaveSettings} 
                    style={{ padding: '8px var(--spacing-xl)', fontSize: '12px' }} 
                    disabled={isSaving}
                  >
                    {isSaving ? 'Synchronizing Sensors...' : 'Commit Configurations'}
                  </button>
                </div>

              </div>
            </div>
          </div>

          {/* Right Column: YARA rule overrides quicklist checklist */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">INTEGRATED DETECTIVE SIGNATURES</span>
            </div>
            <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-sm)' }}>
              <p className="text-muted" style={{ fontSize: '11px' }}>Quick toggle rule sets deployed to EDR local collectors:</p>
              
              <div className="rules-list">
                {settings.yaraRules.map(rule => (
                  <div className="rule-item" style={{ padding: 'var(--spacing-sm)' }} key={rule.id}>
                    <div>
                      <div style={{ fontWeight: 700, fontSize: '11px' }}>{rule.name}</div>
                      <div style={{ fontSize: '9px', color: 'var(--text-on-surface-variant)' }}>ID: {rule.id}</div>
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
          
        </div>
        
      </div>
    </PageTransition>
  );
}
