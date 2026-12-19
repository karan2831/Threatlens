'use client';

import React, { useEffect } from 'react';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

export default function ConnectorsPage() {
  const { connectors, fetchConnectorsFromBackend, toggleConnector, authToken, userRole } = useSOCStore();

  useEffect(() => {
    fetchConnectorsFromBackend();
  }, [fetchConnectorsFromBackend, authToken]);

  const handleToggle = async (id: string, currentlyEnabled: boolean) => {
    if (userRole !== 'Admin') {
      alert('Only Admins can modify connector configurations.');
      return;
    }
    const confirmToggle = confirm(`Are you sure you want to ${currentlyEnabled ? 'disable' : 'enable'} this connector? This will impact live telemetry ingestion.`);
    if (confirmToggle) {
      await toggleConnector(id, !currentlyEnabled);
    }
  };

  return (
    <PageTransition layout="connectors">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
        
        {/* Header Panel */}
        <div className="soc-card">
          <div className="soc-card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
              <span className="material-symbols-outlined" style={{ color: 'var(--color-primary)' }}>cable</span>
              <span className="text-label-caps">Data Connectors & Telemetry Ingestion</span>
            </div>
            <span className="font-mono text-muted" style={{ fontSize: '10px' }}>Collector management and pipeline health</span>
          </div>
        </div>

        {/* Connectors Table */}
        <div className="soc-card">
          <div className="soc-card-body" style={{ padding: '0' }}>
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Connector Name</th>
                  <th>Ingestion Type</th>
                  <th>Events / Sec (EPS)</th>
                  <th>Total Ingested</th>
                  <th>Last Heartbeat</th>
                  <th style={{ textAlign: 'right' }}>Controls</th>
                </tr>
              </thead>
              <tbody>
                {connectors.length === 0 ? (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: 'var(--spacing-xl)' }} className="text-muted">
                      No connectors registered. Pipeline is down.
                    </td>
                  </tr>
                ) : (
                  connectors.map(connector => (
                    <tr key={connector.id}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <span 
                            className="status-indicator" 
                            style={{ 
                              backgroundColor: connector.is_enabled ? 'var(--color-low)' : 'var(--color-critical)',
                              boxShadow: connector.is_enabled ? '0 0 8px var(--color-low)' : 'none'
                            }} 
                          />
                          <span className="font-mono" style={{ fontSize: '10px', color: connector.is_enabled ? 'var(--color-low)' : 'var(--text-muted)' }}>
                            {connector.status.toUpperCase()}
                          </span>
                        </div>
                      </td>
                      <td style={{ fontWeight: 600 }}>
                        {connector.name}
                        <div className="text-muted font-mono" style={{ fontSize: '9px', marginTop: '4px' }}>{connector.description}</div>
                      </td>
                      <td><span className="soc-badge">{connector.type}</span></td>
                      <td className="font-mono" style={{ color: connector.is_enabled ? 'var(--color-primary)' : 'var(--text-muted)' }}>
                        {connector.health_metrics?.events_per_second.toFixed(2) || '0.00'}
                      </td>
                      <td className="font-mono text-muted">{connector.health_metrics?.total_events_ingested || 0}</td>
                      <td className="font-mono text-muted" style={{ fontSize: '10px' }}>
                        {connector.health_metrics?.last_heartbeat 
                          ? connector.health_metrics.last_heartbeat.split('T')[1].substring(0, 8) + ' UTC'
                          : 'Never'}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button 
                          className={`soc-btn ${connector.is_enabled ? 'danger' : ''}`}
                          onClick={() => handleToggle(connector.id, connector.is_enabled)}
                          style={{ padding: '4px 12px', fontSize: '11px', opacity: userRole === 'Admin' ? 1 : 0.5 }}
                          disabled={userRole !== 'Admin'}
                        >
                          {connector.is_enabled ? 'Disable' : 'Enable'}
                        </button>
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
