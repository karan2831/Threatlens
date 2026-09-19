'use client';

import React, { useEffect } from 'react';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

export default function OperationsPage() {
  const { systemPerformance, fetchSystemPerformance, authToken } = useSOCStore();

  // Poll for live runtime observability metrics every 5 seconds
  useEffect(() => {
    fetchSystemPerformance();
    const interval = setInterval(fetchSystemPerformance, 5000);
    return () => clearInterval(interval);
  }, [fetchSystemPerformance, authToken]);

  if (!systemPerformance) {
    return (
      <PageTransition layout="operations">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '50vh' }} className="text-muted font-mono">
          [CONNECTING TO OBSERVABILITY PIPELINE...]
        </div>
      </PageTransition>
    );
  }

  // Parse dimensional metrics from the aggregate feed
  const cpuMetrics = systemPerformance.metrics_feed.filter((m: any) => m.metric === 'cpu_usage_percent');
  const memMetrics = systemPerformance.metrics_feed.filter((m: any) => m.metric === 'memory_usage_percent');
  const epsMetrics = systemPerformance.metrics_feed.filter((m: any) => m.metric === 'events_per_second');
  
  const currentCpu = cpuMetrics.length > 0 ? cpuMetrics[0].value.toFixed(1) : '0.0';
  const currentMem = memMetrics.length > 0 ? memMetrics[0].value.toFixed(1) : '0.0';
  const currentEps = epsMetrics.length > 0 ? epsMetrics[0].value.toFixed(1) : '0.0';

  return (
    <PageTransition layout="operations">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
        
        {/* Header Panel */}
        <div className="soc-card">
          <div className="soc-card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
              <span className="material-symbols-outlined" style={{ color: 'var(--color-primary)' }}>memory</span>
              <span className="text-label-caps">Platform Operations & Telemetry Metrics</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span className="status-indicator" style={{ backgroundColor: systemPerformance.status === 'healthy' ? 'var(--color-low)' : 'var(--color-warning)', boxShadow: systemPerformance.status === 'healthy' ? '0 0 8px var(--color-low)' : '0 0 8px var(--color-warning)' }} />
              <span className="font-mono text-muted" style={{ fontSize: '10px' }}>SYSTEM {systemPerformance.status.toUpperCase()}</span>
            </div>
          </div>
        </div>

        {/* Top KPI Hardware & Pipeline Throughput Cards */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 'var(--spacing-gutter)' }}>
          <div className="soc-card" style={{ borderTop: parseFloat(currentCpu) > 85 ? '3px solid var(--color-critical)' : 'none' }}>
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">CPU UTILIZATION</span>
            </div>
            <div className="soc-card-body" style={{ textAlign: 'center', padding: 'var(--spacing-xl) 0' }}>
              <h2 style={{ fontSize: '48px', color: parseFloat(currentCpu) > 85 ? 'var(--color-critical)' : 'var(--text-on-background)', fontWeight: 800, margin: 0 }}>
                {currentCpu}<span style={{ fontSize: '24px' }}>%</span>
              </h2>
            </div>
          </div>
          
          <div className="soc-card" style={{ borderTop: parseFloat(currentMem) > 90 ? '3px solid var(--color-warning)' : 'none' }}>
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">MEMORY PRESSURE</span>
            </div>
            <div className="soc-card-body" style={{ textAlign: 'center', padding: 'var(--spacing-xl) 0' }}>
              <h2 style={{ fontSize: '48px', color: parseFloat(currentMem) > 90 ? 'var(--color-warning)' : 'var(--text-on-background)', fontWeight: 800, margin: 0 }}>
                {currentMem}<span style={{ fontSize: '24px' }}>%</span>
              </h2>
            </div>
          </div>

          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">GLOBAL EPS (THROUGHPUT)</span>
            </div>
            <div className="soc-card-body" style={{ textAlign: 'center', padding: 'var(--spacing-xl) 0' }}>
              <h2 style={{ fontSize: '48px', color: 'var(--color-primary)', fontWeight: 800, margin: 0 }}>
                {currentEps}
              </h2>
            </div>
          </div>
        </div>

        {/* Sub-system Boundary Health Grid */}
        <div className="soc-card">
          <div className="soc-card-header">
            <span className="text-label-caps text-muted">MICROSERVICE CLUSTER HEALTH</span>
          </div>
          <div className="soc-card-body" style={{ padding: 0 }}>
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Service Module</th>
                  <th>Internal Latency</th>
                  <th>Active Sockets</th>
                  <th>Queue Depth</th>
                </tr>
              </thead>
              <tbody>
                {systemPerformance.health_components.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', padding: 'var(--spacing-xl)' }} className="text-muted">
                      Awaiting health synchronization ticks...
                    </td>
                  </tr>
                ) : (
                  systemPerformance.health_components.map((h: any) => (
                    <tr key={h.service}>
                      <td>
                        <span className={`soc-badge ${h.status === 'healthy' ? '' : 'warning'}`}>
                          {h.status.toUpperCase()}
                        </span>
                      </td>
                      <td style={{ fontWeight: 600 }}>{h.service.replace('_', ' ').toUpperCase()}</td>
                      <td className="font-mono">{h.latency_ms?.toFixed(2) || '0.00'} ms</td>
                      <td className="font-mono">{h.connections}</td>
                      <td className="font-mono" style={{ color: h.queue > 10 ? 'var(--color-warning)' : 'var(--text-muted)' }}>
                        {h.queue} items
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
