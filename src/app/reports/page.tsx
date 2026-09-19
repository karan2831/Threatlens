'use client';

import React from 'react';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

export default function ReportsPage() {
  const { reports, generateReport } = useSOCStore();

  const handleCompileDaily = () => {
    const confirmTpl = confirm('Compile daily operational audit: "SOC Daily Operational Overview" based on the last 24h of ingestion logs?');
    if (confirmTpl) {
      generateReport('SOC Daily Operational Overview', 'Operational', 'Last 24h');
      alert('Report compiled successfully! Registered inside the historical completed archives.');
    }
  };

  const handleCompileAD = () => {
    const confirmTpl = confirm('Compile compliance AD report: "Active Directory Security Policy Audit" for the current month?');
    if (confirmTpl) {
      generateReport('Active Directory Security Policy Audit', 'Compliance', 'Monthly (May)');
      alert('Report compiled successfully! Registered inside the historical completed archives.');
    }
  };

  const handleCompileCustom = () => {
    const title = prompt('Enter Custom Exporter Report Title:', 'Edge Firewall Traffic Statistics');
    if (title) {
      const type = prompt('Enter Category Type (e.g. Traffic, Intelligence, Incident):', 'Incident Operations');
      if (type) {
        generateReport(title, type, 'Custom Date Window');
        alert('Report compiled successfully! Registered inside the historical completed archives.');
      }
    }
  };

  const handleDownload = (title: string) => {
    alert(`Initiating download: File "${title}.pdf" successfully written to local disk.`);
  };

  return (
    <PageTransition layout="reports">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
        
        {/* Top Title Bar */}
        <div className="soc-card">
          <div className="soc-card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
              <span className="material-symbols-outlined" style={{ color: 'var(--color-primary)' }}>description</span>
              <span className="text-label-caps">Security Reporting & Audit Generator</span>
            </div>
            <span className="font-mono text-muted" style={{ fontSize: '10px' }}>Platform Operational Telemetry Export</span>
          </div>
        </div>

        {/* Templates Grid */}
        <div>
          <div style={{ fontWeight: 700, fontSize: '11px', textTransform: 'uppercase', color: 'var(--text-on-surface-variant)', marginBottom: 'var(--spacing-sm)' }}>
            Standardized Operational Templates
          </div>
          <div className="reports-grid">
            
            {/* Template 1 */}
            <div className="report-template-card" onClick={handleCompileDaily}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 'var(--spacing-sm)' }}>
                <span className="material-symbols-outlined text-muted" style={{ fontSize: '24px', color: 'var(--color-primary)' }}>monitoring</span>
                <span className="severity-badge low" style={{ fontSize: '8px' }}>24H SCOPE</span>
              </div>
              <h3 style={{ fontWeight: 700, fontSize: '13px', marginBottom: '2px' }}>Daily Operational Overview</h3>
              <p className="text-muted" style={{ fontSize: '10px', lineHeight: 1.4 }}>
                Ingestion telemetry charts, active firewall drops, analyst workload, and incident MTTR summaries.
              </p>
            </div>
            
            {/* Template 2 */}
            <div className="report-template-card" onClick={handleCompileAD}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 'var(--spacing-sm)' }}>
                <span className="material-symbols-outlined text-muted" style={{ fontSize: '24px', color: 'var(--color-tertiary)' }}>admin_panel_settings</span>
                <span className="severity-badge high" style={{ fontSize: '8px' }}>AUDIT</span>
              </div>
              <h3 style={{ fontWeight: 700, fontSize: '13px', marginBottom: '2px' }}>AD Security Audit</h3>
              <p className="text-muted" style={{ fontSize: '10px', lineHeight: 1.4 }}>
                Directory modification audit log list, shadow administrator creation reviews, and permission changes.
              </p>
            </div>

            {/* Template 3 */}
            <div className="report-template-card" onClick={handleCompileCustom}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 'var(--spacing-sm)' }}>
                <span className="material-symbols-outlined text-muted" style={{ fontSize: '24px', color: 'var(--color-secondary)' }}>tune</span>
                <span className="severity-badge critical" style={{ fontSize: '8px' }}>CUSTOM</span>
              </div>
              <h3 style={{ fontWeight: 700, fontSize: '13px', marginBottom: '2px' }}>Custom Analyst Exporter</h3>
              <p className="text-muted" style={{ fontSize: '10px', lineHeight: 1.4 }}>
                Define a custom date scope, filter criteria, metrics, and formats to compile a tailored operational bundle.
              </p>
            </div>

          </div>
        </div>

        {/* Generated Reports Registry Table */}
        <div className="soc-card">
          <div className="soc-card-header">
            <span className="text-label-caps text-muted">COMPLETED REPORT ARCHIVE REGISTRY</span>
          </div>
          <div className="soc-card-body" style={{ padding: 0 }}>
            <table className="soc-table">
              <thead>
                <tr>
                  <th>REPORT ID</th>
                  <th>REPORT AUDIT TITLE</th>
                  <th>CATEGORY TYPE</th>
                  <th>HISTORICAL PERIOD</th>
                  <th>GENERATION TIME</th>
                  <th>FORMAT</th>
                  <th style={{ textAlign: 'right' }}>ACTIONS</th>
                </tr>
              </thead>
              <tbody>
                {reports.map(rep => (
                  <tr key={rep.id}>
                    <td className="font-mono text-muted" style={{ fontSize: '10px' }}>{rep.id}</td>
                    <td style={{ fontWeight: 700 }}>
                      <span className="material-symbols-outlined text-muted" style={{ fontSize: '14px', marginRight: '4px', verticalAlign: 'middle' }}>
                        picture_as_pdf
                      </span>
                      {rep.title}
                    </td>
                    <td>{rep.type}</td>
                    <td className="font-mono" style={{ fontSize: '11px' }}>{rep.period}</td>
                    <td className="text-muted">{rep.generatedAt}</td>
                    <td>
                      <span className="status-badge resolved" style={{ fontSize: '9px', padding: '2px 6px' }}>
                        {rep.format}
                      </span>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button className="soc-btn" onClick={() => handleDownload(rep.title)} style={{ padding: '2px 8px' }}>
                        <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>download</span>
                        Download
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
        
      </div>
    </PageTransition>
  );
}
