'use client';

import React, { useState, useMemo, Suspense, useEffect } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

function AlertsContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  
  const { incidents, assignIncident, escalateIncident, resolveIncident, currentUser, authToken, fetchIncidentsFromBackend, fetchAlertsFromBackend } = useSOCStore();

  // Refresh incidents data on mount (and whenever auth token changes)
  useEffect(() => {
    if (!authToken) return;
    fetchAlertsFromBackend().then(() => fetchIncidentsFromBackend());
  }, [authToken, fetchAlertsFromBackend, fetchIncidentsFromBackend]);

  const urlFilter = searchParams.get('filter') || 'ALL';
  const urlSeverity = searchParams.get('severity') || 'ALL';
  
  const [selectedSeverity, setSelectedSeverity] = useState(urlSeverity);
  const [selectedStatus, setSelectedStatus] = useState(urlFilter);
  const [searchText, setSearchText] = useState('');
  
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  const filteredIncidents = useMemo(() => {
    return incidents.filter(inc => {
      if (selectedSeverity !== 'ALL' && inc.severity !== selectedSeverity) return false;
      
      if (selectedStatus !== 'ALL') {
        if (selectedStatus === 'active' && inc.status === 'Resolved') return false;
        if (selectedStatus !== 'active' && inc.status !== selectedStatus) return false;
      }
      
      if (searchText.trim()) {
        const query = searchText.toLowerCase();
        const matchesTitle = inc.title.toLowerCase().includes(query);
        const matchesIp = inc.targetIp.toLowerCase().includes(query) || inc.attackerIp.toLowerCase().includes(query);
        const matchesId = inc.id.toLowerCase().includes(query);
        const matchesAsset = inc.targetAsset.toLowerCase().includes(query);
        return matchesTitle || matchesIp || matchesId || matchesAsset;
      }

      return true;
    });
  }, [incidents, selectedSeverity, selectedStatus, searchText]);

  const handleSelectAll = (checked: boolean) => {
    if (checked) {
      setSelectedIds(filteredIncidents.map(inc => inc.id));
    } else {
      setSelectedIds([]);
    }
  };

  const handleSelectRow = (id: string, checked: boolean) => {
    if (checked) {
      setSelectedIds(prev => [...prev, id]);
    } else {
      setSelectedIds(prev => prev.filter(x => x !== id));
    }
  };

  const handleBulkAssign = () => {
    if (selectedIds.length === 0) return alert('Select incidents first.');
    selectedIds.forEach(id => assignIncident(id, 'A. Petrov'));
    setSelectedIds([]);
    alert(`Successfully assigned ${selectedIds.length} cases to A. Petrov.`);
  };

  const handleBulkEscalate = () => {
    if (selectedIds.length === 0) return alert('Select incidents first.');
    selectedIds.forEach(id => escalateIncident(id, currentUser.name));
    setSelectedIds([]);
    alert(`Successfully escalated ${selectedIds.length} cases to Tier 3.`);
  };

  const handleBulkResolve = () => {
    if (selectedIds.length === 0) return alert('Select incidents first.');
    const mitigationText = prompt('Enter resolution summary details:', 'Mitigated via automated EDR host policy.');
    if (mitigationText !== null) {
      selectedIds.forEach(id => resolveIncident(id, mitigationText));
      setSelectedIds([]);
      alert(`Resolved ${selectedIds.length} incidents.`);
    }
  };

  return (
    <PageTransition layout="table">
      <div className="soc-card" style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
        
        {/* Card Title Bar */}
        <div className="soc-card-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
            <span className="material-symbols-outlined" style={{ color: 'var(--color-primary)' }}>shield</span>
            <span className="text-label-caps">Security Alerts Command</span>
          </div>
          <div className="font-mono text-muted" style={{ fontSize: '10px' }}>Correlating live SIEM aggregation logs</div>
        </div>
        
        {/* Top Filters Grid */}
        <div className="alert-filter-bar">
          <div className="filter-group">
            {/* Text Search */}
            <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
              <input 
                type="text" 
                className="soc-input" 
                placeholder="Filter alerts, IPs, hostnames..." 
                value={searchText} 
                onChange={e => setSearchText(e.target.value)}
                style={{ width: '220px', paddingLeft: '24px' }} 
              />
              <span className="material-symbols-outlined" style={{ position: 'absolute', left: '6px', fontSize: '14px', color: 'var(--text-on-surface-variant)' }}>search</span>
            </div>
            
            {/* Severity Filter */}
            <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
              <span style={{ fontSize: '10px' }} className="text-muted">Severity:</span>
              <select 
                className="soc-select" 
                value={selectedSeverity} 
                onChange={e => setSelectedSeverity(e.target.value)}
              >
                <option value="ALL">ALL</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </div>
            
            {/* Status Filter */}
            <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
              <span style={{ fontSize: '10px' }} className="text-muted">Status:</span>
              <select 
                className="soc-select" 
                value={selectedStatus} 
                onChange={e => setSelectedStatus(e.target.value)}
              >
                <option value="ALL">ALL</option>
                <option value="active">ACTIVE</option>
                <option value="New">NEW</option>
                <option value="In Review">IN REVIEW</option>
                <option value="Escalated">ESCALATED</option>
                <option value="Pending">PENDING</option>
                <option value="Resolved">RESOLVED</option>
              </select>
            </div>
          </div>
          
          {/* Bulk Operations panel */}
          <div className="filter-group" style={{ borderLeft: '1px solid var(--outline-variant)', paddingLeft: 'var(--spacing-md)' }}>
            <span style={{ fontSize: '10px', fontWeight: 700, color: 'var(--color-primary)' }}>
              <span>{selectedIds.length}</span> Selected:
            </span>
            <button className="soc-btn" onClick={handleBulkAssign}>Assign Petrov</button>
            <button className="soc-btn" onClick={handleBulkEscalate}>Escalate L3</button>
            <button className="soc-btn" onClick={handleBulkResolve} style={{ color: 'var(--color-low)' }}>Resolve</button>
          </div>
        </div>
        
        {/* Primary Data Grid Table */}
        <div className="soc-table-wrapper" style={{ flex: 1, minHeight: '300px' }}>
          <table className="soc-table">
            <thead>
              <tr>
                <th style={{ width: '40px', textAlign: 'center' }}>
                  <input 
                    type="checkbox" 
                    checked={filteredIncidents.length > 0 && selectedIds.length === filteredIncidents.length}
                    onChange={e => handleSelectAll(e.target.checked)}
                    style={{ accentColor: 'var(--color-primary)' }} 
                  />
                </th>
                <th>INCIDENT ID</th>
                <th>SEVERITY</th>
                <th>THREAT DETECTION NAME</th>
                <th>RESOURCES / TRAFFIC ENTITIES</th>
                <th>TIMESTAMP</th>
                <th>ASSIGNEE</th>
                <th>STATUS</th>
                <th style={{ textAlign: 'right' }}>ACTIONS</th>
              </tr>
            </thead>
            <tbody>
              {filteredIncidents.length === 0 ? (
                <tr>
                  <td colSpan={9} style={{ textAlign: 'center', color: 'var(--text-on-surface-variant)', padding: 'var(--spacing-lg)' }}>
                    No records matched the selected intelligence filters.
                  </td>
                </tr>
              ) : (
                filteredIncidents.map(inc => (
                  <tr 
                    key={inc.id} 
                    className={`border-${inc.severity.toLowerCase()} align-middle`}
                    onClick={() => router.push(`/incidents?id=${inc.id}`)}
                    style={{ cursor: 'pointer' }}
                  >
                    <td style={{ width: '40px', textAlign: 'center' }} onClick={e => e.stopPropagation()}>
                      <input 
                        type="checkbox" 
                        checked={selectedIds.includes(inc.id)}
                        onChange={e => handleSelectRow(inc.id, e.target.checked)}
                        style={{ accentColor: 'var(--color-primary)' }} 
                      />
                    </td>
                    <td className="font-mono" style={{ color: 'var(--color-primary)', fontSize: '11px', fontWeight: 700 }}>{inc.id}</td>
                    <td>
                      <span className={`severity-badge ${inc.severity.toLowerCase()}`}>{inc.severity}</span>
                    </td>
                    <td>
                      <div style={{ fontWeight: 700, fontSize: '12.5px', color: 'var(--text-on-background)' }} className="alert-title-link">
                        {inc.title}
                      </div>
                      <div className="text-muted" style={{ fontSize: '10px', marginTop: '1px' }}>Asset: {inc.targetAsset}</div>
                    </td>
                    <td>
                      <div className="font-mono" style={{ fontSize: '11px' }}>
                        <div><span className="text-muted">Target:</span> {inc.targetIp}</div>
                        <div><span className="text-muted">Origin:</span> {inc.attackerIp}</div>
                      </div>
                    </td>
                    <td className="text-muted">{inc.detectedAt}</td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-xs)' }}>
                        <div style={{ width: '14px', height: '14px', borderRadius: '50%', backgroundColor: 'var(--bg-surface-container-highest)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '8px', fontWeight: 700 }}>
                          {inc.assignee === 'Unassigned' ? 'U' : inc.assignee.substring(0, 1)}
                        </div>
                        <span style={{ fontSize: '11px' }}>{inc.assignee}</span>
                      </div>
                    </td>
                    <td>
                      <span className={`status-badge ${inc.status.toLowerCase().replace(' ', '-')}`}>{inc.status}</span>
                    </td>
                    <td onClick={e => e.stopPropagation()} style={{ textAlign: 'right' }}>
                      <div style={{ display: 'flex', gap: '4px', justifyContent: 'flex-end' }}>
                        <button 
                          className="soc-btn action-investigate" 
                          onClick={() => router.push(`/investigations?id=${inc.id}`)}
                          title="Investigate Graph" 
                          style={{ padding: '3px 6px' }}
                        >
                          <span className="material-symbols-outlined" style={{ fontSize: '14px', color: 'var(--color-secondary)' }}>search_insights</span>
                        </button>
                        <button 
                          className="soc-btn action-details" 
                          onClick={() => router.push(`/incidents?id=${inc.id}`)}
                          title="View Details" 
                          style={{ padding: '3px 6px' }}
                        >
                          <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>open_in_new</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        
        {/* Pagination Footer */}
        <div className="table-pagination">
          <span className="text-muted" style={{ fontSize: '11px' }}>Showing <span id="page-count-val">{filteredIncidents.length}</span> incidents</span>
          <div style={{ display: 'flex', gap: '4px' }}>
            <button className="soc-btn" disabled style={{ padding: '2px 8px' }}>Previous</button>
            <button className="soc-btn" disabled style={{ padding: '2px 8px' }}>Next</button>
          </div>
        </div>
        
      </div>
    </PageTransition>
  );
}

export default function AlertsPage() {
  return (
    <Suspense fallback={<div className="text-muted font-mono" style={{ fontSize: '11px' }}>Initialising telemetry tables...</div>}>
      <AlertsContent />
    </Suspense>
  );
}
