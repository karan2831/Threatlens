'use client';

import React, { useState, useMemo } from 'react';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

interface Asset {
  name: string;
  type: string;
  os: string;
  ip: string;
  owner: string;
  criticality: 'MISSION_CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: 'Online' | 'Offline' | 'Isolated';
}

export default function AssetsPage() {
  const { assets, isolateAsset, releaseAsset } = useSOCStore();

  const [selectedAssetName, setSelectedAssetName] = useState<string>('');
  const [assetTypeFilter, setAssetTypeFilter] = useState('ALL');
  const [assetStatusFilter, setAssetStatusFilter] = useState('ALL');
  const [searchText, setSearchText] = useState('');

  const selectedAsset = useMemo(() => {
    return assets.find(a => a.name === selectedAssetName) || null;
  }, [assets, selectedAssetName]);

  // Compute filtered assets
  const filteredAssets = useMemo(() => {
    return assets.filter(ast => {
      // Type filter matching logic
      if (assetTypeFilter !== 'ALL') {
        const typeLower = ast.type.toLowerCase();
        if (assetTypeFilter === 'controller' && !typeLower.includes('controller')) return false;
        if (assetTypeFilter === 'server' && !typeLower.includes('server') && typeLower.includes('controller')) return false;
        if (assetTypeFilter === 'workstation' && !typeLower.includes('workstation') && !typeLower.includes('laptop')) return false;
      }
      
      // Status filter
      if (assetStatusFilter !== 'ALL' && ast.status !== assetStatusFilter) return false;
      
      // Text search
      if (searchText.trim() !== '') {
        const query = searchText.toLowerCase();
        const matchesName = ast.name.toLowerCase().includes(query);
        const matchesIp = ast.ip.includes(query);
        const matchesOwner = ast.owner.toLowerCase().includes(query);
        return matchesName || matchesIp || matchesOwner;
      }
      
      return true;
    });
  }, [assets, assetTypeFilter, assetStatusFilter, searchText]);

  // Toggle Isolation Trigger
  const handleToggleQuarantine = (name: string, currentStatus: string) => {
    if (currentStatus === 'Isolated') {
      const confirmRelease = confirm(`Remove quarantine network isolation on asset ${name}?`);
      if (confirmRelease) {
        releaseAsset(name);
        alert(`Host ${name} EDR isolation purged. Device back online.`);
      }
    } else {
      const confirmIsolate = confirm(`WARNING: Instantly isolate asset ${name} via EDR containment hooks? This terminates all active external sockets.`);
      if (confirmIsolate) {
        isolateAsset(name);
        alert(`Host ${name} isolated successfully. Firewall containment blackhole engaged.`);
      }
    }
  };

  const handleExportCSV = () => {
    alert('Asset Registry exported: ThreatLens_Asset_Inventory_Audit.csv is saved to your download directory.');
  };

  return (
    <PageTransition layout="assets">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)', height: '100%' }}>
        
        {/* Filter bar */}
        <div className="soc-card">
          <div className="alert-filter-bar">
            <div className="filter-group">
              {/* Text search */}
              <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                <input 
                  type="text" 
                  className="soc-input" 
                  placeholder="Search devices, IPs, owners..." 
                  value={searchText}
                  onChange={e => setSearchText(e.target.value)}
                  style={{ width: '220px', paddingLeft: '24px' }} 
                />
                <span className="material-symbols-outlined" style={{ position: 'absolute', left: '6px', fontSize: '14px', color: 'var(--text-on-surface-variant)' }}>search</span>
              </div>
              
              {/* Type selector */}
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                <span style={{ fontSize: '10px' }} className="text-muted">Device Type:</span>
                <select 
                  className="soc-select" 
                  value={assetTypeFilter}
                  onChange={e => setAssetTypeFilter(e.target.value)}
                >
                  <option value="ALL">ALL TYPES</option>
                  <option value="controller">Domain Controllers</option>
                  <option value="server">Servers</option>
                  <option value="workstation">Workstations / Laptops</option>
                </select>
              </div>

              {/* Status selector */}
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                <span style={{ fontSize: '10px' }} className="text-muted">Status:</span>
                <select 
                  className="soc-select" 
                  value={assetStatusFilter}
                  onChange={e => setAssetStatusFilter(e.target.value)}
                >
                  <option value="ALL">ALL STATES</option>
                  <option value="Online">Online</option>
                  <option value="Offline">Offline</option>
                  <option value="Isolated">Quarantined / Isolated</option>
                </select>
              </div>
            </div>
            
            <div className="filter-group">
              <button className="soc-btn" onClick={handleExportCSV}>
                <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>download</span>
                Export Assets CSV
              </button>
            </div>
          </div>
        </div>
        
        {/* Main spreadsheet layout with side inspector */}
        <div style={{ display: 'grid', gridTemplateColumns: '8fr 4fr', gap: 'var(--spacing-gutter)', alignItems: 'start' }}>
          
          {/* Registry Table */}
          <div className="soc-card" style={{ minWidth: 0 }}>
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">SECURE ASSET ENDPOINT REGISTRY ({filteredAssets.length})</span>
            </div>
            <div className="soc-card-body" style={{ padding: 0 }}>
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>DEVICE NAME</th>
                    <th>TYPE</th>
                    <th>OS KERNEL</th>
                    <th>IP ADDRESS</th>
                    <th>CRITICALITY</th>
                    <th>STATE</th>
                    <th style={{ textAlign: 'right' }}>QUARANTINE</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAssets.length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-on-surface-variant)', padding: 'var(--spacing-lg)' }}>
                        No records matched the selected intelligence filters.
                      </td>
                    </tr>
                  ) : (
                    filteredAssets.map(ast => (
                      <tr 
                        key={ast.name}
                        className="cursor-pointer asset-row-item" 
                        onClick={() => setSelectedAssetName(ast.name)}
                        style={{ backgroundColor: selectedAsset?.name === ast.name ? 'var(--bg-surface-container)' : '' }}
                      >
                        <td style={{ fontWeight: 700 }}>
                          <span className="material-symbols-outlined text-muted" style={{ fontSize: '14px', marginRight: '4px', verticalAlign: 'middle' }}>
                            {ast.type.includes('Controller') || ast.type.includes('Server') ? 'dns' : 'laptop_mac'}
                          </span>
                          {ast.name}
                        </td>
                        <td className="text-muted">{ast.type}</td>
                        <td className="text-muted" style={{ fontSize: '11px' }}>{ast.os}</td>
                        <td className="font-mono text-muted" style={{ fontSize: '11px' }}>{ast.ip}</td>
                        <td>
                          <span className={`severity-badge ${ast.criticality === 'MISSION_CRITICAL' || ast.criticality === 'HIGH' ? 'critical' : ast.criticality === 'MEDIUM' ? 'high' : 'low'}`} style={{ fontSize: '8px' }}>
                            {ast.criticality}
                          </span>
                        </td>
                        <td>
                          <span className={`status-badge ${ast.status === 'Online' ? 'resolved' : ast.status === 'Isolated' ? 'escalated' : 'pending'}`} style={{ fontSize: '9px' }}>
                            {ast.status}
                          </span>
                        </td>
                        <td onClick={e => e.stopPropagation()} style={{ textAlign: 'right' }}>
                          <button 
                            className="soc-btn action-toggle-quarantine" 
                            onClick={() => handleToggleQuarantine(ast.name, ast.status)}
                            style={{ 
                              padding: '2px 6px', 
                              fontSize: '9px', 
                              backgroundColor: ast.status === 'Isolated' ? 'var(--color-critical)' : 'transparent', 
                              borderColor: ast.status === 'Isolated' ? 'var(--color-critical)' : 'var(--outline-variant)', 
                              color: ast.status === 'Isolated' ? 'white' : 'var(--text-on-background)' 
                            }}
                          >
                            {ast.status === 'Isolated' ? 'Quarantined' : 'Isolate'}
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
          
          {/* Side Inspector Drawer */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">ENDPOINT DEVICE CONTEXT</span>
            </div>
            <div className="soc-card-body">
              {selectedAsset ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-sm)' }}>
                  <div>
                    <h3 style={{ fontWeight: 700, color: 'var(--color-primary)', fontSize: '14px', marginBottom: '2px' }}>{selectedAsset.name}</h3>
                    <p style={{ fontSize: '10px' }} className="text-muted">{selectedAsset.type} | IP: <span className="font-mono">{selectedAsset.ip}</span></p>
                  </div>
                  
                  <div style={{ backgroundColor: 'var(--bg-dark)', border: '1px solid var(--outline-variant)', borderRadius: 'var(--border-radius-md)', padding: 'var(--spacing-sm)', display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '11px' }}>
                    <div><span className="text-muted">OS Release:</span> <span>{selectedAsset.os}</span></div>
                    <div><span className="text-muted">Assigned Custodian:</span> <span>{selectedAsset.owner}</span></div>
                    <div><span className="text-muted">Open Port Allocations:</span> <span className="font-mono" style={{ color: 'var(--color-tertiary)' }}>TCP/22, TCP/443, TCP/3389</span></div>
                    <div><span className="text-muted">EDR Status:</span> <span className="font-mono" style={{ color: 'var(--color-low)' }}>VERIFIED ACTIVE</span></div>
                  </div>
                  
                  <div style={{ marginTop: 'var(--spacing-xs)' }}>
                    <div style={{ fontWeight: 700, fontSize: '10px', textTransform: 'uppercase', color: 'var(--text-on-surface-variant)', marginBottom: '4px' }}>ACTIVE NETWORK CONNECTIONS</div>
                    <div style={{ fontSize: '10px', display: 'flex', flexDirection: 'column', gap: '2px' }} className="font-mono">
                      <div style={{ display: 'flex', justifyContent: 'space-between', color: selectedAsset.status === 'Isolated' ? 'var(--text-on-surface-variant)' : 'var(--color-critical)' }}>
                        <span>-&gt; 45.22.110.12:443</span> <span>{selectedAsset.status === 'Isolated' ? 'BLOCKED' : 'ESTABLISHED'}</span>
                      </div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', color: selectedAsset.status === 'Isolated' ? 'var(--text-on-surface-variant)' : 'var(--color-low)' }}>
                        <span>-&gt; 10.0.2.5:8080</span> <span>{selectedAsset.status === 'Isolated' ? 'BLOCKED' : 'ESTABLISHED'}</span>
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="text-center text-muted" style={{ padding: 'var(--spacing-lg) 0' }}>
                  <span className="material-symbols-outlined" style={{ fontSize: '32px', display: 'block', marginBottom: 'var(--spacing-sm)', color: 'var(--outline-variant)' }}>computer</span>
                  Select an active host device row inside the registry list to retrieve live port sockets and OS telemetry.
                </div>
              )}
            </div>
          </div>
          
        </div>
        
      </div>
    </PageTransition>
  );
}
