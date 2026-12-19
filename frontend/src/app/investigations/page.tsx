'use client';

import React, { useState, useEffect, useRef, useMemo, Suspense } from 'react';
import { useSearchParams } from 'next/navigation';
import { useSOCStore } from '@/lib/store';
import { PageTransition } from '@/components/SkeletonLoader';

interface CanvasNode {
  id: string;
  label: string;
  type: string;
  icon: string;
  x: number;
  y: number;
  radius: number;
  color: string;
  details?: any;
}

interface CanvasLink {
  source: string;
  target: string;
  label: string;
}

function InvestigationContent() {
  const searchParams = useSearchParams();
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const {
    investigations,
    activeInvestigationId,
    investigationGraph,
    investigationTimeline,
    investigationEvidence,
    actionHistory,
    fetchInvestigationsFromBackend,
    fetchInvestigationDetails,
    fetchActionHistory,
    triggerSOARAction,
    setActiveInvestigationId,
    authToken
  } = useSOCStore();

  const [selectedNode, setSelectedNode] = useState<CanvasNode | null>(null);
  const [queryText, setQueryText] = useState('');
  
  const [quarantinedAssets, setQuarantinedAssets] = useState<string[]>([]);
  const [blockedIps, setBlockedIps] = useState<string[]>([]);
  const [canvasDimensions, setCanvasDimensions] = useState<{ width: number; height: number }>({
    width: 700,
    height: 420
  });

  useEffect(() => {
    const updateDimensions = () => {
      const parent = canvasRef.current?.parentElement;
      if (parent) {
        const w = parent.clientWidth;
        const h = parent.clientHeight || 450;
        if (w > 0) {
          setCanvasDimensions(prev => (prev.width === w && prev.height === h ? prev : { width: w, height: h }));
        }
      }
    };

    updateDimensions();
    window.addEventListener('resize', updateDimensions);

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined' && canvasRef.current?.parentElement) {
      observer = new ResizeObserver(() => {
        updateDimensions();
      });
      observer.observe(canvasRef.current.parentElement);
    }

    return () => {
      window.removeEventListener('resize', updateDimensions);
      observer?.disconnect();
    };
  }, []);

  // 1. Initial Load: Fetch investigations & SOAR history
  useEffect(() => {
    if (!authToken) return;

    fetchInvestigationsFromBackend();
    fetchActionHistory();
  }, [fetchInvestigationsFromBackend, fetchActionHistory, authToken]);

  // 2. Select default investigation or respond to URL query parameter (?id=INV-xxx)
  useEffect(() => {
    const focusId = searchParams.get('id');
    if (focusId) {
      setActiveInvestigationId(focusId);
    } else if (investigations.length > 0 && !activeInvestigationId) {
      setActiveInvestigationId(investigations[0].id);
    }
  }, [searchParams, investigations, activeInvestigationId, setActiveInvestigationId]);

  // 3. Fetch graph details when active case switches
  useEffect(() => {
    if (activeInvestigationId) {
      fetchInvestigationDetails(activeInvestigationId);
      setSelectedNode(null);
    }
  }, [activeInvestigationId, fetchInvestigationDetails]);

  // 4. Position nodes beautifully on a Kill Chain sequence
  const positionedNodes: CanvasNode[] = useMemo(() => {
    if (!investigationGraph || !investigationGraph.nodes) return [];

    const STAGE_ORDER: Record<string, number> = {
      user: 0,
      host: 1,
      process: 2,
      ip: 3,
      alert: 4,
      incident: 5
    };

    const availableWidth = canvasDimensions.width > 0 ? canvasDimensions.width : 700;
    const availableHeight = canvasDimensions.height > 0 ? canvasDimensions.height : 380;

    // Responsive padding and spacing across the available width
    const leftPadding = Math.max(50, Math.min(80, availableWidth * 0.1));
    const rightPadding = Math.max(50, Math.min(80, availableWidth * 0.1));
    const usableWidth = Math.max(250, availableWidth - leftPadding - rightPadding);
    const totalStages = 5; // 6 stages indexed 0 to 5
    const step = usableWidth / totalStages;

    const typeCounts: Record<string, number> = {};

    return investigationGraph.nodes.map((node: any, index: number) => {
      const typeLower = (node.type || '').toLowerCase();
      const typeIndex = typeCounts[typeLower] || 0;
      typeCounts[typeLower] = typeIndex + 1;

      // Determine horizontal stage index (0 to 5 for the 6 Kill Chain phases)
      let stageIndex = index;
      if (typeLower in STAGE_ORDER) {
        stageIndex = STAGE_ORDER[typeLower];
      }

      let baseY = 190;
      let color = '#58a6ff'; // default primary
      let icon = '🌐';

      if (typeLower === 'user') {
        baseY = 200;
        color = '#30fb91'; // secondary green
        icon = '👤';
      } else if (typeLower === 'host') {
        baseY = 160;
        color = '#58a6ff'; // primary blue
        icon = '💻';
      } else if (typeLower === 'process') {
        baseY = 220;
        color = '#ffba42'; // warning orange
        icon = '⌨️';
      } else if (typeLower === 'ip') {
        baseY = 150;
        color = '#ec7a82'; // domain/IP pink
        icon = '🌐';
      } else if (typeLower === 'alert') {
        baseY = 220;
        color = '#F85149'; // critical red
        icon = '⚠️';
      } else if (typeLower === 'incident') {
        baseY = 170;
        color = '#ff4a5a'; // Incident red
        icon = '🚨';
      }

      const radius = node.type === 'Alert' || node.type === 'Incident' ? 24 : 20;

      // Calculate responsive x coordinate
      let x = leftPadding + (stageIndex * step);
      if (typeIndex > 0) {
        x += (typeIndex % 2 === 1 ? 1 : -1) * 15;
      }

      // Bound x strictly within [radius + 10, availableWidth - radius - 10]
      x = Math.max(radius + 10, Math.min(availableWidth - radius - 10, x));

      // Calculate bounded y coordinate
      let y = baseY + (typeIndex * 40);
      y = Math.max(radius + 15, Math.min(availableHeight - radius - 35, y));

      return {
        id: node.id,
        label: node.label,
        type: node.type,
        icon,
        x,
        y,
        radius,
        color,
        details: node.details
      };
    });
  }, [investigationGraph, canvasDimensions.width, canvasDimensions.height]);

  const positionedLinks: CanvasLink[] = useMemo(() => {
    if (!investigationGraph || !investigationGraph.relationships) return [];
    return investigationGraph.relationships.map((rel: any) => ({
      source: rel.source_id,
      target: rel.target_id,
      label: rel.type.replace(/_/g, ' ')
    }));
  }, [investigationGraph]);

  console.log('[Investigation Graph] nodes:', positionedNodes);
  console.log('[Investigation Graph] links:', positionedLinks);

  // Canvas Drawing & Interactive Telemetry Loop
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animFrameId: number;
    let signalOffset = 0;

    const resizeCanvas = () => {
      if (canvas.parentElement) {
        canvas.width = canvas.parentElement.clientWidth;
        canvas.height = canvas.parentElement.clientHeight || 450;
      }
    };

    resizeCanvas();
    console.log('[Canvas Diagnostic] canvas width:', canvas.width);
    console.log('[Canvas Diagnostic] canvas height:', canvas.height);
    console.log('[Canvas Diagnostic] parent width:', canvas.parentElement?.clientWidth);
    console.log('[Canvas Diagnostic] parent height:', canvas.parentElement?.clientHeight);
    console.log('[Canvas Diagnostic] positioned nodes:', positionedNodes);
    console.log('[Canvas Diagnostic] positioned links:', positionedLinks);
    window.addEventListener('resize', resizeCanvas);

    const drawGraph = () => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      console.log('[Canvas Diagnostic] drawGraph running:', {
        width: canvas.width,
        height: canvas.height,
        nodes: positionedNodes.length,
        links: positionedLinks.length
      });

      // 1. Draw connection link vectors
      positionedLinks.forEach(link => {
        const src = positionedNodes.find(n => n.id === link.source);
        const dst = positionedNodes.find(n => n.id === link.target);
        if (!src || !dst) return;

        const isHighlighted = selectedNode && (selectedNode.id === src.id || selectedNode.id === dst.id);

        ctx.beginPath();
        ctx.moveTo(src.x, src.y);
        ctx.lineTo(dst.x, dst.y);
        ctx.strokeStyle = isHighlighted ? 'rgba(88, 166, 255, 0.8)' : '#1b1f25';
        ctx.lineWidth = isHighlighted ? 2.5 : 1.5;
        ctx.stroke();

        // Signal telemetry crawl packets (microinteraction)
        ctx.save();
        ctx.strokeStyle = isHighlighted ? '#30fb91' : 'rgba(88, 166, 255, 0.3)';
        ctx.setLineDash([4, 12]);
        ctx.lineDashOffset = -signalOffset;
        ctx.stroke();
        ctx.restore();
      });

      signalOffset += 0.45;

      // 2. Draw circular entity nodes
      positionedNodes.forEach(node => {
        const isFocused = selectedNode && selectedNode.id === node.id;

        if (isFocused) {
          ctx.beginPath();
          ctx.arc(node.x, node.y, node.radius + 6, 0, 2 * Math.PI);
          ctx.fillStyle = 'rgba(88, 166, 255, 0.15)';
          ctx.fill();
          ctx.strokeStyle = 'rgba(88, 166, 255, 0.5)';
          ctx.lineWidth = 1.5;
          ctx.stroke();
        }

        ctx.beginPath();
        ctx.arc(node.x, node.y, node.radius, 0, 2 * Math.PI);
        ctx.fillStyle = '#0a0d13';
        ctx.fill();
        ctx.strokeStyle = node.color;
        ctx.lineWidth = isFocused ? 3 : 2;
        ctx.stroke();

        ctx.fillStyle = isFocused ? '#ffffff' : '#b2b8c4';
        ctx.font = 'bold 10px Inter, system-ui';
        ctx.textAlign = 'center';
        ctx.fillText(node.label, node.x, node.y + node.radius + 14);

        ctx.fillStyle = node.color;
        ctx.font = '12px Inter';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(node.icon, node.x, node.y);
      });

      animFrameId = requestAnimationFrame(drawGraph);
    };

    drawGraph();

    return () => {
      window.removeEventListener('resize', resizeCanvas);
      cancelAnimationFrame(animFrameId);
    };
  }, [selectedNode, positionedNodes, positionedLinks]);

  // Click handler to select node
  const handleCanvasClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const rect = canvas.getBoundingClientRect();
    const clickX = e.clientX - rect.left;
    const clickY = e.clientY - rect.top;

    let clicked: CanvasNode | null = null;
    for (let i = 0; i < positionedNodes.length; i++) {
      const node = positionedNodes[i];
      const dist = Math.sqrt((clickX - node.x) ** 2 + (clickY - node.y) ** 2);
      if (dist <= node.radius + 5) {
        clicked = node;
        break;
      }
    }

    setSelectedNode(clicked);
  };

  const executeQuery = () => {
    if (!queryText.trim()) return;
    const matched = positionedNodes.find(n => 
      n.label.toLowerCase().includes(queryText.toLowerCase()) || 
      n.type.toLowerCase() === queryText.toLowerCase()
    );

    if (matched) {
      setSelectedNode(matched);
    } else {
      alert(`No record matching "${queryText}" selector in this investigation.`);
    }
  };

  const handleIsolate = async (nodeName: string) => {
    const confirmIsolate = confirm(`WARNING: Trigger physical network isolation for host ${nodeName}? This drops routing across the subnet except telemetry channels.`);
    if (confirmIsolate) {
      const success = await triggerSOARAction('isolate', { target: nodeName });
      if (success) {
        setQuarantinedAssets(prev => [...prev, nodeName]);
        alert(`Isolation command issued via EDR. Asset ${nodeName} status updated to Isolated.`);
      }
    }
  };

  const handleBlockIp = async (ipAddress: string) => {
    const confirmBlock = confirm(`Deploy border firewall rule to block command-control IP ${ipAddress}?`);
    if (confirmBlock) {
      const success = await triggerSOARAction('block-ip', { target: ipAddress });
      if (success) {
        setBlockedIps(prev => [...prev, ipAddress]);
        alert(`Firewall block deployed. Egress/ingress to ${ipAddress} blacklisted.`);
      }
    }
  };

  const executePlaybook = async (playbookName: string) => {
    if (!activeInvestigationId) return;
    const confirmPb = confirm(`Initiate automated SOAR Playbook: ${playbookName}?`);
    if (confirmPb) {
      const payload: any = {
        playbook_name: playbookName,
        incident_id: activeInvestigationId
      };
      
      if (investigationGraph && investigationGraph.nodes) {
        const host = investigationGraph.nodes.find((n: any) => n.type === 'Host');
        const ip = investigationGraph.nodes.find((n: any) => n.type === 'IP');
        const user = investigationGraph.nodes.find((n: any) => n.type === 'User');
        if (host) payload.target_host = host.label;
        if (ip) payload.target_ip = ip.label;
        if (user) payload.target_user = user.label;
      }
      
      const success = await triggerSOARAction('playbook/run', payload);
      if (success) {
        alert(`Playbook ${playbookName} executed successfully! Timeline updated.`);
      }
    }
  };

  return (
    <PageTransition layout="split">
      <div className="investigation-layout">
        
        {/* Left Side: Graph visualizer and Investigations selector */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)', minWidth: 0 }}>
          
          {/* Active Case Selector */}
          <div className="soc-card">
            <div className="soc-card-header" style={{ justifyContent: 'space-between' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
                <span className="material-symbols-outlined" style={{ color: 'var(--color-primary)' }}>cases</span>
                <span className="text-label-caps">Active SOC Investigations</span>
              </div>
              <span className="status-indicator active font-mono" style={{ fontSize: '10px' }}>
                {investigations.length} Active Graph Cases
              </span>
            </div>
            <div className="soc-card-body" style={{ display: 'flex', gap: 'var(--spacing-sm)', overflowX: 'auto', padding: 'var(--spacing-sm)' }}>
              {investigations.length === 0 ? (
                <div className="text-muted font-mono" style={{ fontSize: '11px', padding: 'var(--spacing-sm)' }}>
                  Awaiting SIEM triggers for automated node graphing...
                </div>
              ) : (
                investigations.map((inv) => (
                  <button
                    key={inv.id}
                    onClick={() => setActiveInvestigationId(inv.id)}
                    className={`soc-btn font-mono ${activeInvestigationId === inv.id ? 'primary' : ''}`}
                    style={{
                      fontSize: '11px',
                      flexShrink: 0,
                      padding: '6px var(--spacing-md)',
                      border: activeInvestigationId === inv.id ? '1px solid var(--color-primary)' : '1px solid var(--outline-variant)',
                      backgroundColor: activeInvestigationId === inv.id ? 'rgba(88, 166, 255, 0.15)' : 'transparent',
                      color: activeInvestigationId === inv.id ? 'var(--color-primary)' : '#b2b8c4'
                    }}
                  >
                    <span className="material-symbols-outlined" style={{ fontSize: '13px' }}>
                      {inv.severity === 'CRITICAL' || inv.severity === 'HIGH' ? 'error' : 'info'}
                    </span>
                    {inv.id} ({inv.severity})
                  </button>
                ))
              )}
            </div>
          </div>

          {/* Interactive HTML5 Kill Chain Graph */}
          <div className="soc-card" style={{ flex: 1, display: 'flex', flexDirection: 'column', minWidth: 0 }}>
            <div className="soc-card-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
                <span className="material-symbols-outlined" style={{ color: 'var(--color-secondary)' }}>hub</span>
                <span className="text-label-caps">Attack Chain Correlation Graph Visualizer</span>
              </div>
              <div className="font-mono text-muted" style={{ fontSize: '10px' }}>
                Kill Chain Sequence Layout: LEFT to RIGHT
              </div>
            </div>
            
            <div className="graph-canvas-container" style={{ flex: 1, minHeight: '380px', position: 'relative', backgroundColor: '#06080c' }}>
              <canvas 
                ref={canvasRef} 
                className="graph-canvas" 
                onClick={handleCanvasClick}
                style={{ width: '100%', height: '100%', display: 'block', cursor: 'pointer' }}
              />
              
              {/* Graph Legend */}
              <div className="graph-legend" style={{ position: 'absolute', bottom: 'var(--spacing-sm)', left: 'var(--spacing-sm)', display: 'flex', flexWrap: 'wrap', gap: 'var(--spacing-sm)', background: 'rgba(10, 13, 19, 0.85)', padding: 'var(--spacing-xs) var(--spacing-sm)', borderRadius: 'var(--border-radius-sm)', border: '1px solid var(--outline-variant)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '10px' }}>
                  <div style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: '#30fb91' }}></div>
                  <span>User</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '10px' }}>
                  <div style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: '#58a6ff' }}></div>
                  <span>Host</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '10px' }}>
                  <div style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: '#ffba42' }}></div>
                  <span>Process</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '10px' }}>
                  <div style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: '#ec7a82' }}></div>
                  <span>IP Domain</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '10px' }}>
                  <div style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: '#F85149' }}></div>
                  <span>Alert/Incident</span>
                </div>
              </div>
              
              {/* HUD zoom resets */}
              <div className="graph-controls" style={{ position: 'absolute', bottom: 'var(--spacing-sm)', right: 'var(--spacing-sm)' }}>
                <button className="soc-btn" onClick={() => { setSelectedNode(null); setQueryText(''); }} style={{ padding: '4px' }} title="Reset Layout View">
                  <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>restart_alt</span>
                </button>
              </div>
            </div>
          </div>

          {/* Active Forensic Evidence Locker */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">Forensic Evidence Locker ({investigationEvidence.length} Trace Files)</span>
            </div>
            <div className="soc-card-body" style={{ padding: 0 }}>
              {investigationEvidence.length === 0 ? (
                <div className="text-center text-muted font-mono" style={{ fontSize: '11px', padding: 'var(--spacing-md)' }}>
                  No active forensic evidence files mapped for this investigation.
                </div>
              ) : (
                <table className="soc-table" style={{ fontSize: '11px' }}>
                  <thead>
                    <tr>
                      <th>EVIDENCE NAME</th>
                      <th>TYPE</th>
                      <th>DETAILS</th>
                      <th>TIMESTAMP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {investigationEvidence.map((ev: any) => (
                      <tr key={ev.id}>
                        <td style={{ fontWeight: 700, color: 'var(--color-primary)' }}>{ev.name}</td>
                        <td className="text-muted font-mono" style={{ fontSize: '10px' }}>{ev.type}</td>
                        <td style={{ fontSize: '10.5px' }}>{ev.details}</td>
                        <td className="font-mono text-muted" style={{ fontSize: '10px' }}>
                          {ev.timestamp.replace('T', ' ').substring(0, 19)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>

        </div>

        {/* Right Side: Entity Inspector & Chronological Timeline */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)', overflowY: 'auto' }}>
          
          {/* Tactical Search input */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">TACTICAL HUD SEARCH</span>
            </div>
            <div className="soc-card-body" style={{ display: 'flex', gap: 'var(--spacing-sm)', padding: 'var(--spacing-md) var(--spacing-sm)' }}>
              <input 
                type="text" 
                className="soc-input font-mono" 
                placeholder="Search label: 'miller', 'powershell', 'INV-1002'..." 
                value={queryText}
                onChange={e => setQueryText(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter') executeQuery(); }}
                style={{ flex: 1, fontSize: '11px', padding: '6px var(--spacing-sm)' }} 
              />
              <button className="soc-btn primary" onClick={executeQuery} style={{ padding: '6px var(--spacing-md)' }}>Query</button>
            </div>
          </div>

          {/* Interactive Entity details Panel */}
          <div className="soc-card" style={{ minHeight: '300px' }}>
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">Forensic Telemetry Inspector</span>
            </div>
            <div className="soc-card-body">
              {!selectedNode ? (
                <div className="text-center text-muted" style={{ padding: 'var(--spacing-lg) 0' }}>
                  <span className="material-symbols-outlined" style={{ fontSize: '32px', display: 'block', marginBottom: 'var(--spacing-sm)', color: 'var(--outline-variant)' }}>manage_search</span>
                  Select a node inside the correlation view to extract live reputation details.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-sm)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)', justifyContent: 'space-between' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
                      <span className={`severity-badge ${selectedNode.type === 'Alert' || selectedNode.type === 'Incident' ? 'critical' : 'medium'}`}>
                        {selectedNode.type.toUpperCase()}
                      </span>
                      <span className="font-mono" style={{ fontWeight: 700, fontSize: '12px' }}>{selectedNode.label}</span>
                    </div>
                  </div>

                  <div style={{ backgroundColor: '#0a0d13', border: '1px solid var(--outline-variant)', borderRadius: 'var(--border-radius-md)', padding: 'var(--spacing-sm)', marginTop: 'var(--spacing-xs)' }}>
                    {Object.entries(selectedNode.details || {}).map(([key, val]: any) => (
                      <div key={key} style={{ display: 'flex', justifyContent: 'space-between', fontSize: '10.5px', marginBottom: '4px' }}>
                        <span className="text-muted" style={{ textTransform: 'capitalize' }}>{key.replace(/_/g, ' ')}:</span>
                        <span className="font-mono" style={{ color: 'var(--color-primary)' }}>{String(val)}</span>
                      </div>
                    ))}
                  </div>

                  {/* Actions for assets and IPs */}
                  {selectedNode.type === 'IP' && (
                    <button 
                      className="soc-btn danger" 
                      onClick={() => handleBlockIp(selectedNode.label)} 
                      disabled={blockedIps.includes(selectedNode.label)}
                      style={{ marginTop: 'var(--spacing-sm)', justifyContent: 'center' }}
                    >
                      <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>block</span>
                      {blockedIps.includes(selectedNode.label) ? 'IP BLOCKED PERIMETER' : 'Block IP on Firewall'}
                    </button>
                  )}

                  {selectedNode.type === 'Host' && (
                    <button 
                      className="soc-btn" 
                      onClick={() => handleIsolate(selectedNode.label)}
                      disabled={quarantinedAssets.includes(selectedNode.label)}
                      style={{ 
                        marginTop: 'var(--spacing-sm)', 
                        borderColor: 'var(--color-critical)', 
                        color: quarantinedAssets.includes(selectedNode.label) ? '#ffffff' : 'var(--color-critical)', 
                        backgroundColor: quarantinedAssets.includes(selectedNode.label) ? 'var(--color-critical)' : 'transparent',
                        justifyContent: 'center' 
                      }}
                    >
                      <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>settings_ethernet</span>
                      {quarantinedAssets.includes(selectedNode.label) ? 'ENDPOINT ISOLATED' : 'Isolate Host from Subnet'}
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* SOAR Response Automation Panel */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">SOAR RESPONSE & ORCHESTRATION</span>
            </div>
            <div className="soc-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-md)' }}>
              <div>
                <span className="text-label-caps" style={{ fontSize: '10px', color: 'var(--color-primary)', display: 'block', marginBottom: 'var(--spacing-sm)' }}>PLAYBOOK TEMPLATES</span>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-sm)' }}>
                  <button className="soc-btn" onClick={() => executePlaybook('Brute Force')} style={{ justifyContent: 'space-between', padding: '6px 12px' }}>
                    <span>Brute Force Containment</span>
                    <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>play_circle</span>
                  </button>
                  <button className="soc-btn danger" onClick={() => executePlaybook('Ransomware')} style={{ justifyContent: 'space-between', padding: '6px 12px' }}>
                    <span>Ransomware Isolation</span>
                    <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>play_circle</span>
                  </button>
                  <button className="soc-btn" onClick={() => executePlaybook('C2 Beacon')} style={{ justifyContent: 'space-between', padding: '6px 12px', borderColor: '#ffba42', color: '#ffba42' }}>
                    <span>C2 Beacon Termination</span>
                    <span className="material-symbols-outlined" style={{ fontSize: '14px' }}>play_circle</span>
                  </button>
                </div>
              </div>

              <div>
                <span className="text-label-caps" style={{ fontSize: '10px', color: 'var(--text-on-surface-variant)', display: 'block', marginBottom: 'var(--spacing-sm)' }}>ACTION HISTORY</span>
                {actionHistory.length === 0 ? (
                   <div className="text-muted font-mono" style={{ fontSize: '10px' }}>No SOAR actions dispatched recently.</div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', maxHeight: '150px', overflowY: 'auto' }}>
                    {actionHistory.slice(0, 5).map((log: any) => (
                      <div key={log.id} style={{ display: 'flex', justifyContent: 'space-between', fontSize: '10px', padding: '4px', backgroundColor: 'var(--bg-surface-container-highest)', borderRadius: '4px' }}>
                        <div>
                          <span style={{ color: log.status === 'Success' ? 'var(--color-low)' : 'var(--color-critical)', fontWeight: 700, marginRight: '4px' }}>[{log.status.toUpperCase()}]</span>
                          <span className="text-muted">{log.action_type.replace('_', ' ')}</span>
                          <span style={{ color: 'var(--text-on-background)', marginLeft: '4px' }}>{log.target}</span>
                        </div>
                        <span className="font-mono text-muted">{log.timestamp.split('T')[1].substring(0, 8)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Chronological Attack Chain Timeline */}
          <div className="soc-card">
            <div className="soc-card-header">
              <span className="text-label-caps text-muted">Chronological Attack Chain Timeline</span>
            </div>
            <div className="soc-card-body" style={{ padding: 'var(--spacing-md)' }}>
              {investigationTimeline.length === 0 ? (
                <div className="text-center text-muted font-mono" style={{ fontSize: '11px' }}>
                  No timeline sequence correlated for this case.
                </div>
              ) : (
                <div className="incident-timeline" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-md)' }}>
                  {investigationTimeline.map((item, idx) => (
                    <div 
                      key={idx} 
                      className="timeline-item" 
                      style={{ 
                        display: 'flex', 
                        gap: 'var(--spacing-md)', 
                        fontSize: '11px',
                        borderLeft: '1px solid var(--outline-variant)',
                        paddingLeft: 'var(--spacing-md)',
                        position: 'relative'
                      }}
                    >
                      {/* Timeline dot */}
                      <div 
                        style={{
                          position: 'absolute',
                          left: '-6px',
                          top: '2px',
                          width: '11px',
                          height: '11px',
                          borderRadius: '50%',
                          backgroundColor: item.type === 'alert' ? 'var(--color-critical)' : 'var(--color-primary)',
                          border: '2px solid #06080c'
                        }}
                      />
                      
                      <div style={{ flex: 1 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '2px' }}>
                          <span className="font-mono text-muted" style={{ fontSize: '9.5px' }}>{item.time}</span>
                          <span className="text-muted font-mono" style={{ fontSize: '9px', textTransform: 'uppercase' }}>
                            {item.type}
                          </span>
                        </div>
                        <p style={{ lineHeight: 1.4 }}>{item.text}</p>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

        </div>

      </div>
    </PageTransition>
  );
}

export default function InvestigationPage() {
  return (
    <Suspense fallback={<div className="text-muted font-mono" style={{ fontSize: '11px', padding: 'var(--spacing-lg)' }}>Establishing socket telemetry graphs...</div>}>
      <InvestigationContent />
    </Suspense>
  );
}
