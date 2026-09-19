'use client';

import React, { useState, useEffect, useRef } from 'react';
import { useRouter } from 'next/navigation';
import { useSOCStore } from '../lib/store';

interface SearchModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export default function SearchModal({ isOpen, onClose }: SearchModalProps) {
  const router = useRouter();
  const [query, setQuery] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);
  const { incidents, assets, threatIntel } = useSOCStore();

  useEffect(() => {
    if (isOpen) {
      setQuery('');
      setTimeout(() => inputRef.current?.focus(), 80);
    }
  }, [isOpen]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  if (!isOpen) return null;

  const val = query.toLowerCase().trim();
  const matched: any[] = [];

  if (val) {
    // 1. Search Incidents records
    incidents.forEach(inc => {
      if (inc.title.toLowerCase().includes(val) || inc.id.toLowerCase().includes(val) || inc.targetIp.includes(val)) {
        matched.push({
          type: 'Incident',
          icon: 'emergency_home',
          title: inc.title,
          sub: `${inc.id} | Target: ${inc.targetIp}`,
          action: () => {
            router.push(`/incidents?id=${inc.id}`);
          }
        });
      }
    });

    // 2. Search Assets inventory
    assets.forEach(ast => {
      if (ast.name.toLowerCase().includes(val) || ast.ip.includes(val)) {
        matched.push({
          type: 'Asset',
          icon: 'computer',
          title: ast.name,
          sub: `${ast.type} | IP: ${ast.ip}`,
          action: () => {
            router.push(`/assets?name=${ast.name}`);
          }
        });
      }
    });

    // 3. Search Threat Intelligence hashes/IOCs
    threatIntel.iocs.forEach(ioc => {
      if (ioc.value.toLowerCase().includes(val) || ioc.threatType.toLowerCase().includes(val)) {
        matched.push({
          type: 'Threat IOC',
          icon: 'gpp_bad',
          title: ioc.threatType,
          sub: `${ioc.type}: ${ioc.value}`,
          action: () => {
            router.push(`/threat-intelligence`);
          }
        });
      }
    });
  }

  return (
    <div className="modal-overlay active" onClick={onClose} style={{ zIndex: 10000 }}>
      <div className="modal-content" onClick={e => e.stopPropagation()}>
        <div className="modal-header-search">
          <span className="material-symbols-outlined">search</span>
          <input
            type="text"
            className="modal-search-input"
            ref={inputRef}
            value={query}
            onChange={e => setQuery(e.target.value)}
            placeholder="Type to search alerts, assets, intelligence..."
          />
          <span className="text-muted" style={{ fontSize: '10px' }}>ESC to Close</span>
        </div>
        <div className="modal-search-results">
          {val === '' ? (
            <div className="text-center text-muted" style={{ padding: 'var(--spacing-lg) 0', fontSize: '11px' }}>
              Start typing to locate security records...
            </div>
          ) : matched.length === 0 ? (
            <div className="text-center text-muted" style={{ padding: 'var(--spacing-lg) 0', fontSize: '11px' }}>
              No correlated security entries located matching criteria.
            </div>
          ) : (
            matched.map((item, idx) => (
              <div
                key={idx}
                className="search-result-item"
                onClick={() => {
                  item.action();
                  onClose();
                }}
                style={{ cursor: 'pointer' }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
                  <span className="material-symbols-outlined text-muted" style={{ fontSize: '18px' }}>{item.icon}</span>
                  <div>
                    <div style={{ fontWeight: 700, color: 'var(--text-on-background)', fontSize: '12px' }}>{item.title}</div>
                    <div style={{ fontSize: '10px', color: 'var(--text-on-surface-variant)', marginTop: '1px' }}>{item.sub}</div>
                  </div>
                </div>
                <span className="severity-badge low" style={{ fontSize: '8px' }}>{item.type}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
