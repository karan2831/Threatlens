'use client';

import React from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useSOCStore } from '@/lib/store';

export default function Sidebar() {
  const pathname = usePathname();
  const userRole = useSOCStore((state) => state.userRole);

  const navItems = [
    { name: 'Dashboard', path: '/dashboard', icon: 'dashboard', hint: '1' },
    { name: 'Alerts Center', path: '/alerts', icon: 'warning', hint: '2' },
    { name: 'Incident Details', path: '/incidents', icon: 'emergency_home', hint: '3' },
    { name: 'Investigation', path: '/investigations', icon: 'search_insights', hint: '4' },
    { name: 'Threat Intel', path: '/threat-intelligence', icon: 'insights', hint: '5' },
    { name: 'Assets Inventory', path: '/assets', icon: 'inventory_2', hint: '6' },
    { name: 'Security Reports', path: '/reports', icon: 'description', hint: '7' },
    { name: 'Data Connectors', path: '/connectors', icon: 'cable', hint: '8' },
    { name: 'Attack Simulators', path: '/simulations', icon: 'bug_report', hint: '9' },
    { name: 'Platform Operations', path: '/operations', icon: 'memory', hint: '10' },
    ...(userRole === 'Admin' ? [{ name: 'Settings', path: '/settings', icon: 'settings', hint: '0' }] : [])
  ];

  return (
    <aside className="sidebar">
      <div className="sidebar-logo">
        <div className="logo-icon">
          <span className="material-symbols-outlined" style={{ fontVariationSettings: "'FILL' 1" }}>security</span>
        </div>
        <div className="logo-text">
          <h1>THREATLENS</h1>
          <p>SOC NEXT v3.0</p>
        </div>
      </div>
      
      <nav className="sidebar-nav">
        {navItems.map(item => {
          const isActive = pathname === item.path || (item.path === '/dashboard' && pathname === '/');
          return (
            <Link key={item.path} href={item.path} className={`nav-item ${isActive ? 'active' : ''}`}>
              <span className="material-symbols-outlined">{item.icon}</span>
              <span className="text-label-caps">{item.name}</span>
              <span className="key-hint">{item.hint}</span>
            </Link>
          );
        })}
      </nav>
      
      <div className="sidebar-footer">
        <div className="footer-link">
          <span className="material-symbols-outlined" style={{ fontSize: '16px' }}>help</span>
          <span>Platform Support</span>
        </div>
        <div className="footer-link">
          <span className="material-symbols-outlined" style={{ fontSize: '16px' }}>menu_book</span>
          <span>API Documentation</span>
        </div>
      </div>
    </aside>
  );
}
