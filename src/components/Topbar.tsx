'use client';

import React from 'react';
import { signOut } from 'next-auth/react';
import { useSOCStore } from '../lib/store';

interface TopbarProps {
  onOpenSearch: () => void;
  onOpenNotifications: () => void;
}

export default function Topbar({ onOpenSearch, onOpenNotifications }: TopbarProps) {
  const { wsConnected, toggleWS, currentUser, notifications } = useSOCStore();
  const unreadCount = notifications.filter(n => n.unread).length;

  const handleSignOut = () => {
    signOut({ callbackUrl: '/login' });
  };

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="ws-status" style={{ cursor: 'pointer' }} onClick={toggleWS} title="Click to Pause/Resume Live WS Stream">
          <div className={`ws-dot ${wsConnected ? 'pulse' : 'offline'}`} style={{ backgroundColor: wsConnected ? 'var(--color-low)' : '#8B919D' }}></div>
          <span className="font-mono text-muted" style={{ fontSize: '10px', fontWeight: 700, textTransform: 'uppercase' }}>
            {wsConnected ? 'WS Live' : 'WS Paused'}
          </span>
        </div>
        
        <div className="search-box-wrapper" id="global-search-trigger" onClick={onOpenSearch} style={{ cursor: 'pointer' }}>
          <span className="material-symbols-outlined">search</span>
          <input type="text" className="search-input" placeholder="Search logs, incidents, assets... (Ctrl+K)" disabled style={{ cursor: 'pointer' }} />
          <span className="search-shortcut">Ctrl+K</span>
        </div>
      </div>
      
      <div className="topbar-right">
        <button className="topbar-icon-btn" id="feeds-btn" title="Feeds Status">
          <span className="material-symbols-outlined">sensors</span>
        </button>
        <button className="topbar-icon-btn" id="notification-btn" title="Notifications" onClick={onOpenNotifications} style={{ position: 'relative' }}>
          <span className="material-symbols-outlined">notifications</span>
          {unreadCount > 0 && <span className="badge-dot" id="notif-badge"></span>}
        </button>
        
        <div className="user-profile" id="user-profile-btn" style={{ display: 'flex', alignItems: 'center' }}>
          <div className="user-meta">
            <p className="user-name">{currentUser.name}</p>
            <p className="user-role">{currentUser.role}</p>
          </div>
          <img src={currentUser.avatar || 'https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&w=100&q=80'} alt={currentUser.name} className="user-avatar" />
          <button 
            className="topbar-icon-btn" 
            title="Log Out Secure Session" 
            onClick={handleSignOut} 
            style={{ marginLeft: '12px', color: '#fca5a5', opacity: 0.8, cursor: 'pointer' }}
          >
            <span className="material-symbols-outlined" style={{ fontSize: '18px' }}>logout</span>
          </button>
        </div>
      </div>
    </header>
  );
}
