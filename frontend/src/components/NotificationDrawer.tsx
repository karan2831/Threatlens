'use client';

import React from 'react';
import { useSOCStore } from '../lib/store';

interface NotificationDrawerProps {
  isOpen: boolean;
  onClose: () => void;
}

export default function NotificationDrawer({ isOpen, onClose }: NotificationDrawerProps) {
  const { notifications, clearNotifications } = useSOCStore();

  return (
    <>
      <div 
        className={`drawer-overlay ${isOpen ? 'active' : ''}`} 
        onClick={onClose} 
        style={{ zIndex: 9000 }}
      ></div>
      <div 
        className={`drawer ${isOpen ? 'active' : ''}`} 
        style={{ zIndex: 9001 }}
      >
        <div className="drawer-header">
          <span className="text-label-caps">Platform Alerts</span>
          <button
            className="soc-btn"
            onClick={() => {
              clearNotifications();
              onClose();
            }}
            style={{ padding: '2px 8px', fontSize: '9px' }}
          >
            Clear All
          </button>
        </div>
        <div className="drawer-body">
          {notifications.length === 0 ? (
            <div className="text-center text-muted" style={{ padding: 'var(--spacing-lg) 0', fontSize: '11px' }}>
              No active notification logs.
            </div>
          ) : (
            notifications.map(n => (
              <div key={n.id} className={`notification-item ${n.unread ? 'unread' : ''} ${n.type}`}>
                <p style={{ fontSize: '11.5px', fontWeight: n.unread ? 700 : 400, color: 'var(--text-on-background)' }}>
                  {n.text}
                </p>
                <div className="notification-time font-mono">{n.time}</div>
              </div>
            ))
          )}
        </div>
      </div>
    </>
  );
}
