'use client';

import React, { useState } from 'react';
import { usePathname } from 'next/navigation';
import Sidebar from './Sidebar';
import Topbar from './Topbar';
import SearchModal from './SearchModal';
import NotificationDrawer from './NotificationDrawer';
import { useKeyboardNav } from '@/hooks/useKeyboardNav';
import { useLiveTelemetry } from '@/hooks/useLiveTelemetry';

// Auth pages that should NOT initialize telemetry or show the shell UI
const AUTH_PATHS = ['/login', '/unauthorized'];

function AppShell({ children }: { children: React.ReactNode }) {
  const [searchOpen, setSearchOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);

  // Only safe to call once we know we're inside the dashboard shell
  useKeyboardNav();
  useLiveTelemetry();

  return (
    <div className="app-container">
      <Sidebar />

      <section className="main-shell">
        <Topbar
          onOpenSearch={() => setSearchOpen(true)}
          onOpenNotifications={() => setNotifOpen(true)}
        />

        <div style={{ flex: 1, overflow: 'auto', padding: 'var(--spacing-gutter)' }}>
          {children}
        </div>
      </section>

      <SearchModal
        isOpen={searchOpen}
        onClose={() => setSearchOpen(false)}
      />

      <NotificationDrawer
        isOpen={notifOpen}
        onClose={() => setNotifOpen(false)}
      />
    </div>
  );
}

export default function ClientLayout({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();

  // Auth pages: render bare — no telemetry, no shell, no API calls
  const isAuthPage = AUTH_PATHS.some((p) => pathname === p || pathname.startsWith(p + '/'));

  if (isAuthPage) {
    return <>{children}</>;
  }

  return <AppShell>{children}</AppShell>;
}
