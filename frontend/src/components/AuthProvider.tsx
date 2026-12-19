'use client';

import React, { useEffect } from 'react';
import { SessionProvider, useSession } from 'next-auth/react';
import { useSOCStore } from '@/lib/store';
import { useRouter, usePathname } from 'next/navigation';

function SessionSyncer({ children }: { children: React.ReactNode }) {
  const { data: session, status } = useSession();
  const setAuthToken = useSOCStore((state) => state.setAuthToken);
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    if (status === 'loading') return; // Wait — do not act during session hydration

    if (status === 'authenticated' && session) {
      const user = session.user as any;
      const token = (session as any).accessToken || null;
      console.log(`[AuthProvider] Authenticated | token present: ${!!token}`);
      setAuthToken(token, user.role || null, user.username || null);
    } else if (status === 'unauthenticated') {
      console.log('[AuthProvider] Unauthenticated — clearing store token');
      setAuthToken(null, null, null);
      
      const isAuthPage = ['/login', '/unauthorized'].some(p => pathname === p || pathname?.startsWith(p + '/'));
      if (!isAuthPage) {
        console.log("redirect reason", "NextAuth session status is unauthenticated on protected page");
        router.replace('/login');
      }
    }
  }, [session, status, setAuthToken, router, pathname]);

  return <>{children}</>;
}

export default function AuthProvider({ children }: { children: React.ReactNode }) {
  return (
    // refetchInterval=0 disables automatic background polling that causes repeated /api/auth/session calls
    <SessionProvider refetchInterval={0} refetchOnWindowFocus={false}>
      <SessionSyncer>{children}</SessionSyncer>
    </SessionProvider>
  );
}
