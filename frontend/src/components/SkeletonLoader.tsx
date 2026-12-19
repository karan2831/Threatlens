'use client';

import React, { useState, useEffect } from 'react';

interface SkeletonProps {
  layout: 'dashboard' | 'table' | 'split' | 'generic';
}

export function SkeletonLoader({ layout }: SkeletonProps) {
  if (layout === 'dashboard') {
    return (
      <div className="skeleton-container">
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 'var(--spacing-gutter)' }}>
          <div className="skeleton-card"><div className="skeleton-bar title"></div><div className="skeleton-bar sub"></div><div className="skeleton-bar short"></div></div>
          <div className="skeleton-card"><div className="skeleton-bar title"></div><div className="skeleton-bar sub"></div><div className="skeleton-bar short"></div></div>
          <div className="skeleton-card"><div className="skeleton-bar title"></div><div className="skeleton-bar sub"></div><div className="skeleton-bar short"></div></div>
          <div className="skeleton-card"><div className="skeleton-bar title"></div><div className="skeleton-bar sub"></div><div className="skeleton-bar short"></div></div>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 'var(--spacing-gutter)', marginTop: 'var(--spacing-gutter)' }}>
          <div className="skeleton-card" style={{ minHeight: '200px' }}><div className="skeleton-bar title"></div><div className="skeleton-bar"></div><div className="skeleton-bar sub"></div></div>
          <div className="skeleton-card" style={{ minHeight: '200px' }}><div className="skeleton-bar title" style={{ width: '30%' }}></div><div className="skeleton-bar"></div><div className="skeleton-bar sub"></div><div className="skeleton-bar"></div></div>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 'var(--spacing-gutter)', marginTop: 'var(--spacing-gutter)' }}>
          <div className="skeleton-card" style={{ minHeight: '180px' }}><div className="skeleton-bar title"></div><div className="skeleton-bar"></div><div className="skeleton-bar sub"></div></div>
          <div className="skeleton-card" style={{ minHeight: '180px' }}><div className="skeleton-bar title"></div><div className="skeleton-bar"></div><div className="skeleton-bar sub"></div><div className="skeleton-bar"></div></div>
        </div>
      </div>
    );
  }

  if (layout === 'table') {
    return (
      <div className="skeleton-container">
        <div className="skeleton-card" style={{ minHeight: '80px', display: 'flex', alignItems: 'center', gap: '20px' }}>
          <div className="skeleton-bar" style={{ width: '25%', margin: 0 }}></div>
          <div className="skeleton-bar" style={{ width: '20%', margin: 0 }}></div>
          <div className="skeleton-bar" style={{ width: '20%', margin: 0 }}></div>
        </div>
        <div className="skeleton-card" style={{ flex: 1, minHeight: '380px' }}>
          <div className="skeleton-bar title" style={{ width: '30%' }}></div>
          <div className="skeleton-bar" style={{ height: '30px', marginBottom: '20px' }}></div>
          <div className="skeleton-bar"></div>
          <div className="skeleton-bar sub"></div>
          <div className="skeleton-bar"></div>
          <div className="skeleton-bar sub"></div>
          <div className="skeleton-bar"></div>
          <div className="skeleton-bar sub"></div>
        </div>
      </div>
    );
  }

  if (layout === 'split') {
    return (
      <div className="skeleton-container">
        <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 'var(--spacing-gutter)' }}>
          <div className="skeleton-card" style={{ minHeight: '480px' }}>
            <div className="skeleton-bar title" style={{ width: '40%' }}></div>
            <div className="skeleton-bar" style={{ height: '220px', backgroundColor: 'rgba(28,32,38,0.3)', marginBottom: '20px' }}></div>
            <div className="skeleton-bar"></div>
            <div className="skeleton-bar sub"></div>
            <div className="skeleton-bar"></div>
            <div className="skeleton-bar sub"></div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-gutter)' }}>
            <div className="skeleton-card" style={{ minHeight: '200px' }}><div className="skeleton-bar title"></div><div className="skeleton-bar"></div><div className="skeleton-bar sub"></div></div>
            <div className="skeleton-card" style={{ flex: 1 }}><div className="skeleton-bar title"></div><div className="skeleton-bar"></div><div className="skeleton-bar sub"></div></div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="skeleton-container">
      <div className="skeleton-card" style={{ minHeight: '220px' }}><div className="skeleton-bar title"></div><div className="skeleton-bar sub"></div><div className="skeleton-bar"></div></div>
      <div className="skeleton-card" style={{ minHeight: '220px' }}><div className="skeleton-bar title" style={{ width: '30%' }}></div><div className="skeleton-bar"></div><div className="skeleton-bar sub"></div></div>
    </div>
  );
}

interface PageTransitionProps {
  children: React.ReactNode;
  layout: 'dashboard' | 'table' | 'split' | 'generic';
}

export function PageTransition({ children, layout }: PageTransitionProps) {
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    const t = setTimeout(() => setLoading(false), 280);
    return () => clearTimeout(t);
  }, []);

  if (loading) {
    return <SkeletonLoader layout={layout} />;
  }

  return <>{children}</>;
}
