'use client';

import React from 'react';
import { useRouter } from 'next/navigation';
import { signOut } from 'next-auth/react';

export default function UnauthorizedPage() {
  const router = useRouter();

  return (
    <div className="unauth-screen-wrapper">
      <style jsx global>{`
        .unauth-screen-wrapper {
          min-height: 100vh;
          display: flex;
          align-items: center;
          justify-content: center;
          background: radial-gradient(circle at center, #0f172a 0%, #020617 100%);
          padding: 24px;
          color: #f8fafc;
          font-family: var(--font-primary, 'Outfit', 'Inter', sans-serif);
        }
        .unauth-card {
          width: 100%;
          max-width: 500px;
          background: rgba(15, 23, 42, 0.4);
          backdrop-filter: blur(16px);
          border: 1px solid rgba(239, 68, 68, 0.2);
          border-radius: 12px;
          padding: 40px;
          box-shadow: 0 20px 40px rgba(0, 0, 0, 0.7), 0 0 50px rgba(239, 68, 68, 0.05);
          text-align: center;
          position: relative;
        }
        .unauth-card::before {
          content: '';
          position: absolute;
          top: 0;
          left: 0;
          right: 0;
          height: 3px;
          background: linear-gradient(90deg, #ef4444, #f59e0b, #ef4444);
        }
        .warning-icon {
          font-size: 60px;
          color: #ef4444;
          margin-bottom: 20px;
          animation: pulse 2s infinite;
        }
        @keyframes pulse {
          0% { transform: scale(1); opacity: 1; }
          50% { transform: scale(1.05); opacity: 0.8; }
          100% { transform: scale(1); opacity: 1; }
        }
        .unauth-title {
          font-size: 20px;
          font-weight: 800;
          text-transform: uppercase;
          letter-spacing: 0.1em;
          color: #ef4444;
          margin-bottom: 12px;
        }
        .unauth-subtitle {
          color: #e2e8f0;
          font-weight: 600;
          font-size: 14px;
          margin-bottom: 16px;
        }
        .unauth-desc {
          color: #94a3b8;
          font-size: 13px;
          line-height: 1.6;
          margin-bottom: 30px;
          background: rgba(3, 7, 18, 0.4);
          padding: 16px;
          border-radius: 6px;
          border: 1px solid rgba(255, 255, 255, 0.03);
        }
        .action-buttons {
          display: flex;
          gap: 12px;
          justify-content: center;
        }
        .back-btn {
          background: rgba(30, 41, 59, 0.8);
          border: 1px solid rgba(148, 163, 184, 0.2);
          color: #e2e8f0;
          font-weight: 600;
          font-size: 13px;
          padding: 10px 20px;
          border-radius: 6px;
          cursor: pointer;
          transition: all 0.2s;
        }
        .back-btn:hover {
          background: rgba(56, 189, 248, 0.1);
          border-color: #38bdf8;
          color: #38bdf8;
        }
        .reauth-btn {
          background: linear-gradient(135deg, #0284c7 0%, #4f46e5 100%);
          color: white;
          font-weight: 600;
          font-size: 13px;
          padding: 10px 20px;
          border-radius: 6px;
          border: none;
          cursor: pointer;
          transition: all 0.2s;
        }
        .reauth-btn:hover {
          filter: brightness(1.1);
          box-shadow: 0 0 15px rgba(56, 189, 248, 0.2);
        }
      `}</style>

      <div className="unauth-card">
        <div className="warning-icon">⚠️</div>
        <h1 className="unauth-title">Security Violation</h1>
        <div className="unauth-subtitle">Access Clearance Mismatch</div>
        
        <p className="unauth-desc">
          Your active security role profile does not carry the cryptographic clearance
          required to access this workspace. This incident has been logged inside the
          centralized SIEM backend audit trail.
        </p>

        <div className="action-buttons">
          <button onClick={() => router.push('/dashboard')} className="back-btn">
            Return to Dashboard
          </button>
          <button 
            onClick={() => {
              console.log("redirect reason", "Operator requested re-authentication from unauthorized page");
              signOut({ callbackUrl: '/login' });
            }} 
            className="reauth-btn"
          >
            Authenticate Operator
          </button>
        </div>
      </div>
    </div>
  );
}
