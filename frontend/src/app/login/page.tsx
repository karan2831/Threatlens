'use client';

import React, { useState } from 'react';
import { signIn } from 'next-auth/react';

export default function LoginPage() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username || !password) return;

    setLoading(true);
    setError(null);

    try {
      const result = await signIn('credentials', {
        username,
        password,
        redirect: false,
      });

      if (result?.error) {
        if (result.code === 'backend_unavailable') {
          setError('SIEM ERROR: Unable to reach the FastAPI authentication gateway (port 8000). Ensure the backend service is running.');
        } else if (result.code === 'account_disabled') {
          setError('ACCESS DENIED: Operator security account is deactivated.');
        } else {
          setError('ACCESS DENIED: Invalid operational credentials or authorization token.');
        }
      } else if (!result?.ok) {
        setError('ACCESS DENIED: Invalid operational credentials or authorization token.');
      } else {
        // Full navigation guarantees AuthProvider hydrates with the freshly issued session cookie
        window.location.assign('/dashboard');
      }
    } catch (err) {
      console.error(err);
      setError('SIEM ERROR: Connection timeout to the FastAPI authentication gateway.');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickSelect = (user: string, pass: string) => {
    setUsername(user);
    setPassword(pass);
  };

  return (
    <div className="login-screen-wrapper">
      <style jsx global>{`
        .login-screen-wrapper {
          min-height: 100vh;
          display: flex;
          align-items: center;
          justify-content: center;
          background: radial-gradient(circle at center, #0f172a 0%, #020617 100%);
          padding: 24px;
          color: #f8fafc;
          font-family: var(--font-primary, 'Outfit', 'Inter', sans-serif);
        }
        .login-card {
          width: 100%;
          max-width: 440px;
          background: rgba(3, 7, 18, 0.7);
          backdrop-filter: blur(16px);
          border: 1px solid rgba(56, 189, 248, 0.15);
          border-radius: 12px;
          padding: 36px;
          box-shadow: 0 20px 40px rgba(0, 0, 0, 0.6), 0 0 50px rgba(56, 189, 248, 0.05);
          position: relative;
          overflow: hidden;
        }
        .login-card::before {
          content: '';
          position: absolute;
          top: 0;
          left: 0;
          right: 0;
          height: 3px;
          background: linear-gradient(90deg, #38bdf8, #818cf8, #38bdf8);
        }
        .login-header {
          text-align: center;
          margin-bottom: 28px;
        }
        .logo-box {
          font-size: 28px;
          font-weight: 800;
          letter-spacing: 0.05em;
          color: #fff;
          display: flex;
          align-items: center;
          justify-content: center;
          gap: 8px;
          margin-bottom: 8px;
        }
        .logo-box span {
          background: linear-gradient(135deg, #38bdf8 0%, #818cf8 100%);
          -webkit-background-clip: text;
          -webkit-text-fill-color: transparent;
        }
        .logo-subtitle {
          color: #94a3b8;
          font-size: 13px;
          letter-spacing: 0.1em;
          text-transform: uppercase;
        }
        .form-group {
          margin-bottom: 20px;
        }
        .form-label {
          display: block;
          font-size: 11px;
          font-weight: 600;
          text-transform: uppercase;
          letter-spacing: 0.07em;
          color: #38bdf8;
          margin-bottom: 6px;
        }
        .form-input {
          width: 100%;
          background: rgba(15, 23, 42, 0.8);
          border: 1px solid rgba(148, 163, 184, 0.2);
          border-radius: 6px;
          padding: 12px 14px;
          color: #fff;
          font-size: 14px;
          transition: all 0.2s;
          outline: none;
        }
        .form-input:focus {
          border-color: #38bdf8;
          box-shadow: 0 0 10px rgba(56, 189, 248, 0.15);
        }
        .auth-error {
          background: rgba(239, 68, 68, 0.1);
          border: 1px solid rgba(239, 68, 68, 0.3);
          border-radius: 6px;
          color: #fca5a5;
          font-size: 13px;
          padding: 12px;
          margin-bottom: 20px;
          line-height: 1.4;
          text-align: center;
        }
        .submit-btn {
          width: 100%;
          background: linear-gradient(135deg, #0284c7 0%, #4f46e5 100%);
          color: white;
          font-weight: 600;
          font-size: 14px;
          padding: 12px;
          border-radius: 6px;
          border: none;
          cursor: pointer;
          transition: all 0.2s;
          letter-spacing: 0.05em;
          text-transform: uppercase;
        }
        .submit-btn:hover:not(:disabled) {
          filter: brightness(1.1);
          box-shadow: 0 0 15px rgba(56, 189, 248, 0.2);
        }
        .submit-btn:disabled {
          opacity: 0.6;
          cursor: not-allowed;
        }
        .personnel-presets {
          margin-top: 24px;
          border-top: 1px dashed rgba(148, 163, 184, 0.15);
          padding-top: 20px;
        }
        .presets-title {
          font-size: 10px;
          font-weight: 700;
          color: #64748b;
          text-transform: uppercase;
          letter-spacing: 0.1em;
          margin-bottom: 12px;
          text-align: center;
        }
        .presets-grid {
          display: grid;
          grid-template-columns: repeat(3, 1fr);
          gap: 8px;
        }
        .preset-btn {
          background: rgba(30, 41, 59, 0.5);
          border: 1px solid rgba(148, 163, 184, 0.1);
          border-radius: 4px;
          padding: 8px 4px;
          font-size: 11px;
          color: #94a3b8;
          cursor: pointer;
          transition: all 0.2s;
          text-align: center;
        }
        .preset-btn:hover {
          background: rgba(56, 189, 248, 0.1);
          border-color: rgba(56, 189, 248, 0.3);
          color: #38bdf8;
        }
        .preset-role {
          font-size: 9px;
          color: #64748b;
          display: block;
          margin-top: 2px;
        }
      `}</style>

      <div className="login-card">
        <div className="login-header">
          <div className="logo-box">
            🛡️ <span>ThreatLens</span>
          </div>
          <div className="logo-subtitle">SOC Operations Gateway</div>
        </div>

        {error && <div className="auth-error">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label">OPERATOR USERNAME</label>
            <input
              type="text"
              className="form-input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g. petrov"
              required
              disabled={loading}
              autoFocus
            />
          </div>

          <div className="form-group">
            <label className="form-label">CLEARANCE PASSWORD</label>
            <input
              type="password"
              className="form-input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
              required
              disabled={loading}
            />
          </div>

          <button type="submit" className="submit-btn" disabled={loading}>
            {loading ? 'AUTHORIZING SESSION...' : 'ESTABLISH SECURE LINK'}
          </button>
        </form>

        <div className="personnel-presets">
          <div className="presets-title">Operational Roles Directory</div>
          <div className="presets-grid">
            <button
              onClick={() => handleQuickSelect('miller', 'MillerAnalyst2026!')}
              className="preset-btn"
              type="button"
            >
              miller
              <span className="preset-role">SOC Analyst</span>
            </button>
            <button
              onClick={() => handleQuickSelect('chen', 'ChenLeadTriage2026!')}
              className="preset-btn"
              type="button"
            >
              chen
              <span className="preset-role">Team Lead</span>
            </button>
            <button
              onClick={() => handleQuickSelect('petrov', 'PetrovSecure2026!')}
              className="preset-btn"
              type="button"
            >
              petrov
              <span className="preset-role">Admin</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
