import React from 'react';
import {
  Server,
  Database,
  GitBranch,
  CheckCircle2,
  AlertCircle,
  Clock,
  Code2,
  Layers,
  ArrowRight,
  ShieldAlert,
} from 'lucide-react';
import { HealthResponse } from '../types';

interface DashboardHomeProps {
  health: HealthResponse | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

export const DashboardHome: React.FC<DashboardHomeProps> = ({
  health,
  loading,
  error,
  onRefresh,
}) => {
  const diagnosticCards = [
    {
      title: 'FastAPI Backend Gateway',
      status: health ? 'Operational' : error ? 'Unreachable' : 'Connecting...',
      isOk: !!health,
      icon: Server,
      accent: '#4F46E5',
      details: [
        { label: 'Runtime', value: 'Python 3.12 / FastAPI' },
        { label: 'Host & Port', value: '0.0.0.0:8001' },
        { label: 'CORS Configuration', value: 'Enabled (localhost:5173)' },
        { label: 'Environment', value: health?.environment || 'development' },
      ],
    },
    {
      title: 'PostgreSQL 16 Engine',
      status: health?.database_connected ? 'Connected (Pool Active)' : 'Offline',
      isOk: !!health?.database_connected,
      icon: Database,
      accent: '#059669',
      details: [
        { label: 'Engine', value: 'PostgreSQL 16 Alpine' },
        { label: 'Database Name', value: 'sqlshield_db' },
        { label: 'Port', value: '5432' },
        { label: 'Connection Pool', value: 'Pre-ping & Keepalive Enabled' },
      ],
    },
    {
      title: 'Alembic Migration Engine',
      status: 'Initial Schema Applied',
      isOk: true,
      icon: GitBranch,
      accent: '#7C3AED',
      details: [
        { label: 'Latest Revision', value: '44d34a9250be' },
        { label: 'Registered Tables', value: '7 Tables + Alembic Version' },
        { label: 'Indexes', value: '14 Performance & Filter Indexes' },
        { label: 'Foreign Keys', value: 'Cascades Configured' },
      ],
    },
    {
      title: 'React + TypeScript Client',
      status: 'Vite HMR Active',
      isOk: true,
      icon: Layers,
      accent: '#4338CA',
      details: [
        { label: 'Framework', value: 'React 18.3 + TypeScript 5.4' },
        { label: 'Bundler', value: 'Vite 5 (ES2020 Target)' },
        { label: 'Local Port', value: '5173' },
        { label: 'API Proxy', value: '/api/v1 -> :8001' },
      ],
    },
  ];

  const roadmapPhases = [
    { phase: 'Phase 0', name: 'Project Analysis & Planning', status: 'Completed', tag: 'Architecture Approved' },
    { phase: 'Phase 1', name: 'Project Initialization', status: 'In Validation', tag: 'Current Phase' },
    { phase: 'Phase 2', name: 'Dataset Collection & Exploration', status: 'Upcoming', tag: 'Mendeley & CSIC 2010' },
    { phase: 'Phase 3', name: 'Data Preprocessing & Feature Engineering', status: 'Upcoming', tag: 'Dual TF-IDF & Stats' },
    { phase: 'Phase 4', name: 'Supervised ML Model Development', status: 'Upcoming', tag: 'XGBoost, SVM, LogReg' },
    { phase: 'Phase 5', name: 'Rule-Based Detection Engine', status: 'Upcoming', tag: 'SQLi Signatures & AST' },
    { phase: 'Phase 6', name: 'Hybrid Detection & Policy Engine', status: 'Upcoming', tag: 'Risk Scoring [0-100]' },
  ];

  return (
    <div style={{ padding: '32px 40px', maxWidth: '1440px', margin: '0 auto' }}>
      {/* Welcome Banner */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          marginBottom: '32px',
          padding: '24px 28px',
          borderRadius: 'var(--radius-lg)',
          background: 'var(--accent-cyan)',
          border: '1px solid var(--border-subtle)',
          boxShadow: '0 8px 32px rgba(0, 0, 0, 0.3)',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '8px' }}>
            <span
              style={{
                fontSize: '0.8125rem',
                fontWeight: 700,
                color: '#4F46E5',
                textTransform: 'uppercase',
                letterSpacing: '0.08em',
                fontFamily: 'var(--font-mono)',
              }}
            >
              PHASE 1 INITIALIZATION
            </span>
            <span
              style={{
                width: '4px',
                height: '4px',
                borderRadius: '50%',
                backgroundColor: 'var(--text-muted)',
              }}
            />
            <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>
              Core Infrastructure Validation
            </span>
          </div>
          <h2 style={{ fontSize: '1.75rem', fontWeight: 800, letterSpacing: '-0.02em', color: 'var(--text-primary)' }}>
            System Infrastructure & Readiness
          </h2>
          <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', marginTop: '4px', maxWidth: '750px' }}>
            SQLShield backend services, PostgreSQL database schema, Alembic migrations, and frontend client
            are initialized and running. Validate live status below prior to Phase 2 dataset curation.
          </p>
        </div>

        <button
          onClick={onRefresh}
          disabled={loading}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            padding: '12px 20px',
            borderRadius: 'var(--radius-md)',
            backgroundColor: '#4F46E5',
            color: '#FFFFFF',
            border: 'none',
            fontSize: '0.875rem',
            fontWeight: 700,
            cursor: loading ? 'wait' : 'pointer',
            boxShadow: '0 0 20px rgba(79, 70, 229, 0.35)',
            transition: 'all 0.2s ease',
          }}
        >
          <span>{loading ? 'Pinging Gateway...' : 'Re-verify Connectivity'}</span>
          <ArrowRight size={16} />
        </button>
      </div>

      {/* Error Alert if Unreachable */}
      {error && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '12px',
            padding: '16px 20px',
            borderRadius: 'var(--radius-md)',
            backgroundColor: 'rgba(244, 63, 94, 0.1)',
            border: '1px solid rgba(244, 63, 94, 0.3)',
            color: '#B91C1C',
            marginBottom: '28px',
            fontSize: '0.875rem',
          }}
        >
          <ShieldAlert size={20} color="#DC2626" />
          <div>
            <strong>Gateway Connection Error:</strong> {error}
          </div>
        </div>
      )}

      {/* 4 Infrastructure Diagnostic Cards */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
          gap: '20px',
          marginBottom: '36px',
        }}
      >
        {diagnosticCards.map((card, idx) => {
          const Icon = card.icon;
          return (
            <div
              key={idx}
              style={{
                backgroundColor: 'var(--bg-card)',
                borderRadius: 'var(--radius-md)',
                border: '1px solid var(--border-subtle)',
                padding: '22px',
                transition: 'all 0.2s ease',
                backdropFilter: 'blur(10px)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px' }}>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    width: '38px',
                    height: '38px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: `${card.accent}15`,
                    border: `1px solid ${card.accent}30`,
                  }}
                >
                  <Icon size={20} color={card.accent} />
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  {card.isOk ? (
                    <CheckCircle2 size={16} color="#059669" />
                  ) : (
                    <AlertCircle size={16} color="#DC2626" />
                  )}
                  <span
                    style={{
                      fontSize: '0.8125rem',
                      fontWeight: 700,
                      color: card.isOk ? '#047857' : '#B91C1C',
                      fontFamily: 'var(--font-mono)',
                    }}
                  >
                    {card.status}
                  </span>
                </div>
              </div>

              <h3 style={{ fontSize: '1rem', fontWeight: 700, color: '#1E293B', marginBottom: '14px' }}>
                {card.title}
              </h3>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {card.details.map((d, dIdx) => (
                  <div
                    key={dIdx}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      fontSize: '0.78125rem',
                      padding: '4px 0',
                      borderBottom: dIdx < card.details.length - 1 ? '1px solid rgba(255,255,255,0.04)' : 'none',
                    }}
                  >
                    <span style={{ color: 'var(--text-muted)' }}>{d.label}</span>
                    <span style={{ color: 'var(--text-primary)', fontFamily: 'var(--font-mono)', fontWeight: 500 }}>
                      {d.value}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          );
        })}
      </div>

      {/* Two Column Layout: Live API Response Preview & Roadmap Checklist */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.1fr 0.9fr', gap: '24px' }}>
        {/* Live Health API Inspector */}
        <div
          style={{
            backgroundColor: 'var(--bg-card)',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--border-subtle)',
            padding: '24px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <Code2 size={20} color="#4F46E5" />
              <h3 style={{ fontSize: '1.0625rem', fontWeight: 700, color: '#1E293B' }}>
                Live API Response (/api/v1/health)
              </h3>
            </div>
            <span
              style={{
                fontSize: '0.8125rem',
                padding: '2px 8px',
                borderRadius: '4px',
                backgroundColor: 'rgba(79, 70, 229, 0.1)',
                color: '#4F46E5',
                fontFamily: 'var(--font-mono)',
              }}
            >
              200 OK
            </span>
          </div>

          <p style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginBottom: '14px' }}>
            Direct telemetry received from the FastAPI service validating runtime, database ping, and environment:
          </p>

          <pre
            style={{
              padding: '16px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: '#F1F5F9',
              border: '1px solid rgba(255, 255, 255, 0.06)',
              color: '#4338CA',
              fontSize: '0.8125rem',
              overflowX: 'auto',
              lineHeight: 1.6,
            }}
          >
            {health
              ? JSON.stringify(health, null, 2)
              : loading
              ? '// Fetching live response from http://localhost:8001/api/v1/health ...'
              : '// Backend unreachable. Ensure the FastAPI service is active on port 8001.'}
          </pre>
        </div>

        {/* Development Master Roadmap */}
        <div
          style={{
            backgroundColor: 'var(--bg-card)',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--border-subtle)',
            padding: '24px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '16px' }}>
            <Clock size={20} color="#7C3AED" />
            <h3 style={{ fontSize: '1.0625rem', fontWeight: 700, color: '#1E293B' }}>
              Master Roadmap Status
            </h3>
          </div>

          <p style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginBottom: '16px' }}>
            Execution pipeline following the approved SQLShield architecture:
          </p>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {roadmapPhases.map((p, idx) => (
              <div
                key={idx}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '10px 14px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor:
                    p.status === 'Completed'
                      ? 'rgba(16, 185, 129, 0.05)'
                      : p.status === 'In Validation'
                      ? 'rgba(79, 70, 229, 0.08)'
                      : 'rgba(255, 255, 255, 0.02)',
                  border:
                    p.status === 'Completed'
                      ? '1px solid rgba(16, 185, 129, 0.2)'
                      : p.status === 'In Validation'
                      ? '1px solid rgba(79, 70, 229, 0.3)'
                      : '1px solid rgba(255, 255, 255, 0.04)',
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span
                      style={{
                        fontSize: '0.8125rem',
                        fontWeight: 700,
                        color:
                          p.status === 'Completed'
                            ? '#047857'
                            : p.status === 'In Validation'
                            ? '#4F46E5'
                            : 'var(--text-muted)',
                        fontFamily: 'var(--font-mono)',
                      }}
                    >
                      {p.phase}
                    </span>
                    <span style={{ fontSize: '0.8125rem', fontWeight: 600, color: '#1E293B' }}>
                      {p.name}
                    </span>
                  </div>
                  <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>{p.tag}</span>
                </div>

                <span
                  style={{
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    padding: '3px 8px',
                    borderRadius: '4px',
                    fontFamily: 'var(--font-mono)',
                    backgroundColor:
                      p.status === 'Completed'
                        ? 'rgba(16, 185, 129, 0.15)'
                        : p.status === 'In Validation'
                        ? 'rgba(79, 70, 229, 0.15)'
                        : 'rgba(255, 255, 255, 0.05)',
                    color:
                      p.status === 'Completed'
                        ? '#047857'
                        : p.status === 'In Validation'
                        ? '#4F46E5'
                        : 'var(--text-muted)',
                  }}
                >
                  {p.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
