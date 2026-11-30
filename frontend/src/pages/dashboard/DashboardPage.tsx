/**
 * SOC Cybersecurity Operations Dashboard
 * Displays real-time telemetry, genuine backend readiness and health metrics,
 * recent detection streams, and distribution analyses.
 */

import axios from 'axios';
import React, { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  LayoutDashboard,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Activity,
  Server,
  Database,
  Cpu,
  Clock,
  ArrowRight,
  ExternalLink,
  Zap,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { apiClient } from '../../services/apiClient';
import { historyService } from '../../services/historyService';
import { API_ENDPOINTS } from '../../config/api';
import { ReadinessResponse, HealthResponse } from '../../types/system';
import { DetectionHistoryItem, Decision } from '../../types';
import { getDecisionBadgeStyle, getRiskLevelBadgeStyle, getRiskLevelFromScore } from '../../utils/risk';

export const DashboardPage: React.FC = () => {
  const navigate = useNavigate();

  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Genuine backend data state
  const [healthData, setHealthData] = useState<HealthResponse | null>(null);
  const [readinessData, setReadinessData] = useState<ReadinessResponse | null>(null);
  const [recentDetections, setRecentDetections] = useState<DetectionHistoryItem[]>([]);
  const [totalHistoryRecords, setTotalHistoryRecords] = useState<number>(0);
  const [historyUnavailable, setHistoryUnavailable] = useState(false);

  const fetchData = useCallback(async () => {
    setError(null);
    setReadinessData(null);
    setHealthData(null);
    try {
      // 1. Fetch Health and Readiness in parallel
      const [healthRes, readyRes] = await Promise.all([
        apiClient.get<HealthResponse>(API_ENDPOINTS.HEALTH).catch(() => null),
        apiClient.get<ReadinessResponse>(API_ENDPOINTS.READY).catch((err: unknown) => {
          if (axios.isAxiosError(err) && err.response?.status === 503) {
            const data = err.response.data as ReadinessResponse;
            if (data?.ready === false && data?.components && data?.status === 'not_ready') return { data };
          }
          return null;
        }),
      ]);

      if (healthRes) setHealthData(healthRes.data);
      if (readyRes && typeof readyRes.data?.ready === 'boolean' && readyRes.data?.components) {
        setReadinessData(readyRes.data);
      } else {
        setError('Readiness unavailable. Current engine status is unknown.');
      }

      // 2. Fetch recent detection records (page size 50 for realistic sample distribution)
      try {
        const historyRes = await historyService.getHistory({ page: 1, size: 50 });
        setRecentDetections(historyRes.items);
        setTotalHistoryRecords(historyRes.total);
        setHistoryUnavailable(false);
      } catch {
        setRecentDetections([]);
        setTotalHistoryRecords(0);
        setHistoryUnavailable(true);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to retrieve telemetry data';
      setError(msg);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  const handleRefresh = () => {
    setRefreshing(true);
    fetchData();
  };

  // Compute distribution metrics from the retrieved recent records window
  const sampleSize = recentDetections.length;
  const decisionCounts: Record<Decision, number> = {
    BLOCK: 0,
    REVIEW: 0,
    MONITOR: 0,
    ALLOW: 0,
  };
  let maliciousCount = 0;
  let benignCount = 0;
  let totalLatency = 0;

  recentDetections.forEach((d) => {
    const key = (d.decision as string).toUpperCase() as Decision;
    if (key in decisionCounts) {
      decisionCounts[key]++;
    }
    if (d.prediction === 'SQL_INJECTION') {
      maliciousCount++;
    } else if (d.prediction === 'NORMAL') {
      benignCount++;
    }
    totalLatency += d.latency_ms || 0;
  });

  const avgLatency = sampleSize > 0 ? (totalLatency / sampleSize).toFixed(2) : '—';

  const unknownCount = sampleSize - maliciousCount - benignCount;
  const riskBuckets = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0, UNKNOWN: 0 };
  recentDetections.forEach((d) => { riskBuckets[getRiskLevelFromScore(d.risk_score)]++; });
  const componentStatus = (name: string) => {
    const status = readinessData?.components?.[name]?.status;
    return ['available', 'degraded', 'unavailable'].includes(status ?? '') ? status!.toUpperCase() : 'UNKNOWN';
  };
  const componentColor = (name: string) => ({ AVAILABLE: '#059669', DEGRADED: '#B45309', UNAVAILABLE: '#DC2626', UNKNOWN: '#64748B' }[componentStatus(name)]);

  if (loading) {
    return (
      <div style={{ padding: '60px', display: 'flex', justifyContent: 'center' }}>
        <LoadingSpinner size={36} message="Connecting to SQLShield SOC Telemetry Core..." />
      </div>
    );
  }

  return (
    <div data-testid="dashboard-page" style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <PageHeader
        title="Security Operations Overview"
        subtitle="Real-time hybrid detection telemetry, system engine readiness, and threat activity stream"
        icon={LayoutDashboard}
        breadcrumbs={[{ label: 'SOC Operations' }, { label: 'Dashboard' }]}
        actions={
          <button
            onClick={handleRefresh}
            disabled={refreshing}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '8px 14px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: 'var(--bg-card)',
              border: '1px solid var(--border-subtle)',
              color: 'var(--text-primary)',
              fontSize: '0.8125rem',
              fontWeight: 600,
              cursor: refreshing ? 'not-allowed' : 'pointer',
            }}
          >
            <RefreshCw size={14} className={refreshing ? 'spin' : ''} />
            Refresh Telemetry
          </button>
        }
      />

      {error && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            padding: '12px 16px',
            borderRadius: 'var(--radius-md)',
            backgroundColor: 'rgba(244, 63, 94, 0.1)',
            border: '1px solid rgba(244, 63, 94, 0.3)',
            color: '#B91C1C',
            fontSize: '0.875rem',
          }}
        >
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      {/* KPI Cards Ribbon */}
      {historyUnavailable ? (
        <Card><p role="alert">Detection history unavailable. Counts and distributions are unknown.</p></Card>
      ) : (
      <div>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            marginBottom: '10px',
          }}
        >
          <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-secondary)' }}>
            DETECTION ACTIVITY SUMMARY
          </span>
          <span
            style={{
              fontSize: '0.8125rem',
              color: 'var(--text-muted)',
              fontFamily: 'var(--font-mono)',
            }}
          >
            Sampling window: {sampleSize} recent records (out of {historyUnavailable ? 'Unavailable' : totalHistoryRecords} total in PostgreSQL)
          </span>
        </div>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
            gap: '14px',
          }}
        >
          {/* Card: Total Analyzed */}
          <Card style={{ padding: '16px' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', fontWeight: 600 }}>TOTAL ANALYZED</span>
              <Activity size={16} color="#4F46E5" />
            </div>
            <div
              style={{
                fontSize: '1.75rem',
                fontWeight: 800,
                color: 'var(--text-primary)',
                fontFamily: 'var(--font-mono)',
                marginTop: '6px',
              }}
            >
              {historyUnavailable ? 'Unavailable' : totalHistoryRecords}
            </div>
            <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
              Window size: {sampleSize} queries
            </div>
          </Card>

          {/* Card: Blocked */}
          <Card style={{ padding: '16px', borderLeft: '3px solid #DC2626' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8125rem', color: '#B91C1C', fontWeight: 700 }}>BLOCKED</span>
              <ShieldAlert size={16} color="#DC2626" />
            </div>
            <div
              style={{
                fontSize: '1.75rem',
                fontWeight: 800,
                color: '#B91C1C',
                fontFamily: 'var(--font-mono)',
                marginTop: '6px',
              }}
            >
              {historyUnavailable ? 'Unavailable' : decisionCounts.BLOCK}
            </div>
            <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
              {sampleSize > 0 ? ((decisionCounts.BLOCK / sampleSize) * 100).toFixed(1) : 0}% of sample
            </div>
          </Card>

          {/* Card: Review */}
          <Card style={{ padding: '16px', borderLeft: '3px solid #C2410C' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8125rem', color: '#C2410C', fontWeight: 700 }}>REVIEW</span>
              <AlertTriangle size={16} color="#C2410C" />
            </div>
            <div
              style={{
                fontSize: '1.75rem',
                fontWeight: 800,
                color: '#C2410C',
                fontFamily: 'var(--font-mono)',
                marginTop: '6px',
              }}
            >
              {historyUnavailable ? 'Unavailable' : decisionCounts.REVIEW}
            </div>
            <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
              {sampleSize > 0 ? ((decisionCounts.REVIEW / sampleSize) * 100).toFixed(1) : 0}% of sample
            </div>
          </Card>

          {/* Card: Monitor */}
          <Card style={{ padding: '16px', borderLeft: '3px solid #B45309' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8125rem', color: '#B45309', fontWeight: 700 }}>MONITOR</span>
              <Activity size={16} color="#B45309" />
            </div>
            <div
              style={{
                fontSize: '1.75rem',
                fontWeight: 800,
                color: '#B45309',
                fontFamily: 'var(--font-mono)',
                marginTop: '6px',
              }}
            >
              {historyUnavailable ? 'Unavailable' : decisionCounts.MONITOR}
            </div>
            <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
              {sampleSize > 0 ? ((decisionCounts.MONITOR / sampleSize) * 100).toFixed(1) : 0}% of sample
            </div>
          </Card>

          {/* Card: Allowed */}
          <Card style={{ padding: '16px', borderLeft: '3px solid #059669' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8125rem', color: '#047857', fontWeight: 700 }}>ALLOWED</span>
              <CheckCircle2 size={16} color="#059669" />
            </div>
            <div
              style={{
                fontSize: '1.75rem',
                fontWeight: 800,
                color: '#047857',
                fontFamily: 'var(--font-mono)',
                marginTop: '6px',
              }}
            >
              {historyUnavailable ? 'Unavailable' : decisionCounts.ALLOW}
            </div>
            <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
              {sampleSize > 0 ? ((decisionCounts.ALLOW / sampleSize) * 100).toFixed(1) : 0}% of sample
            </div>
          </Card>
        </div>
      </div>

      )}

      {/* Two-Column Middle Grid: System Engine Health + Distribution Analytics */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))',
          gap: '20px',
        }}
      >
        {/* Subsystem Readiness Matrix */}
        <Card style={{ padding: '20px' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              marginBottom: '16px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Server size={18} color="#4F46E5" />
              <h2 style={{ fontSize: '0.9375rem', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                Subsystem Engine Health & Readiness
              </h2>
            </div>
            <span
              style={{
                display: 'inline-block',
                padding: '3px 8px',
                borderRadius: '4px',
                backgroundColor:
                  readinessData?.ready ? 'rgba(16, 185, 129, 0.1)' : 'rgba(244, 63, 94, 0.1)',
                border: `1px solid ${readinessData?.ready ? 'rgba(16, 185, 129, 0.3)' : 'rgba(244, 63, 94, 0.3)'}`,
                color: readinessData?.ready ? '#059669' : '#DC2626',
                fontSize: '0.8125rem',
                fontWeight: 700,
                fontFamily: 'var(--font-mono)',
              }}
            >
              DETECTOR: {readinessData?.status?.toUpperCase() || 'UNKNOWN'}
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {/* 1. FastAPI Gateway */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '10px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Server size={15} color="#4F46E5" />
                <div>
                  <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                    FastAPI Gateway
                  </div>
                  <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                    v{healthData?.version || '1.0.0'} • {healthData?.environment || 'development'}
                  </div>
                </div>
              </div>
              <span style={{ fontSize: '0.8125rem', color: healthData?.status === 'healthy' ? '#059669' : '#64748B', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
                {healthData?.status === 'healthy' ? 'OPERATIONAL' : 'UNKNOWN'}
              </span>
            </div>

            {/* 2. PostgreSQL */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '10px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Database size={15} color="#059669" />
                <div>
                  <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                    PostgreSQL Persistence
                  </div>
                  <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                    Async SQLAlchemy 2.0 Connection Pool
                  </div>
                </div>
              </div>
              <span
                style={{
                  fontSize: '0.8125rem',
                  color: healthData?.database_connected ? '#059669' : '#B45309',
                  fontWeight: 700,
                  fontFamily: 'var(--font-mono)',
                }}
              >
                {healthData == null ? 'UNKNOWN' : healthData.database_connected ? 'CONNECTED' : 'DEGRADED'}
              </span>
            </div>

            {/* 3. Supervised Model */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '10px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Cpu size={15} color="#4F46E5" />
                <div>
                  <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                    Calibrated Linear SVM
                  </div>
                  <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                    15,052 TF-IDF n-grams • Threshold 0.21
                  </div>
                </div>
              </div>
              <span
                style={{
                  fontSize: '0.8125rem',
                  color: componentColor('supervised_ml'),
                  fontWeight: 700,
                  fontFamily: 'var(--font-mono)',
                }}
              >
                {componentStatus('supervised_ml')}
              </span>
            </div>

            {/* 4. Deterministic Rule Engine */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '10px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Shield size={15} color="#059669" />
                <div>
                  <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                    Deterministic Rule Engine
                  </div>
                  <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                    15 Registered Rules • 36 Regex Patterns
                  </div>
                </div>
              </div>
              <span style={{ fontSize: '0.8125rem', color: componentColor('rule_engine'), fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
                {componentStatus('rule_engine')}
              </span>
            </div>

            {/* 5. Isolation Forest Anomaly Engine */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '10px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Zap size={15} color="#B45309" />
                <div>
                  <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                    Isolation Forest (Observation-Only)
                  </div>
                  <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                    52 Lexical Features • Zero Risk Weight
                  </div>
                </div>
              </div>
              <span style={{ fontSize: '0.8125rem', color: componentColor('isolation_forest'), fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
                {componentStatus('isolation_forest')}
              </span>
            </div>

            {/* 6. SHAP Tree Explainer */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '10px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Activity size={15} color="#7C3AED" />
                <div>
                  <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                    SHAP Explainability Core
                  </div>
                  <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                    Linear Explainer • Background Matrix Cached
                  </div>
                </div>
              </div>
              <span style={{ fontSize: '0.8125rem', color: componentColor('shap_explainer'), fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
                {componentStatus('shap_explainer')}
              </span>
            </div>
          </div>
        </Card>

        {/* Threat Distribution Analytics */}
        <Card style={{ padding: '20px' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              marginBottom: '16px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <ShieldCheck size={18} color="#4F46E5" />
              <h2 style={{ fontSize: '0.9375rem', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                Threat Distribution Analytics
              </h2>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
              <Clock size={12} />
              <span>Avg Latency: <strong style={{ color: '#4F46E5', fontFamily: 'var(--font-mono)' }}>{avgLatency} ms</strong></span>
            </div>
          </div>

          {sampleSize === 0 ? (
            <div
              style={{
                padding: '36px',
                textAlign: 'center',
                color: 'var(--text-muted)',
                fontSize: '0.8125rem',
              }}
            >
              {historyUnavailable ? 'Distribution unavailable because history could not be retrieved.' : 'No historical records retrieved to calculate distribution.'}
              <br />
              Submit queries in the <a href="/detection" style={{ color: '#4F46E5' }}>Detection Playground</a> to populate metrics.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              {/* Classification Split: Malicious vs Benign */}
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8125rem', marginBottom: '6px' }}>
                  <span style={{ color: '#B91C1C', fontWeight: 600 }}>
                    Malicious Injections: {maliciousCount} ({((maliciousCount / sampleSize) * 100).toFixed(1)}%)
                  </span>
                  <span style={{ color: '#047857', fontWeight: 600 }}>
                    Benign Traffic: {benignCount} ({((benignCount / sampleSize) * 100).toFixed(1)}%)
                  </span>
                </div>
                <div
                  style={{
                    height: '8px',
                    borderRadius: '4px',
                    backgroundColor: 'rgba(255, 255, 255, 0.05)',
                    overflow: 'hidden',
                    display: 'flex',
                  }}
                >
                  <div
                    style={{
                      width: `${(maliciousCount / sampleSize) * 100}%`,
                      backgroundColor: '#DC2626',
                      transition: 'width 0.3s ease',
                    }}
                  />
                  <div
                    style={{
                      width: `${(benignCount / sampleSize) * 100}%`,
                      backgroundColor: '#059669',
                      transition: 'width 0.3s ease',
                    }}
                  />
                </div>
              </div>

              {/* Decision Distribution Bar Chart */}
              <div>
                <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-secondary)', textTransform: 'uppercase' }}>
                  Policy Decision Breakdown
                </span>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '8px' }}>
                  {(['BLOCK', 'REVIEW', 'MONITOR', 'ALLOW'] as Decision[]).map((dec) => {
                    const count = decisionCounts[dec];
                    const pct = sampleSize > 0 ? (count / sampleSize) * 100 : 0;
                    const style = getDecisionBadgeStyle(dec);
                    return (
                      <div key={dec} style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                        <span style={{ width: '65px', fontSize: '0.8125rem', fontWeight: 700, color: style.color }}>
                          {dec}
                        </span>
                        <div
                          style={{
                            flex: 1,
                            height: '6px',
                            borderRadius: '3px',
                            backgroundColor: 'rgba(255, 255, 255, 0.05)',
                            overflow: 'hidden',
                          }}
                        >
                          <div
                            style={{
                              width: `${pct}%`,
                              height: '100%',
                              backgroundColor: style.color,
                              transition: 'width 0.3s ease',
                            }}
                          />
                        </div>
                        <span style={{ width: '45px', textAlign: 'right', fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                          {count} ({pct.toFixed(0)}%)
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Risk Buckets */}
              <div
                style={{
                  padding: '10px 12px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-subtle)',
                }}
              >
                <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-muted)', marginBottom: '8px' }}>
                  RISK SCORE DISTRIBUTION (0-100)
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '6px', textAlign: 'center' }}>
                  {(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const).map((level) => (
                    <div key={level}>
                      <div>{({LOW: '[0, 20)', MEDIUM: '[20, 50)', HIGH: '[50, 75)', CRITICAL: '[75, 100]'})[level]}</div>
                      <div>{riskBuckets[level]}</div><div>{level}</div>
                    </div>
                  ))}
                </div>
                <div>Unknown predictions: {unknownCount}; Unknown risk scores: {riskBuckets.UNKNOWN}</div>
              </div>
            </div>
          )}
        </Card>
      </div>

      {/* Quick Launchpad Ribbon */}
      <Card style={{ padding: '16px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '12px' }}>
          <div>
            <div style={{ fontSize: '0.875rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              Operational Quick Actions
            </div>
            <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>
              Launch threat inspection routines or explore platform detection architecture
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
            <button
              onClick={() => navigate('/detection')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                padding: '8px 14px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(79, 70, 229, 0.1)',
                border: '1px solid rgba(79, 70, 229, 0.3)',
                color: '#4F46E5',
                fontSize: '0.8125rem',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              <Zap size={14} />
              Detection Playground
            </button>

            <button
              onClick={() => navigate('/detection/batch')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                padding: '8px 14px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-primary)',
                fontSize: '0.8125rem',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              Batch Analysis
            </button>

            <button
              onClick={() => navigate('/explain')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                padding: '8px 14px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-primary)',
                fontSize: '0.8125rem',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              SHAP Studio
            </button>

            <button
              onClick={() => navigate('/rules')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                padding: '8px 14px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-primary)',
                fontSize: '0.8125rem',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              Rules Catalog (15)
            </button>
          </div>
        </div>
      </Card>

      {/* Recent Threat Activity Table */}
      <Card style={{ padding: '0px', overflow: 'hidden' }}>
        <div
          style={{
            padding: '16px 20px',
            borderBottom: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Activity size={18} color="#4F46E5" />
            <h2 style={{ fontSize: '0.9375rem', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
              Recent Threat Activity Stream
            </h2>
          </div>
          <button
            onClick={() => navigate('/history')}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '4px',
              background: 'none',
              border: 'none',
              color: '#4F46E5',
              fontSize: '0.8125rem',
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            <span>View Full History ({historyUnavailable ? 'unknown' : totalHistoryRecords})</span>
            <ArrowRight size={13} />
          </button>
        </div>

        {recentDetections.length === 0 ? (
          <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.8125rem' }}>
            {historyUnavailable ? 'Recent activity unavailable.' : 'No recent detection activity recorded.'}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="sq-recent-table"
              style={{
                width: '100%',
                borderCollapse: 'collapse',
                fontSize: '0.8125rem',
                textAlign: 'left',
              }}
            >
              <thead>
                <tr
                  style={{
                    backgroundColor: 'rgba(255, 255, 255, 0.02)',
                    borderBottom: '1px solid var(--border-subtle)',
                    color: 'var(--text-secondary)',
                    fontWeight: 700,
                    textTransform: 'uppercase',
                    fontSize: '0.8125rem',
                    letterSpacing: '0.05em',
                  }}
                >
                  <th style={{ padding: '12px 16px' }}>Timestamp</th>
                  <th style={{ padding: '12px 16px' }}>Decision</th>
                  <th style={{ padding: '12px 16px' }}>Risk Score</th>
                  <th style={{ padding: '12px 16px' }}>Risk Level</th>
                  <th style={{ padding: '12px 16px' }}>Fingerprint</th>
                  <th style={{ padding: '12px 16px' }}>Matched Rules</th>
                  <th style={{ padding: '12px 16px' }}>Latency</th>
                  <th style={{ padding: '12px 16px', textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {recentDetections.slice(0, 10).map((item) => {
                  const decBadge = getDecisionBadgeStyle(item.decision as string);
                  const lvlBadge = getRiskLevelBadgeStyle(item.risk_score);
                  const matchCount =
                    item.matched_rules?.rule_ids?.length ??
                    item.matched_rules?.match_count ??
                    (item.rule_score > 0 ? 1 : 0);
                  return (
                    <tr
                      key={item.id}
                      style={{
                        borderBottom: '1px solid var(--border-subtle)',
                        transition: 'background-color 0.15s ease',
                      }}
                      onMouseEnter={(e) => (e.currentTarget.style.backgroundColor = 'rgba(255, 255, 255, 0.02)')}
                      onMouseLeave={(e) => (e.currentTarget.style.backgroundColor = 'transparent')}
                    >
                      <td style={{ padding: '12px 16px', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                        {new Date(item.created_at).toLocaleTimeString()}
                      </td>

                      <td style={{ padding: '12px 16px' }}>
                        <span
                          style={{
                            display: 'inline-block',
                            padding: '3px 8px',
                            borderRadius: '4px',
                            backgroundColor: decBadge.bg,
                            border: `1px solid ${decBadge.border}`,
                            color: decBadge.color,
                            fontSize: '0.8125rem',
                            fontWeight: 700,
                            fontFamily: 'var(--font-mono)',
                          }}
                        >
                          {decBadge.label}
                        </span>
                      </td>

                      <td style={{ padding: '12px 16px', fontFamily: 'var(--font-mono)', fontWeight: 700 }}>
                        <span style={{ color: item.risk_score > 70 ? '#DC2626' : item.risk_score > 40 ? '#B45309' : '#059669' }}>
                          {item.risk_score.toFixed(1)}
                        </span>
                      </td>

                      <td style={{ padding: '12px 16px' }}>
                        <span
                          style={{
                            display: 'inline-block',
                            padding: '2px 6px',
                            borderRadius: '3px',
                            backgroundColor: lvlBadge.bg,
                            border: `1px solid ${lvlBadge.border}`,
                            color: lvlBadge.color,
                            fontSize: '0.8125rem',
                            fontWeight: 600,
                          }}
                        >
                          {lvlBadge.label}
                        </span>
                      </td>

                      <td style={{ padding: '12px 16px', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                        <span title={item.input_hash}>
                          {item.input_hash ? `${item.input_hash.substring(0, 12)}...` : 'N/A'}
                        </span>
                      </td>

                      <td style={{ padding: '12px 16px' }}>
                        {matchCount > 0 ? (
                          <span
                            style={{
                              padding: '2px 6px',
                              borderRadius: '3px',
                              backgroundColor: 'rgba(244, 63, 94, 0.1)',
                              color: '#B91C1C',
                              fontSize: '0.8125rem',
                              fontWeight: 600,
                            }}
                          >
                            {matchCount} Rule{matchCount > 1 ? 's' : ''}
                          </span>
                        ) : (
                          <span style={{ color: 'var(--text-muted)', fontSize: '0.8125rem' }}>None</span>
                        )}
                      </td>

                      <td style={{ padding: '12px 16px', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                        {item.latency_ms.toFixed(1)} ms
                      </td>

                      <td style={{ padding: '12px 16px', textAlign: 'right' }}>
                        <button
                          onClick={() => navigate(`/history/${item.id}`)}
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '4px',
                            padding: '4px 8px',
                            borderRadius: 'var(--radius-sm)',
                            backgroundColor: 'rgba(79, 70, 229, 0.08)',
                            border: '1px solid rgba(79, 70, 229, 0.25)',
                            color: '#4F46E5',
                            fontSize: '0.8125rem',
                            fontWeight: 600,
                            cursor: 'pointer',
                          }}
                        >
                          Forensic
                          <ExternalLink size={11} />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
};

export default DashboardPage;
