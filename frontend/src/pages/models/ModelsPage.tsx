/**
 * Model & Engine Architecture Page
 * Inspects all detection subsystems, offline evaluation benchmarks, and hybrid fusion formulas.
 */

import React, { useState, useEffect, useCallback } from 'react';
import {
  Cpu,
  BookOpen,
  Eye,
  Layers,
  RefreshCw,
  Info,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { useToast } from '../../context/ToastContext';
import { catalogService } from '../../services/catalogService';
import { ModelInfoResponse } from '../../types/models';
import { extractErrorMessage } from '../../utils/errors';

export const ModelsPage: React.FC = () => {
  const { showError } = useToast();

  const [modelInfo, setModelInfo] = useState<ModelInfoResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);

  const fetchModelInfo = useCallback(async () => {
    try {
      setIsRefreshing(true);
      const data = await catalogService.getModelInfo();
      setModelInfo(data);
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to fetch model architecture metadata.');
      showError(msg, 'Model Metadata Error');
    } finally {
      setIsLoading(false);
      setIsRefreshing(false);
    }
  }, [showError]);

  useEffect(() => {
    fetchModelInfo();
  }, [fetchModelInfo]);

  return (
    <div data-testid="models-page" style={{ maxWidth: '1440px', margin: '0 auto' }}>
      <p className="sq-notice">Qualified isolated replacement evaluation: 20.28% false-positive rate on 1,749 held-out queries (November 24, 2026). Production deployment remains NO-GO. Historical model labels and older offline benchmarks below do not describe release readiness.</p>
      <PageHeader
        title="Model & Engine Architecture"
        subtitle="Technical configurations, offline evaluation benchmarks, and hybrid fusion formulas"
        icon={Cpu}
        badge={
          modelInfo?.platform_version ? (
            <span
              style={{
                fontSize: '0.8125rem',
                padding: '2px 8px',
                borderRadius: '4px',
                backgroundColor: 'rgba(79, 70, 229, 0.1)',
                border: '1px solid rgba(79, 70, 229, 0.25)',
                color: '#4F46E5',
                fontFamily: 'var(--font-mono)',
                fontWeight: 700,
              }}
            >
              v{modelInfo.platform_version}
            </span>
          ) : undefined
        }
        breadcrumbs={[
          { label: 'Knowledge & Architecture', to: '/models' },
          { label: 'Model Architecture' },
        ]}
        actions={
          <button
            onClick={fetchModelInfo}
            disabled={isRefreshing}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '8px 14px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: 'rgba(255, 255, 255, 0.05)',
              border: '1px solid var(--border-subtle)',
              color: 'var(--text-secondary)',
              fontSize: '0.8125rem',
              cursor: isRefreshing ? 'wait' : 'pointer',
            }}
          >
            <RefreshCw size={14} style={{ animation: isRefreshing ? 'spin 1s linear infinite' : 'none' }} />
            <span>Refresh</span>
          </button>
        }
      />

      {/* Benchmark Disclaimer Notice */}
      <div
        style={{
          padding: '16px 20px',
          borderRadius: 'var(--radius-md)',
          backgroundColor: 'rgba(245, 158, 11, 0.04)',
          border: '1px solid rgba(245, 158, 11, 0.25)',
          marginBottom: '24px',
          display: 'flex',
          alignItems: 'flex-start',
          gap: '12px',
        }}
      >
        <Info size={18} color="#B45309" style={{ marginTop: '2px', flexShrink: 0 }} />
        <p style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', lineHeight: '1.5' }}>
          <strong style={{ color: '#B45309' }}>Offline Benchmark Notice:</strong> Performance figures (Precision, Recall, ROC AUC) displayed below reflect empirical offline evaluations on held-out test partitions (Dataset A) conducted during Phase 4 and Phase 7. They are static validation benchmarks rather than live streaming measurements.
        </p>
      </div>

      {isLoading ? (
        <div style={{ padding: '60px 20px', display: 'flex', justifyContent: 'center' }}>
          <LoadingSpinner size={32} message="Loading model and engine architectures..." />
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          {/* Hybrid Decision Engine & Policy Scorer Card */}
          <Card
            title="Phase 6 Hybrid Decision Engine & Policy Scorer"
            subtitle="Priority-Aware Soft-Max Fusion Synthesizing Supervised ML with Deterministic Heuristics"
            icon={<Layers size={20} color="#4F46E5" />}
            glow="cyan"
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div
                style={{
                  padding: '14px 18px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: '#F8FAFC',
                  border: '1px solid var(--border-medium)',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.9375rem',
                  color: '#4338CA',
                  textAlign: 'center',
                }}
              >
                S_hybrid = min(100, max(S_ml, S_rule) + synergy + category bonus)
              </div>

              {/* 4 Decision Thresholds */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
                  gap: '12px',
                }}
              >
                <div
                  style={{
                    padding: '14px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(16, 185, 129, 0.05)',
                    border: '1px solid rgba(16, 185, 129, 0.25)',
                  }}
                >
                  <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#047857' }}>
                    ALLOW (Score &lt; 20.0)
                  </div>
                  <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                    Clean queries. Request safely dispatched to application parameters.
                  </p>
                </div>

                <div
                  style={{
                    padding: '14px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(245, 158, 11, 0.05)',
                    border: '1px solid rgba(245, 158, 11, 0.25)',
                  }}
                >
                  <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#B45309' }}>
                    MONITOR (Score 20.0 - 39.9)
                  </div>
                  <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                    Low-level heuristic anomaly. Logged for telemetry surveillance.
                  </p>
                </div>

                <div
                  style={{
                    padding: '14px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(249, 115, 22, 0.05)',
                    border: '1px solid rgba(249, 115, 22, 0.25)',
                  }}
                >
                  <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#C2410C' }}>
                    REVIEW (Score 40.0 - 69.9)
                  </div>
                  <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                    Elevated suspicious features. Flagged for forensic analyst review.
                  </p>
                </div>

                <div
                  style={{
                    padding: '14px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(244, 63, 94, 0.05)',
                    border: '1px solid rgba(244, 63, 94, 0.25)',
                  }}
                >
                  <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#B91C1C' }}>
                    BLOCK (Score &ge; 70.0)
                  </div>
                  <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                    High-confidence malicious exploit. Intercepted and blocked before DB execution.
                  </p>
                </div>
              </div>
            </div>
          </Card>

          {/* Subsystems 3-Column Grid */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))',
              gap: '20px',
            }}
          >
            {/* Supervised ML Model */}
            <Card
              title="Phase 4 Supervised Champion Model"
              subtitle="Calibrated Linear Support Vector Machine (SVM)"
              icon={<Cpu size={18} color="#4F46E5" />}
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Architecture
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                      LinearSVC + Platt Calibrated
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Feature Dimension
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                      15,052 n-grams
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Operating Threshold
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: '#4F46E5' }}>
                      tau* = 0.21
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Optimization Target
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                      Zero False-Positive Bound
                    </div>
                  </div>
                </div>

                <div
                  style={{
                    padding: '10px 14px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(255, 255, 255, 0.02)',
                    border: '1px solid var(--border-subtle)',
                  }}
                >
                  <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Offline Test Evaluation (Dataset A)
                  </span>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '6px' }}>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>Precision: <strong>98.45%</strong></span>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>Specificity: <strong>99.83%</strong></span>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>FPR: <strong>0.17%</strong></span>
                  </div>
                </div>
              </div>
            </Card>

            {/* Deterministic Rule Engine */}
            <Card
              title="Phase 5 Deterministic Rule Engine"
              subtitle="15 Deterministic Attack Heuristic Signatures"
              icon={<BookOpen size={18} color="#B45309" />}
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Registered Rules
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                      15 Production Rules
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Compiled Regexes
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                      36 Pre-compiled patterns
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Rule Fusion Signal
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: '#B45309' }}>
                      Maximum signal + bounded bonuses
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Execution Engine
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                      In-Memory Non-Backtracking
                    </div>
                  </div>
                </div>

                <div
                  style={{
                    padding: '10px 14px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(255, 255, 255, 0.02)',
                    border: '1px solid var(--border-subtle)',
                  }}
                >
                  <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Rule Coverage Highlights
                  </span>
                  <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginTop: '4px', lineHeight: '1.4' }}>
                    Covers classic auth bypasses (1=1), UNION extraction, stacked SQL statements, timing functions (SLEEP/BENCHMARK), and DBMS error fingerprinters.
                  </div>
                </div>
              </div>
            </Card>

            {/* Isolation Forest Anomaly Detector */}
            <Card
              title="Phase 7 Unsupervised Anomaly Detector"
              subtitle="Isolation Forest Outlier Detection in Observation Mode"
              icon={<Eye size={18} color="#7C3AED" />}
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Algorithm
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                      Isolation Forest (100 Trees)
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Engineered Features
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                      52 Statistical Features
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Operating Role
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#7C3AED' }}>
                      Passive Observation Mode
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Policy Weight
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: '#7C3AED' }}>
                      0.00 (Zero Bias)
                    </div>
                  </div>
                </div>

                <div
                  style={{
                    padding: '10px 14px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(139, 92, 246, 0.04)',
                    border: '1px solid rgba(139, 92, 246, 0.2)',
                  }}
                >
                  <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#7C3AED', textTransform: 'uppercase' }}>
                    Zero-Day Outlier Sentinel
                  </span>
                  <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginTop: '4px', lineHeight: '1.4' }}>
                    Flags structural and statistical outliers without altering policy thresholds. Provides early threat warnings for unseen zero-day exploit variants.
                  </div>
                </div>
              </div>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
};

export default ModelsPage;
