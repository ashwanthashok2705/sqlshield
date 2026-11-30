/**
 * Detection Playground Page
 * Interactive SQL injection evaluation using the SQLShield hybrid engine.
 */

import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Terminal,
  Play,
  RotateCcw,
  Sparkles,
  Shield,
  AlertTriangle,
  Clock,
  Cpu,
  BookOpen,
  Eye,
  Copy,
  Check,
  Code,
  Info,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { RiskMeter } from '../../components/common/RiskMeter';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { useToast } from '../../context/ToastContext';
import { detectionService } from '../../services/detectionService';
import {
  DBMSContext,
  DetectionRequest,
  DetectionResponse,
} from '../../types/detection';
import { extractErrorMessage } from '../../utils/errors';

const SAMPLE_PRESETS: Array<{ label: string; query: string; dbms?: DBMSContext }> = [
  {
    label: "Auth Bypass (' OR '1'='1)",
    query: "admin' OR '1'='1' --",
    dbms: 'ANY',
  },
  {
    label: 'Union Extraction',
    query: "1' UNION SELECT 1, version(), current_user, database(), 5 --",
    dbms: 'MYSQL',
  },
  {
    label: 'Blind Time Delay',
    query: "SELECT * FROM orders WHERE customer_id = '1' AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)--",
    dbms: 'MYSQL',
  },
  {
    label: 'Stacked Batch Query',
    query: "'; DROP TABLE audit_logs; SELECT * FROM users WHERE '1'='1",
    dbms: 'POSTGRESQL',
  },
  {
    label: 'Benign Safe Query',
    query: "SELECT id, full_name, email, created_at FROM users WHERE id = 1042 AND is_active = true;",
    dbms: 'POSTGRESQL',
  },
];

export const DetectionPage: React.FC = () => {
  const navigate = useNavigate();
  const { showSuccess, showError, showInfo } = useToast();

  const [query, setQuery] = useState<string>('');
  const [dbms, setDbms] = useState<DBMSContext>('ANY');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [result, setResult] = useState<DetectionResponse | null>(null);
  const [copied, setCopied] = useState<boolean>(false);

  const handleSubmit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const trimmed = query.trim();
    if (!trimmed) {
      showError('Please enter a SQL query or parameter string to analyze.', 'Validation');
      return;
    }

    try {
      setIsLoading(true);
      const payload: DetectionRequest = {
        query: trimmed,
        dbms: dbms === 'ANY' ? null : dbms,
      };

      const response = await detectionService.detectSingle(payload);
      setResult(response);
      showSuccess(`Analysis complete: Verdict is ${response.decision}`, 'Detection Finished');
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to complete SQL injection analysis.');
      showError(msg, 'Detection Error');
    } finally {
      setIsLoading(false);
    }
  };

  const handleClear = () => {
    setQuery('');
    setResult(null);
  };

  const handleCopySummary = async () => {
    if (!result) return;
    const summary = [
      `SQLShield Threat Analysis Report`,
      `===============================`,
      `Request ID: ${result.request_id}`,
      `Verdict: ${result.decision}`,
      `Risk Score: ${result.hybrid_risk_score} / 100 (${result.risk_level})`,
      `Explanation: ${result.decision_explanation}`,
      `ML Probability: ${(result.ml_result.malicious_probability * 100).toFixed(1)}% (Threshold: ${result.ml_result.operating_threshold})`,
      `Rule Matches: ${result.rule_result.match_count} (Severity: ${result.rule_result.highest_severity})`,
      `Latency: ${result.total_latency_ms.toFixed(2)} ms`,
      `Query Fingerprint: ${result.evidence?.primary_signals?.join(', ') || 'N/A'}`,
    ].join('\n');

    try {
      await navigator.clipboard.writeText(summary);
      setCopied(true);
      showInfo('Analysis summary copied to clipboard.');
      setTimeout(() => setCopied(false), 2000);
    } catch {
      showError('Unable to copy to clipboard.');
    }
  };

  const handleExplainWithShap = () => {
    if (!query.trim()) return;
    navigate('/explain', { state: { initialQuery: query.trim() } });
  };

  // Color styles based on decision
  const getDecisionTheme = (decision?: string) => {
    switch (decision) {
      case 'BLOCK':
        return { color: '#B91C1C', bg: 'rgba(244, 63, 94, 0.1)', border: 'rgba(244, 63, 94, 0.4)' };
      case 'REVIEW':
        return { color: '#C2410C', bg: 'rgba(249, 115, 22, 0.1)', border: 'rgba(249, 115, 22, 0.4)' };
      case 'MONITOR':
        return { color: '#B45309', bg: 'rgba(245, 158, 11, 0.1)', border: 'rgba(245, 158, 11, 0.4)' };
      case 'ALLOW':
      default:
        return { color: '#047857', bg: 'rgba(16, 185, 129, 0.1)', border: 'rgba(16, 185, 129, 0.4)' };
    }
  };

  const decisionTheme = getDecisionTheme(result?.decision);

  return (
    <div data-testid="detection-page" style={{ maxWidth: '1440px', margin: '0 auto' }}>
      <PageHeader
        title="Detection Playground"
        subtitle="Interactive single-query vulnerability inspection with evidence from the hybrid analysis engine"
        icon={Terminal}
        breadcrumbs={[
          { label: 'SOC Operations', to: '/dashboard' },
          { label: 'Detection Playground' },
        ]}
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <button
              onClick={() => navigate('/detection/batch')}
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
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              <Code size={14} />
              <span>Batch Mode</span>
            </button>
          </div>
        }
      />

      {/* Main Grid: Input Form & Result Presentation */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: result ? 'repeat(auto-fit, minmax(min(100%, 420px), 1fr))' : '1fr',
          gap: '24px',
          alignItems: 'start',
        }}
      >
        {/* Left Column: Query Editor & Presets */}
        <Card
          title="SQL Query Analyzer"
          subtitle="Input candidate SQL statement or HTTP parameter"
          icon={<Terminal size={18} color="#4F46E5" />}
        >
          {/* Sample Preset Chips */}
          <div style={{ marginBottom: '16px' }}>
            <span
              style={{
                fontSize: '0.8125rem',
                fontWeight: 700,
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                letterSpacing: '0.05em',
                display: 'block',
                marginBottom: '8px',
              }}
            >
              Quick Test Presets
            </span>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
              {SAMPLE_PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => {
                    setQuery(preset.query);
                    if (preset.dbms) setDbms(preset.dbms);
                  }}
                  style={{
                    padding: '5px 10px',
                    borderRadius: '4px',
                    backgroundColor: 'rgba(79, 70, 229, 0.05)',
                    border: '1px solid rgba(79, 70, 229, 0.2)',
                    color: '#4338CA',
                    fontSize: '0.8125rem',
                    fontFamily: 'var(--font-mono)',
                    cursor: 'pointer',
                    transition: 'all 0.15s ease',
                  }}
                  onMouseEnter={(e) => {
                    e.currentTarget.style.backgroundColor = 'rgba(79, 70, 229, 0.12)';
                    e.currentTarget.style.borderColor = '#4F46E5';
                  }}
                  onMouseLeave={(e) => {
                    e.currentTarget.style.backgroundColor = 'rgba(79, 70, 229, 0.05)';
                    e.currentTarget.style.borderColor = 'rgba(79, 70, 229, 0.2)';
                  }}
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          <form onSubmit={handleSubmit}>
            {/* Context & Options Bar */}
            <div className="sq-detection-options"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                marginBottom: '8px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <label
                  htmlFor="dbms-select"
                  style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}
                >
                  DBMS Target:
                </label>
                <select
                  id="dbms-select"
                  value={dbms}
                  onChange={(e) => setDbms(e.target.value as DBMSContext)}
                  style={{
                    backgroundColor: 'var(--bg-primary)',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 'var(--radius-sm)',
                    color: 'var(--text-primary)',
                    padding: '4px 8px',
                    fontSize: '0.8125rem',
                    fontFamily: 'var(--font-mono)',
                  }}
                >
                  <option value="ANY">ANY (Universal Heuristics)</option>
                  <option value="MYSQL">MySQL / MariaDB</option>
                  <option value="POSTGRESQL">PostgreSQL</option>
                  <option value="MSSQL">Microsoft SQL Server</option>
                  <option value="ORACLE">Oracle Database</option>
                </select>
              </div>

              <div
                style={{
                  fontSize: '0.8125rem',
                  fontFamily: 'var(--font-mono)',
                  color: query.length > 8000 ? '#DC2626' : 'var(--text-muted)',
                }}
              >
                {query.length} / 8192 chars
              </div>
            </div>

            {/* SQL Textarea Editor */}
            <div
              style={{
                position: 'relative',
                borderRadius: 'var(--radius-md)',
                border: '1px solid var(--border-medium)',
                backgroundColor: '#F8FAFC',
                overflow: 'hidden',
                marginBottom: '16px',
              }}
            >
              <textarea aria-label="SQL query to analyze"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Enter SQL statement or payload (e.g. SELECT * FROM users WHERE username = 'admin' OR '1'='1)..."
                rows={8}
                disabled={isLoading}
                style={{
                  width: '100%',
                  padding: '14px',
                  backgroundColor: 'transparent',
                  border: 'none',
                  color: 'var(--text-primary)',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.875rem',
                  lineHeight: '1.6',
                  resize: 'vertical',
                  outline: 'none',
                }}
              />
            </div>

            {/* Actions Bar */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: '12px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <button
                  type="button"
                  onClick={handleClear}
                  disabled={isLoading || (!query && !result)}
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
                    cursor: isLoading || (!query && !result) ? 'not-allowed' : 'pointer',
                  }}
                >
                  <RotateCcw size={14} />
                  <span>Clear</span>
                </button>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <button
                  type="submit"
                  disabled={isLoading || !query.trim()}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                    padding: '10px 22px',
                    borderRadius: 'var(--radius-sm)',
                    background: isLoading || !query.trim()
                      ? '#1e293b'
                      : 'var(--accent-cyan)',
                    border: 'none',
                    color: isLoading || !query.trim() ? '#64748b' : '#F5F7FA',
                    fontSize: '0.875rem',
                    fontWeight: 700,
                    cursor: isLoading || !query.trim() ? 'not-allowed' : 'pointer',
                    boxShadow: !query.trim() ? 'none' : 'var(--glow-cyan)',
                    transition: 'all 0.15s ease',
                  }}
                >
                  {isLoading ? (
                    <>
                      <LoadingSpinner size={16} message="" />
                      <span>Analyzing...</span>
                    </>
                  ) : (
                    <>
                      <Play size={16} fill="currentColor" />
                      <span>Evaluate Query</span>
                    </>
                  )}
                </button>
              </div>
            </div>
          </form>

          {/* Security Banner Notice */}
          <div
            style={{
              marginTop: '20px',
              padding: '12px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: 'rgba(255, 255, 255, 0.02)',
              border: '1px solid var(--border-subtle)',
              display: 'flex',
              alignItems: 'flex-start',
              gap: '10px',
            }}
          >
            <Info size={16} color="var(--text-muted)" style={{ marginTop: '2px', flexShrink: 0 }} />
            <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', lineHeight: '1.4' }}>
              <strong>Execution Safety Guaranteed:</strong> SQLShield executes zero database statements. Analysis is performed strictly in-process using static AST feature extraction, regex heuristics, and Linear SVM classification.
            </p>
          </div>
        </Card>

        {/* Right Column: Detailed Forensic Results */}
        {result && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
            {/* Primary Verdict Card */}
            <Card
              title={
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <Shield size={18} color={decisionTheme.color} />
                  <span>Detection Verdict</span>
                </div>
              }
              headerAction={
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <button
                    onClick={handleCopySummary}
                    title="Copy analysis summary"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px',
                      padding: '4px 10px',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'rgba(255, 255, 255, 0.05)',
                      border: '1px solid var(--border-subtle)',
                      color: 'var(--text-secondary)',
                      fontSize: '0.8125rem',
                      cursor: 'pointer',
                    }}
                  >
                    {copied ? <Check size={12} color="#059669" /> : <Copy size={12} />}
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                  <button
                    onClick={handleExplainWithShap}
                    title="Explain decision with SHAP"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px',
                      padding: '4px 10px',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'rgba(79, 70, 229, 0.08)',
                      border: '1px solid rgba(79, 70, 229, 0.3)',
                      color: '#4F46E5',
                      fontSize: '0.8125rem',
                      fontWeight: 600,
                      cursor: 'pointer',
                    }}
                  >
                    <Sparkles size={12} />
                    <span>Explain</span>
                  </button>
                </div>
              }
            >
              {/* Verdict Header & Radial Meter */}
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-around',
                  flexWrap: 'wrap',
                  gap: '20px',
                  padding: '16px 0',
                  borderBottom: '1px solid var(--border-subtle)',
                }}
              >
                {/* Radial Gauge */}
                <RiskMeter
                  score={result.hybrid_risk_score}
                  decision={result.decision}
                  riskLevel={result.risk_level}
                  size={190}
                />

                {/* Core Verdict Metrics */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', minWidth: '200px' }}>
                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Policy Decision
                    </span>
                    <div
                      style={{
                        fontSize: '1.5rem',
                        fontWeight: 900,
                        color: decisionTheme.color,
                        letterSpacing: '0.04em',
                      }}
                    >
                      {result.decision}
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Latency & Request
                    </span>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                        fontSize: '0.8125rem',
                        fontFamily: 'var(--font-mono)',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      <Clock size={14} color="#4F46E5" />
                      <span>{result.total_latency_ms.toFixed(2)} ms</span>
                      <span style={{ color: 'var(--text-muted)' }}>•</span>
                      <span title={result.request_id} style={{ fontSize: '0.8125rem' }}>
                        {result.request_id.slice(0, 8)}...
                      </span>
                    </div>
                  </div>

                  <div>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                      Query Input Length
                    </span>
                    <div style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                      {result.input_length} characters
                    </div>
                  </div>
                </div>
              </div>

              {/* Decision Explanation Note */}
              <div
                style={{
                  margin: '16px 0',
                  padding: '12px 16px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: decisionTheme.bg,
                  border: `1px solid ${decisionTheme.border}`,
                  fontSize: '0.8125rem',
                  lineHeight: '1.5',
                  color: 'var(--text-primary)',
                }}
              >
                <strong>Engine Rationale:</strong> {result.decision_explanation}
              </div>

              {/* 3 Subsystem Telemetry Breakdown */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                <span
                  style={{
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    color: 'var(--text-muted)',
                    textTransform: 'uppercase',
                    letterSpacing: '0.05em',
                  }}
                >
                  Hybrid Subsystem Telemetry
                </span>

                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))',
                    gap: '12px',
                  }}
                >
                  {/* ML Component */}
                  <div
                    style={{
                      padding: '12px',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'rgba(255, 255, 255, 0.02)',
                      border: '1px solid var(--border-subtle)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
                      <Cpu size={14} color="#4F46E5" />
                      <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#1E293B' }}>
                        Supervised SVM
                      </span>
                    </div>
                    <div style={{ fontSize: '0.9375rem', fontWeight: 800, color: result.ml_result.predicted_class === 1 ? '#DC2626' : '#059669' }}>
                      {result.ml_result.predicted_class === 1 ? 'MALICIOUS' : 'BENIGN'}
                    </div>
                    <div style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginTop: '2px' }}>
                      P(Malicious): {(result.ml_result.malicious_probability * 100).toFixed(1)}%
                    </div>
                    <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                      Cutoff: {result.ml_result.operating_threshold}
                    </div>
                  </div>

                  {/* Rule Engine */}
                  <div
                    style={{
                      padding: '12px',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'rgba(255, 255, 255, 0.02)',
                      border: '1px solid var(--border-subtle)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
                      <BookOpen size={14} color="#B45309" />
                      <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#1E293B' }}>
                        Rule Engine
                      </span>
                    </div>
                    <div style={{ fontSize: '0.9375rem', fontWeight: 800, color: result.rule_result.is_malicious ? '#DC2626' : '#059669' }}>
                      {result.rule_result.match_count} Matches
                    </div>
                    <div style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginTop: '2px' }}>
                      Severity: {result.rule_result.highest_severity}
                    </div>
                    <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                      Evaluated: {result.rule_result.rules_evaluated} rules
                    </div>
                  </div>

                  {/* Anomaly Detector */}
                  <div
                    style={{
                      padding: '12px',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'rgba(255, 255, 255, 0.02)',
                      border: '1px solid var(--border-subtle)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
                      <Eye size={14} color="#7C3AED" />
                      <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#1E293B' }}>
                        Isolation Forest
                      </span>
                    </div>
                    <div style={{ fontSize: '0.9375rem', fontWeight: 800, color: result.anomaly_result?.is_anomaly ? '#7C3AED' : '#059669' }}>
                      {result.anomaly_result?.is_anomaly ? 'ANOMALOUS' : 'NORMAL'}
                    </div>
                    <div style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginTop: '2px' }}>
                      Score: {result.anomaly_result ? result.anomaly_result.normalized_score.toFixed(3) : 'N/A'}
                    </div>
                    <div style={{ fontSize: '0.8125rem', color: '#7C3AED' }}>
                      Passive Observation
                    </div>
                  </div>
                </div>
              </div>
            </Card>

            {/* Matched Rules Evidence Card */}
            {result.rule_result.matches && result.rule_result.matches.length > 0 && (
              <Card
                title={`Deterministic Evidence (${result.rule_result.matches.length} Rules Fired)`}
                icon={<AlertTriangle size={18} color="#DC2626" />}
              >
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {result.rule_result.matches.map((match, i) => (
                    <div
                      key={`${match.rule_id}-${i}`}
                      style={{
                        padding: '12px 14px',
                        borderRadius: 'var(--radius-sm)',
                        backgroundColor: 'rgba(244, 63, 94, 0.04)',
                        border: '1px solid rgba(244, 63, 94, 0.2)',
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          marginBottom: '6px',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <span
                            style={{
                              fontFamily: 'var(--font-mono)',
                              fontSize: '0.8125rem',
                              fontWeight: 700,
                              color: '#B91C1C',
                            }}
                          >
                            {match.rule_id}
                          </span>
                          <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                            {match.rule_name}
                          </span>
                        </div>
                        <span
                          style={{
                            fontSize: '0.8125rem',
                            fontWeight: 700,
                            padding: '2px 8px',
                            borderRadius: '4px',
                            backgroundColor: 'rgba(244, 63, 94, 0.15)',
                            color: '#B91C1C',
                            textTransform: 'uppercase',
                          }}
                        >
                          {match.severity}
                        </span>
                      </div>

                      <p style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', marginBottom: '6px' }}>
                        {match.evidence_summary}
                      </p>

                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: '6px',
                          fontSize: '0.8125rem',
                          fontFamily: 'var(--font-mono)',
                          color: 'var(--text-muted)',
                        }}
                      >
                        <span>Matched Pattern:</span>
                        <code style={{ color: '#4F46E5' }}>{match.matched_pattern}</code>
                      </div>
                    </div>
                  ))}
                </div>
              </Card>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

export default DetectionPage;
