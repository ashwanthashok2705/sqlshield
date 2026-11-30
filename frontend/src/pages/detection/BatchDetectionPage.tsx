/**
 * Batch Detection Page
 * Vectorized bulk SQL injection evaluation (up to 100 queries).
 */

import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Files,
  Play,
  RotateCcw,
  Shield,
  Sparkles,
  Filter,
  Code,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { useToast } from '../../context/ToastContext';
import { detectionService } from '../../services/detectionService';
import {
  BatchDetectionRequest,
  BatchDetectionResponse,
  BatchItemResult,
} from '../../types/detection';
import { extractErrorMessage } from '../../utils/errors';

const SAMPLE_BATCH = [
  "admin' OR '1'='1' --",
  "SELECT id, username, email FROM users WHERE id = 1002;",
  "1' UNION SELECT 1, @@version, user(), schema() --",
  "UPDATE accounts SET balance = 50000 WHERE id = 42;",
  "1' AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)--",
  "SELECT * FROM products WHERE category = 'electronics' ORDER BY price ASC;",
  "'; DROP TABLE users; --",
  "SELECT count(*) FROM audit_logs WHERE timestamp > NOW() - INTERVAL '1 day';",
].join('\n');

export const BatchDetectionPage: React.FC = () => {
  const navigate = useNavigate();
  const { showSuccess, showError } = useToast();

  const [rawText, setRawText] = useState<string>('');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [response, setResponse] = useState<BatchDetectionResponse | null>(null);
  const [filterDecision, setFilterDecision] = useState<string>('ALL');

  // Parse lines into queries
  const parsedQueries = rawText
    .split('\n')
    .map((q) => q.trim())
    .filter((q) => q.length > 0);

  const queryCount = parsedQueries.length;
  const isOverLimit = queryCount > 100;

  const handleSubmit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (queryCount === 0) {
      showError('Please enter at least one query (one per line).', 'Batch Input');
      return;
    }
    if (isOverLimit) {
      showError(`Maximum batch size is 100 queries. Currently ${queryCount} entered.`, 'Batch Limit');
      return;
    }

    try {
      setIsLoading(true);
      const payload: BatchDetectionRequest = {
        queries: parsedQueries,
      };

      const result = await detectionService.detectBatch(payload);
      setResponse(result);
      showSuccess(
        `Batch complete: ${result.successful_count} / ${result.total_queries} queries processed in ${result.total_latency_ms.toFixed(2)}ms`,
        'Batch Success'
      );
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to process batch queries.');
      showError(msg, 'Batch Error');
    } finally {
      setIsLoading(false);
    }
  };

  const handleClear = () => {
    setRawText('');
    setResponse(null);
  };

  const handleLoadSample = () => {
    setRawText(SAMPLE_BATCH);
  };

  // Metric aggregates
  const getAggregates = () => {
    if (!response || !response.results) return { block: 0, review: 0, monitor: 0, allow: 0 };
    return response.results.reduce(
      (acc, item) => {
        const d = item.detection?.decision;
        if (d === 'BLOCK') acc.block += 1;
        else if (d === 'REVIEW') acc.review += 1;
        else if (d === 'MONITOR') acc.monitor += 1;
        else if (d === 'ALLOW') acc.allow += 1;
        return acc;
      },
      { block: 0, review: 0, monitor: 0, allow: 0 }
    );
  };

  const aggregates = getAggregates();

  // Filtered item results
  const filteredResults = (response?.results || []).filter((item: BatchItemResult) => {
    if (filterDecision === 'ALL') return true;
    return item.detection?.decision === filterDecision;
  });

  const getDecisionBadge = (decision?: string) => {
    switch (decision) {
      case 'BLOCK':
        return { label: 'BLOCK', color: '#B91C1C', bg: 'rgba(244, 63, 94, 0.12)' };
      case 'REVIEW':
        return { label: 'REVIEW', color: '#C2410C', bg: 'rgba(249, 115, 22, 0.12)' };
      case 'MONITOR':
        return { label: 'MONITOR', color: '#B45309', bg: 'rgba(245, 158, 11, 0.12)' };
      case 'ALLOW':
      default:
        return { label: 'ALLOW', color: '#047857', bg: 'rgba(16, 185, 129, 0.12)' };
    }
  };

  return (
    <div data-testid="batch-detection-page" style={{ maxWidth: '1440px', margin: '0 auto' }}>
      <PageHeader
        title="Batch Query Evaluation"
        subtitle="Vectorized high-throughput SQL injection detection across up to 100 queries"
        icon={Files}
        breadcrumbs={[
          { label: 'SOC Operations', to: '/dashboard' },
          { label: 'Detection Playground', to: '/detection' },
          { label: 'Batch Evaluation' },
        ]}
        actions={
          <button
            onClick={() => navigate('/detection')}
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
            <span>Single Query Mode</span>
          </button>
        }
      />

      {/* Input Configuration Card */}
      <Card
        title="Batch Query Submission"
        subtitle="Enter one SQL query per line (empty lines ignored). Maximum 100 queries."
        icon={<Files size={18} color="#4F46E5" />}
        headerAction={
          <button
            type="button"
            onClick={handleLoadSample}
            style={{
              padding: '4px 10px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: 'rgba(79, 70, 229, 0.08)',
              border: '1px solid rgba(79, 70, 229, 0.25)',
              color: '#4F46E5',
              fontSize: '0.8125rem',
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            Load Sample Batch
          </button>
        }
      >
        <form onSubmit={handleSubmit}>
          {/* Query count indicator */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              marginBottom: '8px',
            }}
          >
            <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>
              Query List Input (Line Delimited)
            </span>
            <span
              style={{
                fontSize: '0.8125rem',
                fontFamily: 'var(--font-mono)',
                fontWeight: 700,
                color: isOverLimit ? '#DC2626' : queryCount > 0 ? '#4F46E5' : 'var(--text-muted)',
              }}
            >
              {queryCount} / 100 queries
            </span>
          </div>

          {/* Large Multi-line Editor */}
          <div
            style={{
              position: 'relative',
              borderRadius: 'var(--radius-md)',
              border: isOverLimit ? '1px solid #DC2626' : '1px solid var(--border-medium)',
              backgroundColor: '#F8FAFC',
              overflow: 'hidden',
              marginBottom: '16px',
            }}
          >
            <textarea aria-label="SQL queries for batch analysis"
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              placeholder="Paste SQL queries here, one query per line...&#10;admin' OR '1'='1' --&#10;SELECT * FROM users WHERE id = 1042;&#10;1' UNION SELECT 1, version() --"
              rows={9}
              disabled={isLoading}
              style={{
                width: '100%',
                padding: '14px',
                backgroundColor: 'transparent',
                border: 'none',
                color: 'var(--text-primary)',
                fontFamily: 'var(--font-mono)',
                fontSize: '0.8125rem',
                lineHeight: '1.6',
                resize: 'vertical',
                outline: 'none',
              }}
            />
          </div>

          {/* Action Row */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: '12px',
            }}
          >
            <button
              type="button"
              onClick={handleClear}
              disabled={isLoading || (!rawText && !response)}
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
                cursor: isLoading || (!rawText && !response) ? 'not-allowed' : 'pointer',
              }}
            >
              <RotateCcw size={14} />
              <span>Clear</span>
            </button>

            <button
              type="submit"
              disabled={isLoading || queryCount === 0 || isOverLimit}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                padding: '10px 22px',
                borderRadius: 'var(--radius-sm)',
                background:
                  isLoading || queryCount === 0 || isOverLimit
                    ? '#1e293b'
                    : 'var(--accent-cyan)',
                border: 'none',
                color: isLoading || queryCount === 0 || isOverLimit ? '#64748b' : '#F5F7FA',
                fontSize: '0.875rem',
                fontWeight: 700,
                cursor: isLoading || queryCount === 0 || isOverLimit ? 'not-allowed' : 'pointer',
                boxShadow: queryCount > 0 && !isOverLimit ? 'var(--glow-cyan)' : 'none',
                transition: 'all 0.15s ease',
              }}
            >
              {isLoading ? (
                <>
                  <LoadingSpinner size={16} message="" />
                  <span>Processing Batch...</span>
                </>
              ) : (
                <>
                  <Play size={16} fill="currentColor" />
                  <span>Evaluate {queryCount} Queries</span>
                </>
              )}
            </button>
          </div>
        </form>
      </Card>

      {/* Results Section */}
      {response && (
        <div style={{ marginTop: '24px', display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {/* Summary KPI Cards Grid */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
              gap: '14px',
            }}
          >
            {/* Total */}
            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Total Evaluated
              </span>
              <div style={{ fontSize: '1.5rem', fontWeight: 800, color: 'var(--text-primary)', marginTop: '4px' }}>
                {response.total_queries}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                {response.total_latency_ms.toFixed(1)} ms total
              </div>
            </div>

            {/* Blocked */}
            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'rgba(244, 63, 94, 0.05)',
                border: '1px solid rgba(244, 63, 94, 0.25)',
              }}
            >
              <span style={{ fontSize: '0.8125rem', color: '#B91C1C', textTransform: 'uppercase', fontWeight: 700 }}>
                Blocked (Critical)
              </span>
              <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#B91C1C', marginTop: '4px' }}>
                {aggregates.block}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                Risk &ge; 70.0
              </div>
            </div>

            {/* Review */}
            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'rgba(249, 115, 22, 0.05)',
                border: '1px solid rgba(249, 115, 22, 0.25)',
              }}
            >
              <span style={{ fontSize: '0.8125rem', color: '#C2410C', textTransform: 'uppercase', fontWeight: 700 }}>
                Review (High)
              </span>
              <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#C2410C', marginTop: '4px' }}>
                {aggregates.review}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                Risk 40.0 - 69.9
              </div>
            </div>

            {/* Monitor */}
            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'rgba(245, 158, 11, 0.05)',
                border: '1px solid rgba(245, 158, 11, 0.25)',
              }}
            >
              <span style={{ fontSize: '0.8125rem', color: '#B45309', textTransform: 'uppercase', fontWeight: 700 }}>
                Monitor (Medium)
              </span>
              <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#B45309', marginTop: '4px' }}>
                {aggregates.monitor}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                Risk 20.0 - 39.9
              </div>
            </div>

            {/* Allowed */}
            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'rgba(16, 185, 129, 0.05)',
                border: '1px solid rgba(16, 185, 129, 0.25)',
              }}
            >
              <span style={{ fontSize: '0.8125rem', color: '#047857', textTransform: 'uppercase', fontWeight: 700 }}>
                Allowed (Low)
              </span>
              <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#047857', marginTop: '4px' }}>
                {aggregates.allow}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                Risk &lt; 20.0
              </div>
            </div>
          </div>

          {/* Results Table Card */}
          <Card
            title={`Batch Item Results (${filteredResults.length} / ${response.total_queries})`}
            icon={<Shield size={18} color="#4F46E5" />}
            headerAction={
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                <Filter size={14} color="var(--text-muted)" />
                {['ALL', 'BLOCK', 'REVIEW', 'MONITOR', 'ALLOW'].map((decisionKey) => (
                  <button
                    key={decisionKey}
                    onClick={() => setFilterDecision(decisionKey)}
                    style={{
                      padding: '4px 8px',
                      borderRadius: '4px',
                      border:
                        filterDecision === decisionKey
                          ? '1px solid #4F46E5'
                          : '1px solid var(--border-subtle)',
                      backgroundColor:
                        filterDecision === decisionKey ? 'rgba(79, 70, 229, 0.15)' : 'transparent',
                      color: filterDecision === decisionKey ? '#4F46E5' : 'var(--text-secondary)',
                      fontSize: '0.8125rem',
                      fontWeight: 600,
                      cursor: 'pointer',
                    }}
                  >
                    {decisionKey}
                  </button>
                ))}
              </div>
            }
            noPadding
          >
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
                <thead>
                  <tr
                    style={{
                      backgroundColor: 'rgba(255, 255, 255, 0.02)',
                      borderBottom: '1px solid var(--border-subtle)',
                      fontSize: '0.8125rem',
                      color: 'var(--text-muted)',
                      textTransform: 'uppercase',
                      letterSpacing: '0.05em',
                    }}
                  >
                    <th style={{ padding: '12px 16px', width: '40px' }}>#</th>
                    <th style={{ padding: '12px 16px', width: '120px' }}>Decision</th>
                    <th style={{ padding: '12px 16px', width: '90px' }}>Risk Score</th>
                    <th style={{ padding: '12px 16px' }}>Query Sample</th>
                    <th style={{ padding: '12px 16px', width: '90px' }}>ML Prob</th>
                    <th style={{ padding: '12px 16px', width: '90px' }}>Rules</th>
                    <th style={{ padding: '12px 16px', width: '80px', textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredResults.map((item, idx) => {
                    const d = item.detection;
                    const badge = getDecisionBadge(d?.decision);
                    const sampleQuery = parsedQueries[item.index] || 'Query payload';

                    return (
                      <tr
                        key={item.index}
                        style={{
                          borderBottom: '1px solid var(--border-subtle)',
                          fontSize: '0.8125rem',
                          backgroundColor: idx % 2 === 0 ? 'transparent' : 'rgba(255, 255, 255, 0.01)',
                        }}
                      >
                        <td
                          style={{
                            padding: '12px 16px',
                            fontFamily: 'var(--font-mono)',
                            color: 'var(--text-muted)',
                          }}
                        >
                          {item.index + 1}
                        </td>
                        <td style={{ padding: '12px 16px' }}>
                          <span
                            style={{
                              display: 'inline-block',
                              padding: '2px 8px',
                              borderRadius: '4px',
                              backgroundColor: badge.bg,
                              color: badge.color,
                              fontFamily: 'var(--font-mono)',
                              fontWeight: 700,
                              fontSize: '0.8125rem',
                            }}
                          >
                            {badge.label}
                          </span>
                        </td>
                        <td
                          style={{
                            padding: '12px 16px',
                            fontFamily: 'var(--font-mono)',
                            fontWeight: 700,
                            color: badge.color,
                          }}
                        >
                          {d?.hybrid_risk_score !== undefined
                            ? d.hybrid_risk_score.toFixed(1)
                            : 'N/A'}
                        </td>
                        <td
                          style={{
                            padding: '12px 16px',
                            fontFamily: 'var(--font-mono)',
                            color: 'var(--text-primary)',
                            maxWidth: '450px',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                          title={sampleQuery}
                        >
                          {sampleQuery}
                        </td>
                        <td
                          style={{
                            padding: '12px 16px',
                            fontFamily: 'var(--font-mono)',
                            color: 'var(--text-secondary)',
                          }}
                        >
                          {d?.ml_result?.malicious_probability !== undefined
                            ? `${(d.ml_result.malicious_probability * 100).toFixed(0)}%`
                            : 'N/A'}
                        </td>
                        <td
                          style={{
                            padding: '12px 16px',
                            fontFamily: 'var(--font-mono)',
                            color: d?.rule_result?.match_count ? '#DC2626' : 'var(--text-muted)',
                          }}
                        >
                          {d?.rule_result?.match_count || 0}
                        </td>
                        <td style={{ padding: '12px 16px', textAlign: 'right' }}>
                          <button
                            onClick={() =>
                              navigate('/explain', { state: { initialQuery: sampleQuery } })
                            }
                            title="Analyze with SHAP"
                            style={{
                              background: 'none',
                              border: 'none',
                              color: '#4F46E5',
                              cursor: 'pointer',
                              padding: '4px',
                            }}
                          >
                            <Sparkles size={14} />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}
    </div>
  );
};

export default BatchDetectionPage;
