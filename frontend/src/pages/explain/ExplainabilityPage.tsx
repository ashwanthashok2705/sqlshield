/**
 * SHAP Explainability Studio Page
 * Visualizes closed-form Shapley additive attributions on the SVM decision margin.
 */

import React, { useState, useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import {
  BrainCircuit,
  RotateCcw,
  Info,
  ArrowUpRight,
  ArrowDownRight,
  Sparkles,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { useToast } from '../../context/ToastContext';
import { explainService } from '../../services/explainService';
import { ExplainRequest, ExplainResponse, FeatureAttribution } from '../../types/explain';
import { extractErrorMessage } from '../../utils/errors';

export const ExplainabilityPage: React.FC = () => {
  const location = useLocation();
  const { showSuccess, showError } = useToast();

  const [query, setQuery] = useState<string>('');
  const [topK, setTopK] = useState<number>(10);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [result, setResult] = useState<ExplainResponse | null>(null);

  // Pick up query from router state if passed
  useEffect(() => {
    const passedQuery = (location.state as { initialQuery?: string })?.initialQuery;
    if (passedQuery) {
      setQuery(passedQuery);
    }
  }, [location.state]);

  const handleSubmit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const trimmed = query.trim();
    if (!trimmed) {
      showError('Please enter a SQL query to explain.', 'Input Required');
      return;
    }

    try {
      setIsLoading(true);
      const payload: ExplainRequest = {
        query: trimmed,
        top_k: topK,
      };

      const data = await explainService.getExplanation(payload);
      setResult(data);
      showSuccess('SHAP feature attribution computed successfully.', 'Attribution Ready');
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to compute SHAP explanation.');
      showError(msg, 'SHAP Error');
    } finally {
      setIsLoading(false);
    }
  };

  const handleClear = () => {
    setQuery('');
    setResult(null);
  };

  // Find maximum absolute SHAP value for scaling bars
  const maxAbsShap = result
    ? Math.max(
        ...result.top_positive_features.map((f) => Math.abs(f.shap_value)),
        ...result.top_negative_features.map((f) => Math.abs(f.shap_value)),
        0.001
      )
    : 1;

  return (
    <div data-testid="explainability-page" style={{ maxWidth: '1440px', margin: '0 auto' }}>
      <PageHeader
        title="SHAP Explainability Studio"
        subtitle="On-demand closed-form Shapley additive attributions on the ensemble linear decision margin"
        icon={BrainCircuit}
        breadcrumbs={[
          { label: 'Knowledge & Architecture', to: '/models' },
          { label: 'SHAP Explainability' },
        ]}
      />

      {/* Mathematical Semantics Notice */}
      <div
        style={{
          padding: '16px 20px',
          borderRadius: 'var(--radius-md)',
          backgroundColor: 'rgba(79, 70, 229, 0.04)',
          border: '1px solid rgba(79, 70, 229, 0.2)',
          marginBottom: '24px',
          display: 'flex',
          alignItems: 'flex-start',
          gap: '14px',
        }}
      >
        <Info size={20} color="#4F46E5" style={{ marginTop: '2px', flexShrink: 0 }} />
        <div style={{ fontSize: '0.8125rem', lineHeight: '1.5', color: 'var(--text-secondary)' }}>
          <strong style={{ color: '#4F46E5' }}>SHAP Explanation Semantics:</strong>
          <ul style={{ paddingLeft: '20px', marginTop: '6px', display: 'flex', flexDirection: 'column', gap: '3px' }}>
            <li>
              SHAP explains the <strong>uncalibrated ensemble linear decision margin</strong>{' '}
              <code style={{ color: '#1E293B' }}>f(x) = w^T x + b</code>, not direct calibrated probability percentages.
            </li>
            <li>
              <strong style={{ color: '#B91C1C' }}>Positive attributions (+)</strong> push the decision margin toward the <strong>Malicious</strong> class.
            </li>
            <li>
              <strong style={{ color: '#047857' }}>Negative attributions (-)</strong> anchor the decision margin toward the <strong>Benign</strong> class.
            </li>
            <li>
              Exact mathematical additivity is strictly preserved:{' '}
              <code style={{ color: '#4338CA' }}>|sum(phi_i) + phi_0 - f(x)| &lt; 1e-14</code>.
            </li>
          </ul>
        </div>
      </div>

      {/* Query Input Card */}
      <Card
        title="Input Query for Attribution"
        subtitle="Submit candidate query to compute n-gram and token Shapley feature contributions"
        icon={<BrainCircuit size={18} color="#4F46E5" />}
      >
        <form onSubmit={handleSubmit}>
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
            <textarea aria-label="SQL query for explanation"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Enter SQL statement for SHAP feature attribution (e.g. SELECT * FROM users WHERE '1'='1)..."
              rows={5}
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

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: '12px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <label style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>
                Top Features per Direction:
              </label>
              <select
                value={topK}
                onChange={(e) => setTopK(Number(e.target.value))}
                style={{
                  backgroundColor: 'var(--bg-primary)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-sm)',
                  color: 'var(--text-primary)',
                  padding: '4px 10px',
                  fontSize: '0.8125rem',
                }}
              >
                <option value={5}>Top 5 Features</option>
                <option value={10}>Top 10 Features</option>
                <option value={15}>Top 15 Features</option>
                <option value={20}>Top 20 Features</option>
              </select>

              <button
                type="button"
                onClick={handleClear}
                disabled={isLoading || (!query && !result)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '6px 12px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'rgba(255, 255, 255, 0.05)',
                  border: '1px solid var(--border-subtle)',
                  color: 'var(--text-secondary)',
                  fontSize: '0.8125rem',
                  cursor: isLoading || (!query && !result) ? 'not-allowed' : 'pointer',
                }}
              >
                <RotateCcw size={12} />
                <span>Clear</span>
              </button>
            </div>

            <button
              type="submit"
              disabled={isLoading || !query.trim()}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                padding: '10px 22px',
                borderRadius: 'var(--radius-sm)',
                background:
                  isLoading || !query.trim()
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
                  <span>Computing SHAP...</span>
                </>
              ) : (
                <>
                  <Sparkles size={16} />
                  <span>Compute Attributions</span>
                </>
              )}
            </button>
          </div>
        </form>
      </Card>

      {/* Results View */}
      {result && (
        <div style={{ marginTop: '24px', display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {/* Summary Metric Ribbon */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
              gap: '14px',
            }}
          >
            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Classification
              </span>
              <div
                style={{
                  fontSize: '1.25rem',
                  fontWeight: 800,
                  color: result.predicted_class === 1 ? '#DC2626' : '#059669',
                  marginTop: '2px',
                }}
              >
                {result.predicted_class === 1 ? 'MALICIOUS' : 'BENIGN'}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                P(Malicious): {(result.malicious_probability * 100).toFixed(1)}%
              </div>
            </div>

            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Decision Margin f(x)
              </span>
              <div
                style={{
                  fontSize: '1.25rem',
                  fontWeight: 800,
                  fontFamily: 'var(--font-mono)',
                  color: result.decision_margin >= 0 ? '#DC2626' : '#059669',
                  marginTop: '2px',
                }}
              >
                {result.decision_margin.toFixed(4)}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                Base Value: {result.base_value.toFixed(4)}
              </div>
            </div>

            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Additivity Delta
              </span>
              <div
                style={{
                  fontSize: '1.25rem',
                  fontWeight: 800,
                  fontFamily: 'var(--font-mono)',
                  color: '#047857',
                  marginTop: '2px',
                }}
              >
                {result.additivity_delta.toExponential(2)}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                Exact mathematical additivity
              </div>
            </div>

            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                SHAP Latency
              </span>
              <div
                style={{
                  fontSize: '1.25rem',
                  fontWeight: 800,
                  fontFamily: 'var(--font-mono)',
                  color: '#4F46E5',
                  marginTop: '2px',
                }}
              >
                {result.inference_time_ms.toFixed(2)} ms
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                Closed-form LinearExplainer
              </div>
            </div>
          </div>

          {/* Narrative Summary Card */}
          {result.human_readable_explanation && (
            <Card
              title="Natural Language Explanation"
              icon={<Sparkles size={18} color="#4F46E5" />}
            >
              <p
                style={{
                  fontSize: '0.875rem',
                  lineHeight: '1.6',
                  color: 'var(--text-primary)',
                }}
              >
                {result.human_readable_explanation}
              </p>
            </Card>
          )}

          {/* Two-Column Feature Contribution Waterfall */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))',
              gap: '24px',
            }}
          >
            {/* Positive Drivers (Pushing Malicious) */}
            <Card
              title={
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <ArrowUpRight size={18} color="#DC2626" />
                  <span>Positive Attributions (Push Malicious)</span>
                </div>
              }
              subtitle="Features that increase the decision margin toward a malicious verdict"
            >
              {result.top_positive_features.length === 0 ? (
                <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                  No significant positive features identified for this query.
                </p>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {result.top_positive_features.map((feat: FeatureAttribution, i: number) => {
                    const widthPercent = Math.min(100, (Math.abs(feat.shap_value) / maxAbsShap) * 100);
                    return (
                      <div key={`${feat.feature_name}-${i}`}>
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            marginBottom: '4px',
                            fontSize: '0.8125rem',
                          }}
                        >
                          <code
                            style={{
                              color: '#B91C1C',
                              fontWeight: 700,
                              fontFamily: 'var(--font-mono)',
                            }}
                          >
                            {feat.feature_name}
                          </code>
                          <span
                            style={{
                              fontFamily: 'var(--font-mono)',
                              color: '#B91C1C',
                              fontWeight: 700,
                            }}
                          >
                            +{feat.shap_value.toFixed(4)}
                          </span>
                        </div>
                        {/* Bar */}
                        <div
                          style={{
                            height: '8px',
                            borderRadius: '4px',
                            backgroundColor: 'rgba(255, 255, 255, 0.05)',
                            overflow: 'hidden',
                          }}
                        >
                          <div
                            style={{
                              height: '100%',
                              width: `${widthPercent}%`,
                              backgroundColor: '#DC2626',
                              borderRadius: '4px',
                              transition: 'width 0.5s ease',
                            }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </Card>

            {/* Negative Drivers (Pushing Benign) */}
            <Card
              title={
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <ArrowDownRight size={18} color="#059669" />
                  <span>Negative Attributions (Anchor Benign)</span>
                </div>
              }
              subtitle="Features that reduce the decision margin toward a benign verdict"
            >
              {result.top_negative_features.length === 0 ? (
                <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                  No significant negative features identified for this query.
                </p>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {result.top_negative_features.map((feat: FeatureAttribution, i: number) => {
                    const widthPercent = Math.min(100, (Math.abs(feat.shap_value) / maxAbsShap) * 100);
                    return (
                      <div key={`${feat.feature_name}-${i}`}>
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            marginBottom: '4px',
                            fontSize: '0.8125rem',
                          }}
                        >
                          <code
                            style={{
                              color: '#047857',
                              fontWeight: 700,
                              fontFamily: 'var(--font-mono)',
                            }}
                          >
                            {feat.feature_name}
                          </code>
                          <span
                            style={{
                              fontFamily: 'var(--font-mono)',
                              color: '#047857',
                              fontWeight: 700,
                            }}
                          >
                            {feat.shap_value.toFixed(4)}
                          </span>
                        </div>
                        {/* Bar */}
                        <div
                          style={{
                            height: '8px',
                            borderRadius: '4px',
                            backgroundColor: 'rgba(255, 255, 255, 0.05)',
                            overflow: 'hidden',
                          }}
                        >
                          <div
                            style={{
                              height: '100%',
                              width: `${widthPercent}%`,
                              backgroundColor: '#059669',
                              borderRadius: '4px',
                              transition: 'width 0.5s ease',
                            }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </Card>
          </div>
        </div>
      )}
    </div>
  );
};

export default ExplainabilityPage;
