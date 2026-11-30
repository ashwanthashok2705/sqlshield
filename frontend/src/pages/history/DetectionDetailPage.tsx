/**
 * Detection Detail Forensic View
 * Deep-dive inspection of a persisted detection log by UUID.
 */

import React, { useState, useEffect, useCallback } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import {
  Shield,
  ArrowLeft,
  Cpu,
  BookOpen,
  Eye,
  Hash,
  Globe,
  Lock,
  Sparkles,
  Copy,
  Check,
  Trash2,
  AlertTriangle,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { RiskMeter } from '../../components/common/RiskMeter';
import { Modal } from '../../components/common/Modal';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';
import { historyService } from '../../services/historyService';
import { DetectionHistoryDetail } from '../../types/history';
import { extractErrorMessage } from '../../utils/errors';

export const DetectionDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { hasPermission } = useAuth();
  const { showSuccess, showError, showInfo } = useToast();

  const [record, setRecord] = useState<DetectionHistoryDetail | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [copied, setCopied] = useState<boolean>(false);
  const [showDeleteModal, setShowDeleteModal] = useState<boolean>(false);
  const [isDeleting, setIsDeleting] = useState<boolean>(false);

  const canDelete = hasPermission('detection:delete');
  const canExplain = hasPermission('explanation:view');

  const fetchRecord = useCallback(async () => {
    if (!id) return;
    try {
      setIsLoading(true);
      const data = await historyService.getDetectionDetail(id);
      setRecord(data);
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to fetch detection record.');
      showError(msg, 'Record Not Found');
    } finally {
      setIsLoading(false);
    }
  }, [id, showError]);

  useEffect(() => {
    fetchRecord();
  }, [fetchRecord]);

  const handleCopyJson = async () => {
    if (!record) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(record, null, 2));
      setCopied(true);
      showInfo('Forensic JSON copied to clipboard.');
      setTimeout(() => setCopied(false), 2000);
    } catch {
      showError('Unable to copy to clipboard.');
    }
  };

  const handleDelete = async () => {
    if (!id) return;
    try {
      setIsDeleting(true);
      await historyService.deleteDetection(id);
      showSuccess('Detection record deleted successfully.', 'Deleted');
      navigate('/history', { replace: true });
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to delete record.');
      showError(msg, 'Deletion Error');
    } finally {
      setIsDeleting(false);
      setShowDeleteModal(false);
    }
  };

  const getDecisionTheme = (decision?: string) => {
    switch (decision) {
      case 'BLOCK':
        return { label: 'BLOCK', color: '#B91C1C', bg: 'rgba(244, 63, 94, 0.12)', border: 'rgba(244, 63, 94, 0.3)' };
      case 'REVIEW':
        return { label: 'REVIEW', color: '#C2410C', bg: 'rgba(249, 115, 22, 0.12)', border: 'rgba(249, 115, 22, 0.3)' };
      case 'MONITOR':
        return { label: 'MONITOR', color: '#B45309', bg: 'rgba(245, 158, 11, 0.12)', border: 'rgba(245, 158, 11, 0.3)' };
      case 'ALLOW':
      default:
        return { label: 'ALLOW', color: '#047857', bg: 'rgba(16, 185, 129, 0.12)', border: 'rgba(16, 185, 129, 0.3)' };
    }
  };

  if (isLoading) {
    return (
      <div data-testid="detection-detail-page" style={{ padding: '60px 20px', display: 'flex', justifyContent: 'center' }}>
        <LoadingSpinner size={32} message="Loading forensic telemetry details..." />
      </div>
    );
  }

  if (!record) {
    return (
      <div data-testid="detection-detail-page" style={{ maxWidth: '800px', margin: '40px auto', textAlign: 'center' }}>
        <AlertTriangle size={48} color="#B45309" style={{ margin: '0 auto 16px' }} />
        <h2 style={{ fontSize: '1.25rem', fontWeight: 800, color: 'var(--text-primary)', marginBottom: '8px' }}>
          Detection Record Unavailable
        </h2>
        <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', marginBottom: '20px' }}>
          Record UUID '{id}' could not be located in PostgreSQL persistence. It may have been deleted or never logged.
        </p>
        <button
          onClick={() => navigate('/history')}
          style={{
            padding: '8px 16px',
            borderRadius: 'var(--radius-sm)',
            backgroundColor: 'rgba(255, 255, 255, 0.05)',
            border: '1px solid var(--border-subtle)',
            color: 'var(--text-primary)',
            fontSize: '0.8125rem',
            cursor: 'pointer',
          }}
        >
          Return to History
        </button>
      </div>
    );
  }

  const theme = getDecisionTheme(record.decision as string);

  return (
    <div data-testid="detection-detail-page" style={{ maxWidth: '1440px', margin: '0 auto' }}>
      <PageHeader
        title={`Forensic Inspection: ${record.id.slice(0, 8)}...`}
        subtitle={`Recorded on ${new Date(record.created_at).toLocaleString()}`}
        icon={Shield}
        breadcrumbs={[
          { label: 'SOC Operations', to: '/dashboard' },
          { label: 'Threat History', to: '/history' },
          { label: `Record ${record.id.slice(0, 8)}` },
        ]}
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <button
              onClick={() => navigate('/history')}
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
                cursor: 'pointer',
              }}
            >
              <ArrowLeft size={14} />
              <span>Back to History</span>
            </button>

            <button
              onClick={handleCopyJson}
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
                cursor: 'pointer',
              }}
            >
              {copied ? <Check size={14} color="#059669" /> : <Copy size={14} />}
              <span>{copied ? 'Copied' : 'Copy JSON'}</span>
            </button>

            {canExplain && record.raw_sample_redacted && record.raw_sample_redacted !== '[REDACTED_BY_POLICY]' && (
              <button
                onClick={() => navigate('/explain', { state: { initialQuery: record.raw_sample_redacted } })}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '8px 14px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'rgba(79, 70, 229, 0.08)',
                  border: '1px solid rgba(79, 70, 229, 0.3)',
                  color: '#4F46E5',
                  fontSize: '0.8125rem',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                <Sparkles size={14} />
                <span>Explain SHAP</span>
              </button>
            )}

            {canDelete && (
              <button
                onClick={() => setShowDeleteModal(true)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '8px 14px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'rgba(244, 63, 94, 0.1)',
                  border: '1px solid rgba(244, 63, 94, 0.3)',
                  color: '#B91C1C',
                  fontSize: '0.8125rem',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                <Trash2 size={14} />
                <span>Delete</span>
              </button>
            )}
          </div>
        }
      />

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: '24px' }}>
        {/* Core Forensic Verdict */}
        <Card
          title="Telemetry Verdict & Risk Gauge"
          icon={<Shield size={18} color={theme.color} />}
        >
          <div
            style={{
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              padding: '16px 0',
              borderBottom: '1px solid var(--border-subtle)',
            }}
          >
            <RiskMeter score={record.risk_score} decision={record.decision} size={200} />
            <div
              style={{
                marginTop: '12px',
                fontSize: '1.25rem',
                fontWeight: 800,
                color: theme.color,
                letterSpacing: '0.04em',
              }}
            >
              {record.decision}
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', marginTop: '16px' }}>
            <div>
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Total Latency
              </span>
              <div style={{ fontSize: '0.9375rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                {record.latency_ms.toFixed(2)} ms
              </div>
            </div>

            <div>
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Input Character Length
              </span>
              <div style={{ fontSize: '0.9375rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                {record.input_length} chars
              </div>
            </div>

            <div>
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Model Pipeline
              </span>
              <div style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                {record.model_version}
              </div>
            </div>

            <div>
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Policy Version
              </span>
              <div style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                {record.policy_version}
              </div>
            </div>
          </div>
        </Card>

        {/* Security Fingerprinting & Privacy Information */}
        <Card
          title="Forensic Identity & Privacy Fingerprint"
          icon={<Hash size={18} color="#4F46E5" />}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <div>
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase', display: 'flex', alignItems: 'center', gap: '4px' }}>
                <Hash size={12} />
                <span>Payload SHA-256 Fingerprint:</span>
              </span>
              <div
                style={{
                  marginTop: '4px',
                  padding: '8px 12px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'rgba(79, 70, 229, 0.04)',
                  border: '1px solid rgba(79, 70, 229, 0.15)',
                  color: '#4338CA',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.8125rem',
                  wordBreak: 'break-all',
                }}
              >
                {record.input_hash}
              </div>
            </div>

            {record.client_ip_hash && (
              <div>
                <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase', display: 'flex', alignItems: 'center', gap: '4px' }}>
                  <Globe size={12} />
                  <span>HMAC-SHA256 Client IP Hash:</span>
                </span>
                <div
                  style={{
                    marginTop: '4px',
                    padding: '8px 12px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(255, 255, 255, 0.03)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--text-secondary)',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '0.8125rem',
                    wordBreak: 'break-all',
                  }}
                >
                  {record.client_ip_hash}
                </div>
              </div>
            )}

            <div>
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase', display: 'flex', alignItems: 'center', gap: '4px' }}>
                <Lock size={12} />
                <span>Redacted Query Sample:</span>
              </span>
              <div
                style={{
                  marginTop: '4px',
                  padding: '12px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: '#F8FAFC',
                  border: '1px solid var(--border-medium)',
                  color: 'var(--text-primary)',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.8125rem',
                  lineHeight: '1.5',
                  maxHeight: '180px',
                  overflowY: 'auto',
                }}
              >
                {record.raw_sample_redacted || '[REDACTED_BY_POLICY]'}
              </div>
              <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                Note: Raw queries are redacted by default under the SQLShield privacy policy (`STORE_RAW_PAYLOADS = False`) to prevent sensitive data leakage.
              </p>
            </div>
          </div>
        </Card>
      </div>

      {/* Subsystem Telemetry Breakdown */}
      <div style={{ marginTop: '24px' }}>
        <Card
          title="Component Score Decomposition"
          icon={<Cpu size={18} color="#4F46E5" />}
        >
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '16px' }}>
            {/* ML */}
            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
                <Cpu size={16} color="#4F46E5" />
                <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#1E293B' }}>
                  Supervised ML Classifier
                </span>
              </div>
              <div style={{ fontSize: '1.25rem', fontWeight: 800, color: 'var(--text-primary)' }}>
                {(record.ml_confidence * 100).toFixed(1)}% Confidence
              </div>
              <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                Classification: {record.prediction}
              </p>
            </div>

            {/* Rules */}
            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
                <BookOpen size={16} color="#B45309" />
                <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#1E293B' }}>
                  Deterministic Rules
                </span>
              </div>
              <div style={{ fontSize: '1.25rem', fontWeight: 800, color: record.rule_score > 0 ? '#DC2626' : '#059669' }}>
                Score: {record.rule_score.toFixed(1)}
              </div>
              <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                Matches: {record.matched_rules?.match_count || (record.rule_score > 0 ? 1 : 0)}
              </p>
            </div>

            {/* Anomaly */}
            <div
              style={{
                padding: '16px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
                <Eye size={16} color="#7C3AED" />
                <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#1E293B' }}>
                  Isolation Forest
                </span>
              </div>
              <div style={{ fontSize: '1.25rem', fontWeight: 800, color: '#7C3AED' }}>
                {record.anomaly_score !== null ? record.anomaly_score.toFixed(3) : 'N/A'}
              </div>
              <p style={{ fontSize: '0.8125rem', color: '#7C3AED', marginTop: '4px' }}>
                Observation Mode (Weight = 0.00)
              </p>
            </div>
          </div>
        </Card>
      </div>

      {/* Delete Modal */}
      <Modal
        isOpen={showDeleteModal}
        onClose={() => setShowDeleteModal(false)}
        title="Confirm Record Deletion"
        icon={<AlertTriangle size={20} color="#DC2626" />}
        footer={
          <>
            <button
              onClick={() => setShowDeleteModal(false)}
              disabled={isDeleting}
              style={{
                padding: '8px 16px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(255, 255, 255, 0.05)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-secondary)',
                fontSize: '0.8125rem',
                cursor: 'pointer',
              }}
            >
              Cancel
            </button>
            <button
              onClick={handleDelete}
              disabled={isDeleting}
              style={{
                padding: '8px 18px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(244, 63, 94, 0.2)',
                border: '1px solid #DC2626',
                color: '#B91C1C',
                fontSize: '0.8125rem',
                fontWeight: 700,
                cursor: isDeleting ? 'wait' : 'pointer',
              }}
            >
              {isDeleting ? 'Deleting...' : 'Delete Record'}
            </button>
          </>
        }
      >
        <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', lineHeight: '1.5' }}>
          Permanently delete detection record <strong style={{ color: 'var(--text-primary)' }}>{id}</strong>?
          This will log an audit event in PostgreSQL.
        </p>
      </Modal>
    </div>
  );
};

export default DetectionDetailPage;
