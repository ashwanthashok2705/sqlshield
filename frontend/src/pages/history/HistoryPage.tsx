/**
 * Threat & Detection History Page
 * Paginated telemetry log with decision filtering, RBAC scope awareness, and deletion.
 */

import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  History,
  Filter,
  RefreshCw,
  Trash2,
  ExternalLink,
  Shield,
  Clock,
  ChevronLeft,
  ChevronRight,
  AlertTriangle,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { Modal } from '../../components/common/Modal';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';
import { historyService } from '../../services/historyService';
import { DetectionHistoryItem, DetectionHistoryListResponse } from '../../types/history';
import { extractErrorMessage } from '../../utils/errors';

export const HistoryPage: React.FC = () => {
  const navigate = useNavigate();
  const { hasPermission, user } = useAuth();
  const { showSuccess, showError } = useToast();

  const [data, setData] = useState<DetectionHistoryListResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [page, setPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(20);
  const [decisionFilter, setDecisionFilter] = useState<string>('ALL');

  // Deletion modal state
  const [recordToDelete, setRecordToDelete] = useState<DetectionHistoryItem | null>(null);
  const [isDeleting, setIsDeleting] = useState<boolean>(false);

  const canDelete = hasPermission('detection:delete');
  const canViewAll = hasPermission('detection:view_all');

  const fetchHistory = useCallback(
    async (targetPage = page, targetFilter = decisionFilter, targetSize = pageSize) => {
      try {
        setIsRefreshing(true);
        const res = await historyService.getHistory({
          page: targetPage,
          size: targetSize,
          decision: targetFilter === 'ALL' ? undefined : targetFilter,
        });
        setData(res);
      } catch (err: unknown) {
        const msg = extractErrorMessage(err, 'Failed to fetch detection history.');
        showError(msg, 'History Error');
      } finally {
        setIsLoading(false);
        setIsRefreshing(false);
      }
    },
    [page, decisionFilter, pageSize, showError]
  );

  useEffect(() => {
    fetchHistory(page, decisionFilter, pageSize);
  }, [fetchHistory, page, decisionFilter, pageSize]);

  const handleFilterChange = (newDecision: string) => {
    setDecisionFilter(newDecision);
    setPage(1);
  };

  const handlePageChange = (newPage: number) => {
    if (newPage < 1 || (data && newPage > data.pages)) return;
    setPage(newPage);
  };

  const handleDeleteConfirm = async () => {
    if (!recordToDelete) return;
    try {
      setIsDeleting(true);
      await historyService.deleteDetection(recordToDelete.id);
      showSuccess(`Detection record ${recordToDelete.id.slice(0, 8)} deleted successfully.`, 'Record Removed');
      setRecordToDelete(null);
      // Re-fetch current page
      fetchHistory();
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to delete detection record.');
      showError(msg, 'Deletion Failed');
    } finally {
      setIsDeleting(false);
    }
  };

  const getDecisionBadge = (decision?: string) => {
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

  const formatDate = (isoString: string) => {
    try {
      const d = new Date(isoString);
      return d.toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      });
    } catch {
      return isoString;
    }
  };

  return (
    <div data-testid="history-page" style={{ maxWidth: '1440px', margin: '0 auto' }}>
      <PageHeader
        title="Threat & Detection History"
        subtitle={
          canViewAll
            ? 'Persistent forensic log of all evaluated SQL queries across the platform'
            : 'Personal query evaluation history (filtered by your user account)'
        }
        icon={History}
        breadcrumbs={[
          { label: 'SOC Operations', to: '/dashboard' },
          { label: 'Threat History' },
        ]}
        actions={
          <button
            onClick={() => fetchHistory()}
            disabled={isRefreshing}
            title="Refresh history log"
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
              cursor: isRefreshing ? 'wait' : 'pointer',
            }}
          >
            <RefreshCw size={14} style={{ animation: isRefreshing ? 'spin 1s linear infinite' : 'none' }} />
            <span>Refresh</span>
          </button>
        }
      />

      {/* Filter Toolbar Card */}
      <Card
        style={{ marginBottom: '20px' }}
        noPadding
      >
        <div
          style={{
            padding: '14px 20px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '14px',
          }}
        >
          {/* Decision Filters */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <Filter size={14} />
              <span>Verdict:</span>
            </span>
            {['ALL', 'BLOCK', 'REVIEW', 'MONITOR', 'ALLOW'].map((d) => (
              <button
                key={d}
                onClick={() => handleFilterChange(d)}
                style={{
                  padding: '5px 12px',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.8125rem',
                  fontWeight: 600,
                  fontFamily: 'var(--font-mono)',
                  border: decisionFilter === d ? '1px solid #4F46E5' : '1px solid var(--border-subtle)',
                  backgroundColor: decisionFilter === d ? 'rgba(79, 70, 229, 0.15)' : 'rgba(255, 255, 255, 0.02)',
                  color: decisionFilter === d ? '#4F46E5' : 'var(--text-secondary)',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease',
                }}
              >
                {d}
              </button>
            ))}
          </div>

          {/* Page Size & Scope Indicator */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
              <span>Show:</span>
              <select
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setPage(1);
                }}
                style={{
                  backgroundColor: 'var(--bg-primary)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-sm)',
                  color: 'var(--text-primary)',
                  padding: '3px 8px',
                  fontSize: '0.8125rem',
                }}
              >
                <option value={10}>10 rows</option>
                <option value={20}>20 rows</option>
                <option value={50}>50 rows</option>
              </select>
            </div>

            <span
              style={{
                fontSize: '0.8125rem',
                padding: '2px 8px',
                borderRadius: '4px',
                backgroundColor: 'rgba(79, 70, 229, 0.06)',
                border: '1px solid rgba(79, 70, 229, 0.2)',
                color: '#4F46E5',
                fontFamily: 'var(--font-mono)',
              }}
            >
              Scope: {canViewAll ? 'GLOBAL_VIEW' : `USER_OWN (${user?.username})`}
            </span>
          </div>
        </div>
      </Card>

      {/* History Data Table Card */}
      <Card noPadding>
        {isLoading ? (
          <div style={{ padding: '60px 20px', display: 'flex', justifyContent: 'center' }}>
            <LoadingSpinner size={32} message="Loading forensic telemetry records..." />
          </div>
        ) : !data || data.items.length === 0 ? (
          <div
            style={{
              padding: '60px 20px',
              textAlign: 'center',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              gap: '12px',
            }}
          >
            <Shield size={36} color="var(--text-muted)" />
            <h3 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              No Detection Records Found
            </h3>
            <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', maxWidth: '400px' }}>
              {decisionFilter !== 'ALL'
                ? `No queries matched the verdict filter '${decisionFilter}'.`
                : 'No evaluated queries have been logged yet. Use the Detection Playground to run your first analysis.'}
            </p>
            <button
              onClick={() => navigate('/detection')}
              style={{
                marginTop: '8px',
                padding: '8px 16px',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--accent-cyan)',
                border: 'none',
                color: '#FFFFFF',
                fontSize: '0.8125rem',
                fontWeight: 700,
                cursor: 'pointer',
              }}
            >
              Go to Detection Playground
            </button>
          </div>
        ) : (
          <>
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
                    <th style={{ padding: '12px 18px' }}>Timestamp</th>
                    <th style={{ padding: '12px 18px', width: '120px' }}>Verdict</th>
                    <th style={{ padding: '12px 18px', width: '100px' }}>Risk Score</th>
                    <th style={{ padding: '12px 18px' }}>Fingerprint (SHA-256)</th>
                    <th style={{ padding: '12px 18px', width: '120px' }}>ML Confidence</th>
                    <th style={{ padding: '12px 18px', width: '100px' }}>Rules Fired</th>
                    <th style={{ padding: '12px 18px', width: '90px' }}>Latency</th>
                    <th style={{ padding: '12px 18px', width: '110px', textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((item, idx) => {
                    const badge = getDecisionBadge(item.decision as string);
                    return (
                      <tr
                        key={item.id}
                        style={{
                          borderBottom: '1px solid var(--border-subtle)',
                          fontSize: '0.8125rem',
                          backgroundColor: idx % 2 === 0 ? 'transparent' : 'rgba(255, 255, 255, 0.01)',
                          cursor: 'pointer',
                        }}
                        onClick={() => navigate(`/history/${item.id}`)}
                      >
                        <td
                          style={{
                            padding: '12px 18px',
                            color: 'var(--text-secondary)',
                            fontSize: '0.8125rem',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                            <Clock size={12} color="var(--text-muted)" />
                            <span>{formatDate(item.created_at)}</span>
                          </div>
                        </td>

                        <td style={{ padding: '12px 18px' }}>
                          <span
                            style={{
                              display: 'inline-block',
                              padding: '2px 8px',
                              borderRadius: '4px',
                              backgroundColor: badge.bg,
                              border: `1px solid ${badge.border}`,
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
                            padding: '12px 18px',
                            fontFamily: 'var(--font-mono)',
                            fontWeight: 700,
                            color: badge.color,
                          }}
                        >
                          {item.risk_score.toFixed(1)}
                        </td>

                        <td
                          style={{
                            padding: '12px 18px',
                            fontFamily: 'var(--font-mono)',
                            fontSize: '0.8125rem',
                            color: '#4338CA',
                          }}
                          title={item.input_hash}
                        >
                          {item.input_hash ? `${item.input_hash.slice(0, 16)}...` : 'N/A'}
                        </td>

                        <td
                          style={{
                            padding: '12px 18px',
                            fontFamily: 'var(--font-mono)',
                            color: 'var(--text-secondary)',
                            fontSize: '0.8125rem',
                          }}
                        >
                          {(item.ml_confidence * 100).toFixed(1)}%
                        </td>

                        <td
                          style={{
                            padding: '12px 18px',
                            fontFamily: 'var(--font-mono)',
                            color: item.rule_score > 0 ? '#DC2626' : 'var(--text-muted)',
                            fontWeight: item.rule_score > 0 ? 700 : 400,
                          }}
                        >
                          {item.matched_rules?.match_count || (item.rule_score > 0 ? 1 : 0)}
                        </td>

                        <td
                          style={{
                            padding: '12px 18px',
                            fontFamily: 'var(--font-mono)',
                            color: 'var(--text-muted)',
                            fontSize: '0.8125rem',
                          }}
                        >
                          {item.latency_ms.toFixed(1)} ms
                        </td>

                        <td
                          style={{ padding: '12px 18px', textAlign: 'right' }}
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: '6px' }}>
                            <button
                              onClick={() => navigate(`/history/${item.id}`)}
                              title="Inspect forensic details"
                              style={{
                                background: 'none',
                                border: 'none',
                                color: '#4F46E5',
                                cursor: 'pointer',
                                padding: '4px',
                              }}
                            >
                              <ExternalLink size={14} />
                            </button>

                            {canDelete && (
                              <button
                                onClick={() => setRecordToDelete(item)}
                                title="Delete record (Admin only)"
                                style={{
                                  background: 'none',
                                  border: 'none',
                                  color: 'var(--text-muted)',
                                  cursor: 'pointer',
                                  padding: '4px',
                                  transition: 'color 0.15s ease',
                                }}
                                onMouseEnter={(e) => (e.currentTarget.style.color = '#DC2626')}
                                onMouseLeave={(e) => (e.currentTarget.style.color = 'var(--text-muted)')}
                              >
                                <Trash2 size={14} />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Pagination Controls Footer */}
            <div
              style={{
                padding: '14px 20px',
                borderTop: '1px solid var(--border-subtle)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: '12px',
                backgroundColor: 'rgba(255, 255, 255, 0.01)',
              }}
            >
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                Showing page <strong>{data.page}</strong> of <strong>{data.pages}</strong> ({data.total} total detections)
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <button
                  onClick={() => handlePageChange(data.page - 1)}
                  disabled={data.page <= 1}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px',
                    padding: '5px 10px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(255, 255, 255, 0.04)',
                    border: '1px solid var(--border-subtle)',
                    color: data.page <= 1 ? 'var(--text-muted)' : 'var(--text-primary)',
                    fontSize: '0.8125rem',
                    cursor: data.page <= 1 ? 'not-allowed' : 'pointer',
                  }}
                >
                  <ChevronLeft size={14} />
                  <span>Previous</span>
                </button>

                <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                  {Array.from({ length: Math.min(5, data.pages) }, (_, i) => {
                    const pageNum = i + 1;
                    const isActive = pageNum === data.page;
                    return (
                      <button
                        key={pageNum}
                        onClick={() => handlePageChange(pageNum)}
                        style={{
                          width: '28px',
                          height: '28px',
                          borderRadius: 'var(--radius-sm)',
                          border: isActive ? '1px solid #4F46E5' : '1px solid var(--border-subtle)',
                          backgroundColor: isActive ? 'rgba(79, 70, 229, 0.15)' : 'transparent',
                          color: isActive ? '#4F46E5' : 'var(--text-secondary)',
                          fontSize: '0.8125rem',
                          fontWeight: isActive ? 700 : 500,
                          cursor: 'pointer',
                        }}
                      >
                        {pageNum}
                      </button>
                    );
                  })}
                </div>

                <button
                  onClick={() => handlePageChange(data.page + 1)}
                  disabled={data.page >= data.pages}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px',
                    padding: '5px 10px',
                    borderRadius: 'var(--radius-sm)',
                    backgroundColor: 'rgba(255, 255, 255, 0.04)',
                    border: '1px solid var(--border-subtle)',
                    color: data.page >= data.pages ? 'var(--text-muted)' : 'var(--text-primary)',
                    fontSize: '0.8125rem',
                    cursor: data.page >= data.pages ? 'not-allowed' : 'pointer',
                  }}
                >
                  <span>Next</span>
                  <ChevronRight size={14} />
                </button>
              </div>
            </div>
          </>
        )}
      </Card>

      {/* Delete Confirmation Modal */}
      <Modal
        isOpen={!!recordToDelete}
        onClose={() => setRecordToDelete(null)}
        title="Confirm Record Deletion"
        icon={<AlertTriangle size={20} color="#DC2626" />}
        footer={
          <>
            <button
              onClick={() => setRecordToDelete(null)}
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
              onClick={handleDeleteConfirm}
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
              {isDeleting ? 'Deleting...' : 'Permanently Delete'}
            </button>
          </>
        }
      >
        <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', lineHeight: '1.5', marginBottom: '12px' }}>
          Are you sure you want to permanently delete detection record{' '}
          <strong style={{ color: 'var(--text-primary)', fontFamily: 'var(--font-mono)' }}>
            {recordToDelete?.id}
          </strong>
          ?
        </p>
        <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
          This operation will remove the telemetry record from the persistent PostgreSQL database and record an immutable entry in the SOC audit log.
        </p>
      </Modal>
    </div>
  );
};

export default HistoryPage;
