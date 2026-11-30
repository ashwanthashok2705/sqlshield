/**
 * Security Audit Trail Page
 * Provides forensic exploration of immutable security audit logs.
 * Enforces 'audit:view' RBAC permission.
 */

import React, { useCallback, useEffect, useState } from 'react';
import {
  ShieldCheck,
  RefreshCw,
  Info,
  Calendar,
  User,
  Activity,
  Globe,
  FileCode,
  Copy,
  Check,
  ChevronLeft,
  ChevronRight,
  Eye,
  AlertTriangle,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { Modal } from '../../components/common/Modal';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { adminService } from '../../services/adminService';
import { AuditLogItem } from '../../types/audit';

const ACTION_OPTIONS = [
  { value: 'ALL', label: 'All Security Actions' },
  { value: 'LOGIN_SUCCESS', label: 'Login Success' },
  { value: 'LOGIN_FAILURE', label: 'Login Failure' },
  { value: 'TOKEN_ROTATED', label: 'Token Rotated' },
  { value: 'USER_CREATED', label: 'User Created' },
  { value: 'USER_UPDATED', label: 'User Updated' },
  { value: 'ROLE_UPDATED', label: 'Role Updated' },
  { value: 'STATUS_UPDATED', label: 'Status Updated' },
  { value: 'DETECTION_DELETED', label: 'Detection Deleted' },
];

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [page, setPage] = useState<number>(1);
  const [size, setSize] = useState<number>(20);
  const [pages, setPages] = useState<number>(1);
  const [actionFilter, setActionFilter] = useState<string>('ALL');
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Detail Modal State
  const [selectedLog, setSelectedLog] = useState<AuditLogItem | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const fetchLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await adminService.listAuditLogs({
        page,
        size,
        action: actionFilter === 'ALL' ? undefined : actionFilter,
      });
      setLogs(res.items);
      setTotal(res.total);
      setPages(res.pages);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to retrieve immutable audit logs';
      setError(msg);
    } finally {
      setLoading(false);
    }
  }, [page, size, actionFilter]);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  const handleActionChange = (newAction: string) => {
    setActionFilter(newAction);
    setPage(1);
  };

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const getActionBadgeStyle = (action: string) => {
    switch (action) {
      case 'LOGIN_SUCCESS':
        return { bg: 'rgba(16, 185, 129, 0.1)', border: 'rgba(16, 185, 129, 0.3)', color: '#047857' };
      case 'LOGIN_FAILURE':
        return { bg: 'rgba(244, 63, 94, 0.1)', border: 'rgba(244, 63, 94, 0.3)', color: '#B91C1C' };
      case 'TOKEN_ROTATED':
        return { bg: 'rgba(168, 85, 247, 0.1)', border: 'rgba(168, 85, 247, 0.3)', color: '#7C3AED' };
      case 'USER_CREATED':
      case 'ROLE_UPDATED':
        return { bg: 'rgba(79, 70, 229, 0.1)', border: 'rgba(79, 70, 229, 0.3)', color: '#4F46E5' };
      case 'STATUS_UPDATED':
      case 'DETECTION_DELETED':
        return { bg: 'rgba(245, 158, 11, 0.1)', border: 'rgba(245, 158, 11, 0.3)', color: '#B45309' };
      default:
        return { bg: 'rgba(255, 255, 255, 0.05)', border: 'rgba(255, 255, 255, 0.2)', color: 'var(--text-secondary)' };
    }
  };

  return (
    <div data-testid="audit-logs-page" style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <PageHeader
        title="Security Audit Logs"
        subtitle="Immutable append-only audit trail tracking security incidents, user mutations, and authentication"
        icon={ShieldCheck}
        breadcrumbs={[{ label: 'Administration' }, { label: 'Audit Logs' }]}
        actions={
          <button
            onClick={() => fetchLogs()}
            disabled={loading}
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
              cursor: loading ? 'not-allowed' : 'pointer',
            }}
          >
            <RefreshCw size={14} className={loading ? 'spin' : ''} />
            Refresh
          </button>
        }
      />

      {/* Security Note Banner */}
      <div
        style={{
          display: 'flex',
          alignItems: 'flex-start',
          gap: '12px',
          padding: '12px 16px',
          borderRadius: 'var(--radius-md)',
          backgroundColor: 'rgba(79, 70, 229, 0.04)',
          border: '1px solid rgba(79, 70, 229, 0.2)',
          fontSize: '0.8125rem',
          color: 'var(--text-secondary)',
          lineHeight: 1.5,
        }}
      >
        <Info size={18} color="#4F46E5" style={{ flexShrink: 0, marginTop: '2px' }} />
        <div>
          <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>Security Compliance Notice:</span> All
          administrative mutations, session lifecycle events, and token rotations are permanently committed to an
          immutable PostgreSQL audit partition. Passwords, secrets, and authorization bearer tokens are permanently
          sanitized prior to storage.
        </div>
      </div>

      {/* Filter and Control Bar */}
      <Card style={{ padding: '16px' }}>
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '12px',
          }}
        >
          {/* Action Filter */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', fontWeight: 600 }}>
              Action Filter:
            </span>
            <select
              value={actionFilter}
              onChange={(e) => handleActionChange(e.target.value)}
              style={{
                padding: '6px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-primary)',
                fontSize: '0.8125rem',
                outline: 'none',
              }}
            >
              {ACTION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          {/* Metrics summary & Page Size */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
            <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>
              Total Events: <strong style={{ color: '#4F46E5' }}>{total}</strong>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>Page Size:</span>
              <select
                value={size}
                onChange={(e) => {
                  setSize(Number(e.target.value));
                  setPage(1);
                }}
                style={{
                  padding: '4px 8px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-subtle)',
                  color: 'var(--text-primary)',
                  fontSize: '0.8125rem',
                  outline: 'none',
                }}
              >
                <option value={10}>10</option>
                <option value={20}>20</option>
                <option value={50}>50</option>
              </select>
            </div>
          </div>
        </div>
      </Card>

      {/* Error Display */}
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

      {/* Main Table Card */}
      <Card style={{ padding: '0px', overflow: 'hidden' }}>
        {loading ? (
          <div style={{ padding: '48px', display: 'flex', justifyContent: 'center' }}>
            <LoadingSpinner size={32} message="Loading immutable audit logs..." />
          </div>
        ) : logs.length === 0 ? (
          <div
            style={{
              padding: '48px',
              textAlign: 'center',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              gap: '12px',
            }}
          >
            <ShieldCheck size={36} color="var(--text-muted)" />
            <div style={{ fontSize: '1rem', fontWeight: 600, color: 'var(--text-primary)' }}>
              No audit records found
            </div>
            <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)', maxWidth: '400px' }}>
              {actionFilter !== 'ALL'
                ? `No events matching '${actionFilter}'. Try selecting another action filter.`
                : 'No security events have been logged in the system yet.'}
            </div>
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="sq-audit-table"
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
                  <th style={{ padding: '12px 16px' }}>Timestamp (UTC)</th>
                  <th style={{ padding: '12px 16px' }}>Action</th>
                  <th style={{ padding: '12px 16px' }}>Actor ID</th>
                  <th style={{ padding: '12px 16px' }}>Resource Target</th>
                  <th style={{ padding: '12px 16px' }}>Client IP</th>
                  <th style={{ padding: '12px 16px', textAlign: 'right' }}>Forensic Detail</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((item) => {
                  const badge = getActionBadgeStyle(item.action);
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
                      <td style={{ padding: '12px 16px', fontFamily: 'var(--font-mono)' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', color: 'var(--text-secondary)' }}>
                          <Calendar size={13} />
                          <span style={{ fontFamily: 'var(--font-mono)' }}>
                            {new Date(item.timestamp).toLocaleString()}
                          </span>
                        </div>
                      </td>

                      <td style={{ padding: '12px 16px' }}>
                        <span
                          style={{
                            display: 'inline-block',
                            padding: '3px 8px',
                            borderRadius: '4px',
                            backgroundColor: badge.bg,
                            border: `1px solid ${badge.border}`,
                            color: badge.color,
                            fontSize: '0.8125rem',
                            fontWeight: 700,
                            fontFamily: 'var(--font-mono)',
                          }}
                        >
                          {item.action}
                        </span>
                      </td>

                      <td style={{ padding: '12px 16px', fontFamily: 'var(--font-mono)' }}>
                        {item.actor_id ? (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                            <User size={13} color="var(--text-muted)" />
                            <span title={item.actor_id} style={{ color: 'var(--text-primary)' }}>
                              {item.actor_id.substring(0, 8)}...
                            </span>
                          </div>
                        ) : (
                          <span style={{ color: 'var(--text-muted)', fontStyle: 'italic' }}>System/Anonymous</span>
                        )}
                      </td>

                      <td style={{ padding: '12px 16px' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span
                            style={{
                              padding: '2px 6px',
                              borderRadius: '3px',
                              backgroundColor: 'rgba(255, 255, 255, 0.05)',
                              color: 'var(--text-secondary)',
                              fontSize: '0.8125rem',
                              fontWeight: 600,
                            }}
                          >
                            {item.entity_type}
                          </span>
                          <span
                            style={{
                              fontFamily: 'var(--font-mono)',
                              color: 'var(--text-secondary)',
                              fontSize: '0.8125rem',
                            }}
                            title={item.entity_id}
                          >
                            {item.entity_id.length > 12 ? `${item.entity_id.substring(0, 12)}...` : item.entity_id}
                          </span>
                        </div>
                      </td>

                      <td style={{ padding: '12px 16px', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                        {item.ip_address ? (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                            <Globe size={13} color="var(--text-muted)" />
                            <span>{item.ip_address}</span>
                          </div>
                        ) : (
                          <span style={{ color: 'var(--text-muted)' }}>—</span>
                        )}
                      </td>

                      <td style={{ padding: '12px 16px', textAlign: 'right' }}>
                        <button
                          onClick={() => setSelectedLog(item)}
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '4px',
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
                          <Eye size={13} />
                          Details
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Toolbar */}
        {pages > 1 && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '12px 16px',
              borderTop: '1px solid var(--border-subtle)',
              backgroundColor: 'rgba(255, 255, 255, 0.01)',
              fontSize: '0.8125rem',
              color: 'var(--text-secondary)',
            }}
          >
            <div>
              Showing Page <strong style={{ color: 'var(--text-primary)' }}>{page}</strong> of{' '}
              <strong style={{ color: 'var(--text-primary)' }}>{pages}</strong> ({total} total items)
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <button
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page <= 1}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '4px',
                  padding: '6px 10px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-subtle)',
                  color: page <= 1 ? 'var(--text-muted)' : 'var(--text-primary)',
                  cursor: page <= 1 ? 'not-allowed' : 'pointer',
                  fontSize: '0.8125rem',
                }}
              >
                <ChevronLeft size={14} />
                Previous
              </button>

              <button
                onClick={() => setPage((p) => Math.min(pages, p + 1))}
                disabled={page >= pages}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '4px',
                  padding: '6px 10px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-subtle)',
                  color: page >= pages ? 'var(--text-muted)' : 'var(--text-primary)',
                  cursor: page >= pages ? 'not-allowed' : 'pointer',
                  fontSize: '0.8125rem',
                }}
              >
                Next
                <ChevronRight size={14} />
              </button>
            </div>
          </div>
        )}
      </Card>

      {/* Forensic Event Detail Modal */}
      {selectedLog && (
        <Modal
          isOpen={true}
          title="Audit Log Event Inspection"
          onClose={() => setSelectedLog(null)}
          maxWidth="700px"
          footer={
            <div style={{ display: 'flex', justifyContent: 'flex-end', width: '100%' }}>
              <button
                onClick={() => setSelectedLog(null)}
                style={{
                  padding: '8px 16px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-subtle)',
                  color: 'var(--text-primary)',
                  fontSize: '0.8125rem',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                Close
              </button>
            </div>
          }
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            {/* Metadata Grid */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
                gap: '12px',
                padding: '14px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-subtle)',
                fontSize: '0.8125rem',
              }}
            >
              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.8125rem' }}>EVENT ID</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px', marginTop: '2px' }}>
                  <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                    {selectedLog.id}
                  </span>
                  <button
                    onClick={() => handleCopy(selectedLog.id, 'event-id')}
                    style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer' }}
                  >
                    {copiedId === 'event-id' ? <Check size={12} color="#059669" /> : <Copy size={12} />}
                  </button>
                </div>
              </div>

              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.8125rem' }}>ACTION CODE</span>
                <span
                  style={{
                    display: 'inline-block',
                    marginTop: '2px',
                    fontWeight: 700,
                    fontFamily: 'var(--font-mono)',
                    color: getActionBadgeStyle(selectedLog.action).color,
                  }}
                >
                  {selectedLog.action}
                </span>
              </div>

              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.8125rem' }}>TIMESTAMP</span>
                <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                  {new Date(selectedLog.timestamp).toISOString()}
                </span>
              </div>

              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.8125rem' }}>ACTOR ID</span>
                <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                  {selectedLog.actor_id || 'System / None'}
                </span>
              </div>

              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.8125rem' }}>
                  TARGET ENTITY
                </span>
                <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                  {selectedLog.entity_type} ({selectedLog.entity_id})
                </span>
              </div>

              <div>
                <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.8125rem' }}>CLIENT IP</span>
                <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                  {selectedLog.ip_address || 'Not Recorded'}
                </span>
              </div>
            </div>

            {/* Sanitized JSON Details */}
            <div>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: '6px',
                }}
              >
                <span
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    color: 'var(--text-secondary)',
                    textTransform: 'uppercase',
                  }}
                >
                  <FileCode size={14} color="#4F46E5" />
                  Sanitized Event Payload
                </span>
                {selectedLog.details && (
                  <button
                    onClick={() => handleCopy(JSON.stringify(selectedLog.details, null, 2), 'payload')}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px',
                      background: 'none',
                      border: 'none',
                      color: '#4F46E5',
                      fontSize: '0.8125rem',
                      cursor: 'pointer',
                    }}
                  >
                    {copiedId === 'payload' ? <Check size={12} color="#059669" /> : <Copy size={12} />}
                    Copy JSON
                  </button>
                )}
              </div>

              <pre
                style={{
                  margin: 0,
                  padding: '12px',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: '#F1F5F9',
                  border: '1px solid var(--border-subtle)',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.8125rem',
                  color: 'var(--text-primary)',
                  maxHeight: '220px',
                  overflowY: 'auto',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                }}
              >
                {selectedLog.details && Object.keys(selectedLog.details).length > 0
                  ? JSON.stringify(selectedLog.details, null, 2)
                  : '// No additional metadata payload for this event'}
              </pre>
            </div>

            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                fontSize: '0.8125rem',
                color: 'var(--text-muted)',
              }}
            >
              <Activity size={12} />
              <span>
                Immutable write-only record. Editing or deletion of security audit events is strictly forbidden by policy.
              </span>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

export default AuditLogsPage;
