/**
 * User Account Administration Page
 * Complete user governance interface with RBAC role assignment, status toggling, and create user workflows.
 */

import React, { useState, useEffect, useCallback } from 'react';
import {
  Users,
  UserPlus,
  RefreshCw,
  Shield,
  User,
  CheckCircle,
  XCircle,
  Edit2,
  Power,
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Eye,
  EyeOff,
  Search,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { Modal } from '../../components/common/Modal';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';
import { adminService } from '../../services/adminService';
import { UserResponse, UserListResponse, UserCreateRequest } from '../../types/user';
import { Role } from '../../types/rbac';
import { getRoleBadgeStyle, getRoleDisplayName } from '../../utils/rbac';
import { extractErrorMessage } from '../../utils/errors';

const AVAILABLE_ROLES: Role[] = ['admin', 'analyst', 'developer', 'ml_engineer', 'viewer'];

export const UsersPage: React.FC = () => {
  const { user: currentUser } = useAuth();
  const { showSuccess, showError } = useToast();

  const [data, setData] = useState<UserListResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [page, setPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(20);
  const [searchTerm, setSearchTerm] = useState<string>('');

  // Modals state
  const [isCreateOpen, setIsCreateOpen] = useState<boolean>(false);
  const [selectedUserForRole, setSelectedUserForRole] = useState<UserResponse | null>(null);
  const [selectedUserForStatus, setSelectedUserForStatus] = useState<UserResponse | null>(null);

  // Create form state
  const [createUsername, setCreateUsername] = useState<string>('');
  const [createEmail, setCreateEmail] = useState<string>('');
  const [createFullName, setCreateFullName] = useState<string>('');
  const [createPassword, setCreatePassword] = useState<string>('');
  const [createRole, setCreateRole] = useState<Role>('analyst');
  const [showCreatePassword, setShowCreatePassword] = useState<boolean>(false);
  const [isSubmittingCreate, setIsSubmittingCreate] = useState<boolean>(false);

  // Role edit state
  const [newRole, setNewRole] = useState<Role>('analyst');
  const [isSubmittingRole, setIsSubmittingRole] = useState<boolean>(false);

  // Status edit state
  const [isSubmittingStatus, setIsSubmittingStatus] = useState<boolean>(false);

  const fetchUsers = useCallback(
    async (targetPage = page, targetSize = pageSize) => {
      try {
        setIsRefreshing(true);
        const res = await adminService.listUsers({ page: targetPage, size: targetSize });
        setData(res);
      } catch (err: unknown) {
        const msg = extractErrorMessage(err, 'Failed to fetch user accounts.');
        showError(msg, 'User List Error');
      } finally {
        setIsLoading(false);
        setIsRefreshing(false);
      }
    },
    [page, pageSize, showError]
  );

  useEffect(() => {
    fetchUsers(page, pageSize);
  }, [fetchUsers, page, pageSize]);

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (createUsername.trim().length < 3) {
      showError('Username must be at least 3 characters.', 'Validation');
      return;
    }
    if (!createEmail.includes('@') || !createEmail.includes('.')) {
      showError('Please enter a valid email address.', 'Validation');
      return;
    }
    if (createPassword.length < 8) {
      showError('Password must be at least 8 characters.', 'Validation');
      return;
    }

    try {
      setIsSubmittingCreate(true);
      const payload: UserCreateRequest = {
        username: createUsername.trim(),
        email: createEmail.trim(),
        full_name: createFullName.trim() || undefined,
        password: createPassword,
        role: createRole,
      };

      await adminService.createUser(payload);
      showSuccess(`User account '${payload.username}' created successfully.`, 'User Created');
      setIsCreateOpen(false);
      // Reset form
      setCreateUsername('');
      setCreateEmail('');
      setCreateFullName('');
      setCreatePassword('');
      setCreateRole('analyst');
      fetchUsers();
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to create user account.');
      showError(msg, 'Creation Failed');
    } finally {
      setIsSubmittingCreate(false);
    }
  };

  const handleRoleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedUserForRole) return;

    if (selectedUserForRole.id === currentUser?.id && newRole !== 'admin') {
      showError('Administrators cannot demote their own account.', 'Self-Demotion Blocked');
      return;
    }

    try {
      setIsSubmittingRole(true);
      await adminService.updateUserRole(selectedUserForRole.id, newRole);
      showSuccess(
        `Role for '${selectedUserForRole.username}' updated to ${getRoleDisplayName(newRole)}.`,
        'Role Updated'
      );
      setSelectedUserForRole(null);
      fetchUsers();
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to update user role.');
      showError(msg, 'Role Update Failed');
    } finally {
      setIsSubmittingRole(false);
    }
  };

  const handleStatusSubmit = async () => {
    if (!selectedUserForStatus) return;

    if (selectedUserForStatus.id === currentUser?.id && selectedUserForStatus.is_active) {
      showError('Administrators cannot deactivate their own account.', 'Self-Deactivation Blocked');
      return;
    }

    const nextStatus = !selectedUserForStatus.is_active;

    try {
      setIsSubmittingStatus(true);
      await adminService.updateUserStatus(selectedUserForStatus.id, nextStatus);
      showSuccess(
        `Account '${selectedUserForStatus.username}' has been ${nextStatus ? 'activated' : 'deactivated'}.`,
        'Status Updated'
      );
      setSelectedUserForStatus(null);
      fetchUsers();
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to update account status.');
      showError(msg, 'Status Update Failed');
    } finally {
      setIsSubmittingStatus(false);
    }
  };

  return (
    <div data-testid="users-admin-page" style={{ maxWidth: '1440px', margin: '0 auto' }}>
      <PageHeader
        title="User Account Administration"
        subtitle="Manage user credentials, assign granular RBAC roles, and govern active session statuses"
        icon={Users}
        breadcrumbs={[
          { label: 'Security Administration', to: '/admin/users' },
          { label: 'User Management' },
        ]}
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <button
              onClick={() => fetchUsers()}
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

            <button
              onClick={() => setIsCreateOpen(true)}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                padding: '8px 16px',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--accent-cyan)',
                border: 'none',
                color: '#FFFFFF',
                fontSize: '0.8125rem',
                fontWeight: 700,
                cursor: 'pointer',
                boxShadow: 'var(--glow-cyan)',
              }}
            >
              <UserPlus size={16} />
              <span>Create User</span>
            </button>
          </div>
        }
      />

      {/* Search and Control Bar */}
      <Card style={{ padding: '14px 18px', marginBottom: '16px' }}>
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '12px',
          }}
        >
          {/* Search Input */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flex: '1', minWidth: '240px', maxWidth: '420px' }}>
            <div style={{ position: 'relative', width: '100%' }}>
              <Search
                size={16}
                color="var(--text-muted)"
                style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)' }}
              />
              <input
                type="text"
                placeholder="Search by username, email, or role..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                style={{
                  width: '100%',
                  padding: '7px 12px 7px 34px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-subtle)',
                  color: 'var(--text-primary)',
                  fontSize: '0.8125rem',
                  outline: 'none',
                }}
              />
            </div>
          </div>

          {/* Counts & Page Size */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
            <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>
              Total Accounts: <strong style={{ color: '#4F46E5' }}>{data?.total ?? 0}</strong>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>Page Size:</span>
              <select
                value={pageSize}
                onChange={(e) => {
                  const newSize = Number(e.target.value);
                  setPageSize(newSize);
                  setPage(1);
                  fetchUsers(1, newSize);
                }}
                style={{
                  padding: '5px 10px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-subtle)',
                  color: 'var(--text-primary)',
                  fontSize: '0.8125rem',
                  outline: 'none',
                  cursor: 'pointer',
                }}
              >
                <option value={20}>20 / page</option>
                <option value={50}>50 / page</option>
                <option value={100}>100 / page</option>
              </select>
            </div>
          </div>
        </div>
      </Card>

      {/* Main Users Table Card */}
      <Card noPadding>
        {isLoading ? (
          <div style={{ padding: '60px 20px', display: 'flex', justifyContent: 'center' }}>
            <LoadingSpinner size={32} message="Loading platform user accounts..." />
          </div>
        ) : !data || data.items.length === 0 ? (
          <div style={{ padding: '60px 20px', textAlign: 'center' }}>
            <Users size={36} color="var(--text-muted)" style={{ margin: '0 auto 12px' }} />
            <h3 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              No Users Registered
            </h3>
            <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '4px' }}>
              No user accounts found in the database.
            </p>
          </div>
        ) : (
          <>
            <div style={{ overflowX: 'auto' }}>
              <table className="sq-user-table" style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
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
                    <th style={{ padding: '12px 18px' }}>User</th>
                    <th style={{ padding: '12px 18px' }}>Email</th>
                    <th style={{ padding: '12px 18px', width: '140px' }}>Role</th>
                    <th style={{ padding: '12px 18px', width: '120px' }}>Status</th>
                    <th style={{ padding: '12px 18px', width: '160px' }}>Created</th>
                    <th style={{ padding: '12px 18px', width: '120px', textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items
                    .filter((u) => {
                      if (!searchTerm.trim()) return true;
                      const term = searchTerm.toLowerCase();
                      return (
                        u.username.toLowerCase().includes(term) ||
                        u.email.toLowerCase().includes(term) ||
                        (u.full_name && u.full_name.toLowerCase().includes(term)) ||
                        u.role.toLowerCase().includes(term)
                      );
                    })
                    .map((u, idx) => {
                    const roleBadge = getRoleBadgeStyle(u.role as Role);
                    const isSelf = u.id === currentUser?.id;

                    return (
                      <tr
                        key={u.id}
                        style={{
                          borderBottom: '1px solid var(--border-subtle)',
                          fontSize: '0.8125rem',
                          backgroundColor: idx % 2 === 0 ? 'transparent' : 'rgba(255, 255, 255, 0.01)',
                        }}
                      >
                        {/* User Identity */}
                        <td style={{ padding: '12px 18px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                            <div
                              style={{
                                width: '32px',
                                height: '32px',
                                borderRadius: '50%',
                                backgroundColor: 'rgba(79, 70, 229, 0.1)',
                                border: '1px solid rgba(79, 70, 229, 0.25)',
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                                flexShrink: 0,
                              }}
                            >
                              <User size={16} color="#4F46E5" />
                            </div>
                            <div>
                              <div style={{ fontWeight: 700, color: 'var(--text-primary)' }}>
                                {u.full_name || u.username}
                                {isSelf && (
                                  <span
                                    style={{
                                      marginLeft: '6px',
                                      fontSize: '0.8125rem',
                                      padding: '1px 5px',
                                      borderRadius: '3px',
                                      backgroundColor: 'rgba(79, 70, 229, 0.15)',
                                      color: '#4F46E5',
                                      fontWeight: 700,
                                    }}
                                  >
                                    YOU
                                  </span>
                                )}
                              </div>
                              <div style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                                @{u.username}
                              </div>
                            </div>
                          </div>
                        </td>

                        {/* Email */}
                        <td style={{ padding: '12px 18px', color: 'var(--text-secondary)' }}>
                          {u.email}
                        </td>

                        {/* Role */}
                        <td style={{ padding: '12px 18px' }}>
                          <span
                            style={{
                              display: 'inline-block',
                              padding: '2px 8px',
                              borderRadius: '4px',
                              backgroundColor: roleBadge.bg,
                              border: `1px solid ${roleBadge.border}`,
                              color: roleBadge.color,
                              fontSize: '0.8125rem',
                              fontWeight: 700,
                              fontFamily: 'var(--font-mono)',
                              textTransform: 'uppercase',
                            }}
                          >
                            {getRoleDisplayName(u.role as Role)}
                          </span>
                        </td>

                        {/* Status */}
                        <td style={{ padding: '12px 18px' }}>
                          <span
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              padding: '2px 8px',
                              borderRadius: '4px',
                              backgroundColor: u.is_active ? 'rgba(16, 185, 129, 0.1)' : 'rgba(244, 63, 94, 0.1)',
                              border: `1px solid ${u.is_active ? 'rgba(16, 185, 129, 0.3)' : 'rgba(244, 63, 94, 0.3)'}`,
                              color: u.is_active ? '#047857' : '#B91C1C',
                              fontSize: '0.8125rem',
                              fontWeight: 700,
                              textTransform: 'uppercase',
                            }}
                          >
                            {u.is_active ? (
                              <>
                                <CheckCircle size={10} />
                                <span>Active</span>
                              </>
                            ) : (
                              <>
                                <XCircle size={10} />
                                <span>Inactive</span>
                              </>
                            )}
                          </span>
                        </td>

                        {/* Created At */}
                        <td style={{ padding: '12px 18px', color: 'var(--text-muted)', fontSize: '0.8125rem' }}>
                          {new Date(u.created_at).toLocaleDateString()}
                        </td>

                        {/* Actions */}
                        <td style={{ padding: '12px 18px', textAlign: 'right' }}>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: '8px' }}>
                            <button
                              onClick={() => {
                                setSelectedUserForRole(u);
                                setNewRole(u.role as Role);
                              }}
                              title="Modify user role"
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: '4px',
                                padding: '4px 8px',
                                borderRadius: 'var(--radius-sm)',
                                backgroundColor: 'rgba(255, 255, 255, 0.05)',
                                border: '1px solid var(--border-subtle)',
                                color: 'var(--text-secondary)',
                                fontSize: '0.8125rem',
                                cursor: 'pointer',
                              }}
                            >
                              <Edit2 size={12} />
                              <span>Role</span>
                            </button>

                            <button
                              onClick={() => setSelectedUserForStatus(u)}
                              title={u.is_active ? 'Deactivate user' : 'Activate user'}
                              disabled={isSelf && u.is_active}
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: '4px',
                                padding: '4px 8px',
                                borderRadius: 'var(--radius-sm)',
                                backgroundColor: u.is_active ? 'rgba(244, 63, 94, 0.08)' : 'rgba(16, 185, 129, 0.08)',
                                border: `1px solid ${u.is_active ? 'rgba(244, 63, 94, 0.25)' : 'rgba(16, 185, 129, 0.25)'}`,
                                color: u.is_active ? '#B91C1C' : '#047857',
                                fontSize: '0.8125rem',
                                cursor: isSelf && u.is_active ? 'not-allowed' : 'pointer',
                                opacity: isSelf && u.is_active ? 0.4 : 1,
                              }}
                            >
                              <Power size={12} />
                              <span>{u.is_active ? 'Disable' : 'Enable'}</span>
                            </button>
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
                Showing page <strong>{data.page}</strong> of <strong>{data.pages}</strong> ({data.total} registered accounts)
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <button
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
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

                <button
                  onClick={() => setPage((p) => Math.min(data.pages, p + 1))}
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

      {/* Create User Modal */}
      <Modal
        isOpen={isCreateOpen}
        onClose={() => setIsCreateOpen(false)}
        title="Create New User Account"
        subtitle="Provision access credentials and assign predefined role"
        icon={<UserPlus size={20} color="#4F46E5" />}
        footer={
          <>
            <button
              type="button"
              onClick={() => setIsCreateOpen(false)}
              disabled={isSubmittingCreate}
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
              type="button"
              onClick={handleCreateSubmit}
              disabled={isSubmittingCreate}
              style={{
                padding: '8px 20px',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--accent-cyan)',
                border: 'none',
                color: '#FFFFFF',
                fontSize: '0.8125rem',
                fontWeight: 700,
                cursor: isSubmittingCreate ? 'wait' : 'pointer',
              }}
            >
              {isSubmittingCreate ? 'Creating...' : 'Create Account'}
            </button>
          </>
        }
      >
        <form onSubmit={handleCreateSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.8125rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
              Username *
            </label>
            <input
              type="text"
              required
              value={createUsername}
              onChange={(e) => setCreateUsername(e.target.value)}
              placeholder="e.g. analyst_sec"
              style={{
                width: '100%',
                padding: '8px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: '#F8FAFC',
                border: '1px solid var(--border-medium)',
                color: 'var(--text-primary)',
                fontSize: '0.875rem',
                outline: 'none',
              }}
            />
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '0.8125rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
              Email Address *
            </label>
            <input
              type="email"
              required
              value={createEmail}
              onChange={(e) => setCreateEmail(e.target.value)}
              placeholder="e.g. analyst@sqlshield.internal"
              style={{
                width: '100%',
                padding: '8px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: '#F8FAFC',
                border: '1px solid var(--border-medium)',
                color: 'var(--text-primary)',
                fontSize: '0.875rem',
                outline: 'none',
              }}
            />
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '0.8125rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
              Full Display Name
            </label>
            <input
              type="text"
              value={createFullName}
              onChange={(e) => setCreateFullName(e.target.value)}
              placeholder="e.g. Sarah Connor"
              style={{
                width: '100%',
                padding: '8px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: '#F8FAFC',
                border: '1px solid var(--border-medium)',
                color: 'var(--text-primary)',
                fontSize: '0.875rem',
                outline: 'none',
              }}
            />
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '0.8125rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
              Temporary Password * (min 8 chars)
            </label>
            <div style={{ position: 'relative' }}>
              <input
                type={showCreatePassword ? 'text' : 'password'}
                required
                value={createPassword}
                onChange={(e) => setCreatePassword(e.target.value)}
                placeholder="••••••••••••"
                style={{
                  width: '100%',
                  padding: '8px 36px 8px 12px',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: '#F8FAFC',
                  border: '1px solid var(--border-medium)',
                  color: 'var(--text-primary)',
                  fontSize: '0.875rem',
                  outline: 'none',
                }}
              />
              <button
                type="button"
                onClick={() => setShowCreatePassword((p) => !p)}
                style={{
                  position: 'absolute',
                  right: '8px',
                  top: '50%',
                  transform: 'translateY(-50%)',
                  background: 'none',
                  border: 'none',
                  color: 'var(--text-muted)',
                  cursor: 'pointer',
                }}
              >
                {showCreatePassword ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '0.8125rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
              Role Assignment *
            </label>
            <select
              value={createRole}
              onChange={(e) => setCreateRole(e.target.value as Role)}
              style={{
                width: '100%',
                padding: '8px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: '#F8FAFC',
                border: '1px solid var(--border-medium)',
                color: 'var(--text-primary)',
                fontSize: '0.875rem',
              }}
            >
              {AVAILABLE_ROLES.map((r) => (
                <option key={r} value={r}>
                  {getRoleDisplayName(r)} ({r})
                </option>
              ))}
            </select>
          </div>
        </form>
      </Modal>

      {/* Change Role Modal */}
      <Modal
        isOpen={!!selectedUserForRole}
        onClose={() => setSelectedUserForRole(null)}
        title="Modify Role Assignment"
        subtitle={`Updating role permissions for @${selectedUserForRole?.username}`}
        icon={<Shield size={20} color="#4F46E5" />}
        footer={
          <>
            <button
              onClick={() => setSelectedUserForRole(null)}
              disabled={isSubmittingRole}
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
              onClick={handleRoleSubmit}
              disabled={
                isSubmittingRole ||
                (selectedUserForRole?.id === currentUser?.id && newRole !== 'admin')
              }
              style={{
                padding: '8px 20px',
                borderRadius: 'var(--radius-sm)',
                background:
                  selectedUserForRole?.id === currentUser?.id && newRole !== 'admin'
                    ? '#1e293b'
                    : 'var(--accent-cyan)',
                border: 'none',
                color:
                  selectedUserForRole?.id === currentUser?.id && newRole !== 'admin'
                    ? '#64748b'
                    : '#F5F7FA',
                fontSize: '0.8125rem',
                fontWeight: 700,
                cursor:
                  selectedUserForRole?.id === currentUser?.id && newRole !== 'admin'
                    ? 'not-allowed'
                    : isSubmittingRole
                    ? 'wait'
                    : 'pointer',
              }}
            >
              {isSubmittingRole ? 'Saving...' : 'Update Role'}
            </button>
          </>
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.8125rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
              Select New RBAC Role:
            </label>
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as Role)}
              style={{
                width: '100%',
                padding: '10px 12px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: '#F8FAFC',
                border: '1px solid var(--border-medium)',
                color: 'var(--text-primary)',
                fontSize: '0.875rem',
              }}
            >
              {AVAILABLE_ROLES.map((r) => (
                <option key={r} value={r}>
                  {getRoleDisplayName(r)} ({r})
                </option>
              ))}
            </select>
          </div>

          {selectedUserForRole?.id === currentUser?.id && newRole !== 'admin' && (
            <div
              style={{
                padding: '10px 14px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'rgba(244, 63, 94, 0.1)',
                border: '1px solid rgba(244, 63, 94, 0.3)',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                color: '#B91C1C',
                fontSize: '0.8125rem',
              }}
            >
              <AlertTriangle size={14} />
              <span>Self-demotion prevention: Administrators cannot remove admin role from themselves.</span>
            </div>
          )}
        </div>
      </Modal>

      {/* Toggle Status Modal */}
      <Modal
        isOpen={!!selectedUserForStatus}
        onClose={() => setSelectedUserForStatus(null)}
        title={selectedUserForStatus?.is_active ? 'Deactivate Account' : 'Activate Account'}
        icon={<Power size={20} color={selectedUserForStatus?.is_active ? '#B91C1C' : '#047857'} />}
        footer={
          <>
            <button
              onClick={() => setSelectedUserForStatus(null)}
              disabled={isSubmittingStatus}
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
              onClick={handleStatusSubmit}
              disabled={
                isSubmittingStatus ||
                (selectedUserForStatus?.id === currentUser?.id && selectedUserForStatus?.is_active)
              }
              style={{
                padding: '8px 20px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: selectedUserForStatus?.is_active
                  ? 'rgba(244, 63, 94, 0.2)'
                  : 'rgba(16, 185, 129, 0.2)',
                border: `1px solid ${selectedUserForStatus?.is_active ? '#B91C1C' : '#047857'}`,
                color: selectedUserForStatus?.is_active ? '#B91C1C' : '#047857',
                fontSize: '0.8125rem',
                fontWeight: 700,
                cursor:
                  selectedUserForStatus?.id === currentUser?.id && selectedUserForStatus?.is_active
                    ? 'not-allowed'
                    : isSubmittingStatus
                    ? 'wait'
                    : 'pointer',
              }}
            >
              {isSubmittingStatus
                ? 'Updating...'
                : selectedUserForStatus?.is_active
                ? 'Deactivate User'
                : 'Activate User'}
            </button>
          </>
        }
      >
        <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', lineHeight: '1.5', marginBottom: '8px' }}>
          Are you sure you want to {selectedUserForStatus?.is_active ? 'deactivate' : 'reactivate'} user account{' '}
          <strong style={{ color: 'var(--text-primary)' }}>@{selectedUserForStatus?.username}</strong>?
        </p>
        {selectedUserForStatus?.is_active && (
          <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
            Deactivating this user will revoke all active refresh tokens and block future authentication attempts until reactivated.
          </p>
        )}
      </Modal>
    </div>
  );
};

export default UsersPage;
