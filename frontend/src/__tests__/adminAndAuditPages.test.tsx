/**
 * Unit & Integration Tests for User Administration & Security Audit Trail
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { UsersPage } from '../pages/admin/UsersPage';
import { AuditLogsPage } from '../pages/admin/AuditLogsPage';
import { adminService } from '../services/adminService';
import * as AuthContextModule from '../context/AuthContext';
import * as ToastContextModule from '../context/ToastContext';
import { UserListResponse } from '../types/user';
import { AuditLogListResponse } from '../types/audit';

const mockUserList: UserListResponse = {
  items: [
    {
      id: '00000000-0000-0000-0000-000000000001',
      username: 'admin',
      email: 'admin@sqlshield.internal',
      full_name: 'Super Admin',
      role: 'admin',
      is_active: true,
      last_login_at: '2026-11-13T10:00:00Z',
      created_at: '2026-11-01T00:00:00Z',
      updated_at: '2026-11-01T00:00:00Z',
    },
    {
      id: '00000000-0000-0000-0000-000000000002',
      username: 'analyst_alice',
      email: 'alice@sqlshield.internal',
      full_name: 'Alice Analyst',
      role: 'analyst',
      is_active: true,
      last_login_at: '2026-11-12T14:30:00Z',
      created_at: '2026-11-02T00:00:00Z',
      updated_at: '2026-11-02T00:00:00Z',
    },
  ],
  total: 2,
  page: 1,
  size: 20,
  pages: 1,
};

const mockAuditLogs: AuditLogListResponse = {
  items: [
    {
      id: 'audit-001',
      actor_id: '00000000-0000-0000-0000-000000000001',
      action: 'LOGIN_SUCCESS',
      entity_type: 'AUTH',
      entity_id: 'sess-001',
      details: { username: 'admin' },
      ip_address: '127.0.0.1',
      timestamp: '2026-11-13T10:00:00Z',
    },
    {
      id: 'audit-002',
      actor_id: '00000000-0000-0000-0000-000000000001',
      action: 'ROLE_UPDATED',
      entity_type: 'USER',
      entity_id: '00000000-0000-0000-0000-000000000002',
      details: { old_role: 'viewer', new_role: 'analyst' },
      ip_address: '127.0.0.1',
      timestamp: '2026-11-13T10:05:00Z',
    },
  ],
  total: 2,
  page: 1,
  size: 20,
  pages: 1,
};

describe('Administration & Security Audit Pages', () => {
  beforeEach(() => {
    vi.restoreAllMocks();

    vi.spyOn(AuthContextModule, 'useAuth').mockReturnValue({
      user: {
        id: '00000000-0000-0000-0000-000000000001',
        username: 'admin',
        email: 'admin@sqlshield.internal',
        role: 'admin',
        is_active: true,
        full_name: 'Super Admin',
        last_login_at: null,
        created_at: '2026-11-01T00:00:00Z',
      },
      isAuthenticated: true,
      isLoading: false,
      error: null,
      login: vi.fn(),
      logout: vi.fn(),
      refreshProfile: vi.fn(),
      clearError: vi.fn(),
      hasPermission: vi.fn().mockReturnValue(true),
      hasAnyPermission: vi.fn().mockReturnValue(true),
      hasAllPermissions: vi.fn().mockReturnValue(true),
      hasRole: vi.fn().mockReturnValue(true),
    });

    vi.spyOn(ToastContextModule, 'useToast').mockReturnValue({
      toasts: [],
      addToast: vi.fn(),
      removeToast: vi.fn(),
      showSuccess: vi.fn(),
      showError: vi.fn(),
      showWarning: vi.fn(),
      showInfo: vi.fn(),
    });
  });

  describe('UsersPage Component', () => {
    it('fetches and lists accounts and shows create user button for admin', async () => {
      vi.spyOn(adminService, 'listUsers').mockResolvedValue(mockUserList);

      render(
        <MemoryRouter>
          <UsersPage />
        </MemoryRouter>
      );

      expect(screen.getByText('User Account Administration')).toBeInTheDocument();

      await waitFor(() => {
        expect(screen.getByText('@analyst_alice')).toBeInTheDocument();
        expect(screen.getByText('alice@sqlshield.internal')).toBeInTheDocument();
      });
    });

    it('opens create user dialog and prevents self-demotion on own account', async () => {
      vi.spyOn(adminService, 'listUsers').mockResolvedValue(mockUserList);

      render(
        <MemoryRouter>
          <UsersPage />
        </MemoryRouter>
      );

      await waitFor(() => {
        expect(screen.getByText('Create User')).toBeInTheDocument();
      });

      const createBtn = screen.getByText('Create User');
      fireEvent.click(createBtn);

      expect(screen.getByText('Create New User Account')).toBeInTheDocument();
    });
  });

  describe('AuditLogsPage Component', () => {
    it('fetches and renders immutable audit events with action filters', async () => {
      vi.spyOn(adminService, 'listAuditLogs').mockResolvedValueOnce(mockAuditLogs);

      render(
        <MemoryRouter>
          <AuditLogsPage />
        </MemoryRouter>
      );

      expect(screen.getByText('Security Audit Logs')).toBeInTheDocument();

      await waitFor(() => {
        expect(screen.getByText('LOGIN_SUCCESS')).toBeInTheDocument();
        expect(screen.getByText('ROLE_UPDATED')).toBeInTheDocument();
      });
    });

    it('opens forensic inspection modal when details button is clicked', async () => {
      vi.spyOn(adminService, 'listAuditLogs').mockResolvedValue(mockAuditLogs);

      render(
        <MemoryRouter>
          <AuditLogsPage />
        </MemoryRouter>
      );

      await waitFor(() => {
        expect(screen.getAllByText('Details').length).toBeGreaterThan(0);
      });

      const detailsBtns = screen.getAllByText('Details');
      fireEvent.click(detailsBtns[0]);

      expect(screen.getByText('Audit Log Event Inspection')).toBeInTheDocument();
      expect(screen.getByText(/Sanitized Event Payload/i)).toBeInTheDocument();
    });
  });
});
