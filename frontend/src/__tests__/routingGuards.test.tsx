/**
 * Unit Tests for ProtectedRoute & PermissionRoute Guards
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { ProtectedRoute } from '../components/layout/ProtectedRoute';
import { PermissionRoute } from '../components/layout/PermissionRoute';
import * as AuthContextModule from '../context/AuthContext';
import { UserProfileResponse } from '../types/auth';

const mockAdmin: UserProfileResponse = {
  id: '1',
  username: 'admin_test',
  email: 'admin@sqlshield.internal',
  full_name: 'Admin Test',
  role: 'admin',
  is_active: true,
  last_login_at: null,
  created_at: '2026-11-01T00:00:00Z',
};

const mockViewer: UserProfileResponse = {
  id: '2',
  username: 'viewer_test',
  email: 'viewer@sqlshield.internal',
  full_name: 'Viewer Test',
  role: 'viewer',
  is_active: true,
  last_login_at: null,
  created_at: '2026-11-01T00:00:00Z',
};

describe('Route Authorization Guards', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  describe('ProtectedRoute', () => {
    it('redirects unauthenticated users to /login preserving target location', () => {
      vi.spyOn(AuthContextModule, 'useAuth').mockReturnValue({
        isAuthenticated: false,
        isLoading: false,
        user: null,
        error: null,
        login: vi.fn(),
        logout: vi.fn(),
        refreshProfile: vi.fn(),
        clearError: vi.fn(),
        hasPermission: vi.fn(),
        hasAnyPermission: vi.fn(),
        hasAllPermissions: vi.fn(),
        hasRole: vi.fn(),
      });

      render(
        <MemoryRouter initialEntries={['/dashboard']}>
          <Routes>
            <Route path="/login" element={<div>Login Page View</div>} />
            <Route
              path="/dashboard"
              element={
                <ProtectedRoute>
                  <div>Secret Dashboard View</div>
                </ProtectedRoute>
              }
            />
          </Routes>
        </MemoryRouter>
      );

      expect(screen.getByText('Login Page View')).toBeInTheDocument();
      expect(screen.queryByText('Secret Dashboard View')).not.toBeInTheDocument();
    });

    it('renders protected child component when user is authenticated', () => {
      vi.spyOn(AuthContextModule, 'useAuth').mockReturnValue({
        isAuthenticated: true,
        isLoading: false,
        user: mockAdmin,
        error: null,
        login: vi.fn(),
        logout: vi.fn(),
        refreshProfile: vi.fn(),
        clearError: vi.fn(),
        hasPermission: vi.fn(),
        hasAnyPermission: vi.fn(),
        hasAllPermissions: vi.fn(),
        hasRole: vi.fn(),
      });

      render(
        <MemoryRouter initialEntries={['/dashboard']}>
          <Routes>
            <Route
              path="/dashboard"
              element={
                <ProtectedRoute>
                  <div>Secret Dashboard View</div>
                </ProtectedRoute>
              }
            />
          </Routes>
        </MemoryRouter>
      );

      expect(screen.getByText('Secret Dashboard View')).toBeInTheDocument();
    });
  });

  describe('PermissionRoute', () => {
    it('renders children when authenticated user possesses required permission', () => {
      vi.spyOn(AuthContextModule, 'useAuth').mockReturnValue({
        isAuthenticated: true,
        isLoading: false,
        user: mockAdmin,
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

      render(
        <MemoryRouter initialEntries={['/detection']}>
          <Routes>
            <Route
              path="/detection"
              element={
                <PermissionRoute requiredPermission="detection:submit">
                  <div>Detection Playground Active</div>
                </PermissionRoute>
              }
            />
          </Routes>
        </MemoryRouter>
      );

      expect(screen.getByText('Detection Playground Active')).toBeInTheDocument();
      expect(screen.queryByText(/403 – Access Restricted/i)).not.toBeInTheDocument();
    });

    it('renders 403 ForbiddenCard when viewer tries to access detection:submit (RBAC-P9-001)', () => {
      vi.spyOn(AuthContextModule, 'useAuth').mockReturnValue({
        isAuthenticated: true,
        isLoading: false,
        user: mockViewer,
        error: null,
        login: vi.fn(),
        logout: vi.fn(),
        refreshProfile: vi.fn(),
        clearError: vi.fn(),
        hasPermission: vi.fn().mockReturnValue(false),
        hasAnyPermission: vi.fn().mockReturnValue(false),
        hasAllPermissions: vi.fn().mockReturnValue(false),
        hasRole: vi.fn().mockReturnValue(false),
      });

      render(
        <MemoryRouter initialEntries={['/detection']}>
          <Routes>
            <Route
              path="/detection"
              element={
                <PermissionRoute requiredPermission="detection:submit">
                  <div>Detection Playground Active</div>
                </PermissionRoute>
              }
            />
          </Routes>
        </MemoryRouter>
      );

      expect(screen.getByText('403 – Access Restricted')).toBeInTheDocument();
      expect(screen.getByText(/detection:submit/)).toBeInTheDocument();
      expect(screen.queryByText('Detection Playground Active')).not.toBeInTheDocument();
    });

    it('enforces role constraints (e.g. admin-only routes for non-admins)', () => {
      vi.spyOn(AuthContextModule, 'useAuth').mockReturnValue({
        isAuthenticated: true,
        isLoading: false,
        user: mockViewer,
        error: null,
        login: vi.fn(),
        logout: vi.fn(),
        refreshProfile: vi.fn(),
        clearError: vi.fn(),
        hasPermission: vi.fn().mockReturnValue(false),
        hasAnyPermission: vi.fn().mockReturnValue(false),
        hasAllPermissions: vi.fn().mockReturnValue(false),
        hasRole: vi.fn().mockReturnValue(false),
      });

      render(
        <MemoryRouter initialEntries={['/admin/users']}>
          <Routes>
            <Route
              path="/admin/users"
              element={
                <PermissionRoute allowedRoles={['admin']}>
                  <div>Admin User Management Panel</div>
                </PermissionRoute>
              }
            />
          </Routes>
        </MemoryRouter>
      );

      expect(screen.getByText('403 – Access Restricted')).toBeInTheDocument();
      expect(screen.queryByText('Admin User Management Panel')).not.toBeInTheDocument();
    });
  });
});
