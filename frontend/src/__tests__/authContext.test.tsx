/**
 * Unit Tests for AuthContext & Session Provider
 */

import React from 'react';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { renderHook, act, waitFor } from '@testing-library/react';
import { AuthProvider, useAuth } from '../context/AuthContext';
import { authService } from '../services/authService';
import {
  clearAuthTokens,
  getAccessToken,
  getRefreshToken,
  setRefreshToken,
  notifySessionExpired,
} from '../utils/tokens';
import { UserProfileResponse } from '../types/auth';

const mockAdminUser: UserProfileResponse = {
  id: '00000000-0000-0000-0000-000000000001',
  username: 'admin',
  email: 'admin@sqlshield.internal',
  full_name: 'Lead Admin',
  role: 'admin',
  is_active: true,
  last_login_at: '2026-11-11T12:00:00Z',
  created_at: '2026-11-01T00:00:00Z',
};

const mockViewerUser: UserProfileResponse = {
  id: '00000000-0000-0000-0000-000000000002',
  username: 'viewer',
  email: 'viewer@sqlshield.internal',
  full_name: 'Audit Viewer',
  role: 'viewer',
  is_active: true,
  last_login_at: null,
  created_at: '2026-11-01T00:00:00Z',
};

describe('AuthContext & Session Lifecycle', () => {
  beforeEach(() => {
    clearAuthTokens();
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('initializes as unauthenticated when no refresh token is stored', async () => {
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await waitFor(() => {
      expect(result.current.isLoading).toBe(false);
    });

    expect(result.current.isAuthenticated).toBe(false);
    expect(result.current.user).toBeNull();
  });

  it('bootstraps session on mount if valid refresh token exists in sessionStorage', async () => {
    setRefreshToken('valid-initial-refresh-token');

    vi.spyOn(authService, 'refreshToken').mockResolvedValueOnce({
      access_token: 'bootstrapped-access-token',
      refresh_token: 'rotated-refresh-token',
      token_type: 'bearer',
      expires_in: 3600,
    });

    vi.spyOn(authService, 'getProfile').mockResolvedValueOnce(mockAdminUser);

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await waitFor(() => {
      expect(result.current.isLoading).toBe(false);
    });

    expect(result.current.isAuthenticated).toBe(true);
    expect(result.current.user).toEqual(mockAdminUser);
    expect(getAccessToken()).toBe('bootstrapped-access-token');
    expect(getRefreshToken()).toBe('rotated-refresh-token');
  });

  it('performs login successfully, storing access token in memory and refresh token in sessionStorage', async () => {
    vi.spyOn(authService, 'login').mockResolvedValueOnce({
      access_token: 'login-access-token-999',
      refresh_token: 'login-refresh-token-999',
      token_type: 'bearer',
      expires_in: 3600,
    });

    vi.spyOn(authService, 'getProfile').mockResolvedValueOnce(mockViewerUser);

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await waitFor(() => {
      expect(result.current.isLoading).toBe(false);
    });

    await act(async () => {
      const profile = await result.current.login({
        username: 'viewer',
        password: 'Password123!',
      });
      expect(profile).toEqual(mockViewerUser);
    });

    expect(result.current.isAuthenticated).toBe(true);
    expect(result.current.user?.username).toBe('viewer');
    expect(getAccessToken()).toBe('login-access-token-999');
    expect(getRefreshToken()).toBe('login-refresh-token-999');

    // Test RBAC helpers on viewer role
    expect(result.current.hasPermission('detection:view_all')).toBe(true);
    expect(result.current.hasPermission('detection:submit')).toBe(false);
    expect(result.current.hasRole('viewer')).toBe(true);
    expect(result.current.hasRole('admin')).toBe(false);
  });

  it('logs out current user and revokes server-side session', async () => {
    setRefreshToken('refresh-token-to-logout');
    vi.spyOn(authService, 'logout').mockResolvedValueOnce({
      detail: 'Successfully logged out',
    });

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.logout();
    });

    expect(result.current.isAuthenticated).toBe(false);
    expect(result.current.user).toBeNull();
    expect(getAccessToken()).toBeNull();
    expect(getRefreshToken()).toBeNull();
  });

  it('clears session when session expiration event is triggered', async () => {
    vi.spyOn(authService, 'login').mockResolvedValueOnce({
      access_token: 'expiring-access-token',
      refresh_token: 'expiring-refresh-token',
      token_type: 'bearer',
      expires_in: 3600,
    });

    vi.spyOn(authService, 'getProfile').mockResolvedValueOnce(mockAdminUser);

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <AuthProvider>{children}</AuthProvider>
    );

    const { result } = renderHook(() => useAuth(), { wrapper });

    await act(async () => {
      await result.current.login({ username: 'admin', password: 'Password123!' });
    });

    expect(result.current.isAuthenticated).toBe(true);

    // Simulate silent refresh failure triggering session expiration
    act(() => {
      notifySessionExpired();
    });

    expect(result.current.isAuthenticated).toBe(false);
    expect(result.current.user).toBeNull();
    expect(result.current.error).toContain('Your session has expired');
  });
});
