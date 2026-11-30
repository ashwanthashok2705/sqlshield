/**
 * Unit & Integration Tests for Logout and Pending Refresh Race Protection
 *
 * Verifies:
 * - Invoking backend logout endpoint
 * - Clearing in-memory access token and sessionStorage refresh token
 * - Clearing user state in AuthContext
 * - Handling backend failure during logout gracefully (still purges client state)
 * - Header logout button interaction and redirect to /login
 * - Pending refresh race protection:
 *   1. abortPendingRefresh immediately flushes queued requests
 *   2. in-flight refresh resolving AFTER logout has its tokens discarded without session resurrection
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import axios from 'axios';
import * as apiModule from '../services/api';
import { AuthProvider, useAuth } from '../context/AuthContext';
import { authService } from '../services/authService';
import { apiClient, abortPendingRefresh } from '../services/apiClient';
import {
  clearAuthTokens,
  getAccessToken,
  getRefreshToken,
  setAccessToken,
  setRefreshToken,
} from '../utils/tokens';
import { Header } from '../components/layout/Header';
import * as ToastContextModule from '../context/ToastContext';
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

describe('Logout Integration & Pending Refresh Race Protection', () => {
  const mockShowInfo = vi.fn();
  const mockShowError = vi.fn();

  beforeEach(() => {
    clearAuthTokens();
    sessionStorage.clear();
    delete apiClient.defaults.headers.common.Authorization;
    vi.restoreAllMocks();
    mockShowInfo.mockReset();
    mockShowError.mockReset();

    vi.spyOn(ToastContextModule, 'useToast').mockReturnValue({
      toasts: [],
      addToast: vi.fn(),
      removeToast: vi.fn(),
      showSuccess: vi.fn(),
      showError: mockShowError,
      showWarning: vi.fn(),
      showInfo: mockShowInfo,
    });

    vi.spyOn(authService, 'refreshToken').mockResolvedValue({
      access_token: 'default-access-token',
      refresh_token: 'default-refresh-token',
      token_type: 'bearer',
      expires_in: 3600,
    });
    vi.spyOn(authService, 'getProfile').mockResolvedValue(mockAdminUser);
    vi.spyOn(authService, 'logout').mockResolvedValue({
      detail: 'Successfully logged out',
    });
  });

  it('performs full logout: invokes backend API, clears access token, refresh token, and user state', async () => {
    setAccessToken('active-access-token');
    setRefreshToken('active-refresh-token');

    const logoutApiSpy = vi.spyOn(authService, 'logout').mockResolvedValueOnce({
      detail: 'Successfully logged out',
    });

    const TestComponent = () => {
      const { user, isAuthenticated, logout } = useAuth();
      return (
        <div>
          <span data-testid="auth-status">{isAuthenticated ? 'AUTHENTICATED' : 'ANONYMOUS'}</span>
          <span data-testid="username">{user?.username || 'NONE'}</span>
          <button data-testid="test-logout-btn" onClick={logout}>
            Logout Button
          </button>
        </div>
      );
    };

    render(
      <AuthProvider>
        <TestComponent />
      </AuthProvider>
    );

    // Click logout
    await act(async () => {
      fireEvent.click(screen.getByTestId('test-logout-btn'));
    });

    await waitFor(() => {
      expect(logoutApiSpy).toHaveBeenCalledWith('active-refresh-token');
      expect(getAccessToken()).toBeNull();
      expect(getRefreshToken()).toBeNull();
      expect(screen.getByTestId('auth-status')).toHaveTextContent('ANONYMOUS');
      expect(screen.getByTestId('username')).toHaveTextContent('NONE');
    });

    expect(apiClient.defaults.headers.common.Authorization).toBeUndefined();
  });

  it('clears client session cleanly even if backend logout endpoint fails (network/500)', async () => {
    setAccessToken('active-access-token');
    setRefreshToken('active-refresh-token');

    vi.spyOn(authService, 'logout').mockRejectedValueOnce(
      new Error('Backend temporarily unavailable')
    );

    const TestComponent = () => {
      const { isAuthenticated, logout } = useAuth();
      return (
        <div>
          <span data-testid="auth-status">{isAuthenticated ? 'AUTHENTICATED' : 'ANONYMOUS'}</span>
          <button data-testid="test-logout-btn" onClick={logout}>
            Logout Button
          </button>
        </div>
      );
    };

    render(
      <AuthProvider>
        <TestComponent />
      </AuthProvider>
    );

    fireEvent.click(screen.getByTestId('test-logout-btn'));

    await waitFor(() => {
      expect(getAccessToken()).toBeNull();
      expect(getRefreshToken()).toBeNull();
    });

    expect(screen.getByTestId('auth-status')).toHaveTextContent('ANONYMOUS');
  });

  it('Header component triggers logout, presents confirmation toast, and redirects to /login', async () => {
    setAccessToken('admin-token');
    setRefreshToken('admin-refresh');

    vi.spyOn(apiModule, 'fetchHealth').mockResolvedValue({
      status: 'ok',
      version: '1.0.0',
      database: 'connected',
    } as any);

    vi.spyOn(authService, 'refreshToken').mockResolvedValue({
      access_token: 'admin-token',
      refresh_token: 'admin-refresh',
      token_type: 'bearer',
      expires_in: 3600,
    });
    vi.spyOn(authService, 'getProfile').mockResolvedValue(mockAdminUser);
    const logoutSpy = vi.spyOn(authService, 'logout').mockResolvedValue({
      detail: 'Successfully logged out',
    });

    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <AuthProvider>
          <Routes>
            <Route
              path="/dashboard"
              element={
                <div>
                  <Header />
                  <div data-testid="dashboard-content">Dashboard Content</div>
                </div>
              }
            />
            <Route path="/login" element={<div data-testid="login-view">Login View</div>} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );

    // Wait for Header to render authenticated controls and bootstrap user profile
    expect(await screen.findByText('Lead Admin')).toBeInTheDocument();

    const signOutBtn = await screen.findByRole('button', { name: /Sign Out/i });
    expect(signOutBtn).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(signOutBtn);
    });

    await waitFor(() => {
      expect(logoutSpy).toHaveBeenCalled();
    });

    // Check redirect to /login
    expect(await screen.findByTestId('login-view')).toBeInTheDocument();
    expect(screen.queryByTestId('dashboard-content')).not.toBeInTheDocument();
    expect(mockShowInfo).toHaveBeenCalledWith(
      'You have successfully logged out.',
      'Session Ended'
    );
  });

  describe('Pending Refresh Race Protection', () => {
    it('abortPendingRefresh immediately rejects queued requests awaiting token refresh', async () => {
      setAccessToken('old-token');
      setRefreshToken('old-refresh');

      // Initiate a queued request
      const responseInterceptor = (apiClient.interceptors.response as any).handlers[0].rejected;

      let resolveRefresh: (val: any) => void;
      const refreshPromise = new Promise((resolve) => {
        resolveRefresh = resolve;
      });
      vi.spyOn(axios, 'post').mockImplementation(() => refreshPromise as any);

      // Trigger 401 on an API request to initiate refresh
      const request1 = { url: '/history', headers: {} };
      const req1Promise = responseInterceptor({
        config: request1,
        response: { status: 401, data: { detail: 'Token expired' } },
      });

      // Subsequent 401 request while refresh is in flight gets queued in failedQueue
      const request2 = { url: '/detect', headers: {} };
      const req2Promise = responseInterceptor({
        config: request2,
        response: { status: 401, data: { detail: 'Token expired' } },
      });

      // User performs logout while refresh is in flight
      abortPendingRefresh();
      clearAuthTokens();

      // The queued request must be rejected with session termination error
      await expect(req2Promise).rejects.toThrow(/Session terminated/i);

      // Clean up resolve
      resolveRefresh!({
        data: {
          access_token: 'should-be-ignored',
          refresh_token: 'should-be-ignored',
        },
      });

      // Request 1 also rejects because session was invalidated during refresh
      await expect(req1Promise).rejects.toThrow(/Session terminated/i);
    });

    it('discards tokens and rejects session if in-flight refresh completes after logout', async () => {
      setAccessToken('old-token');
      setRefreshToken('old-refresh');

      const responseInterceptor = (apiClient.interceptors.response as any).handlers[0].rejected;

      let resolveRefresh: (val: any) => void;
      const refreshPromise = new Promise((resolve) => {
        resolveRefresh = resolve;
      });
      vi.spyOn(axios, 'post').mockImplementation(() => refreshPromise as any);

      const request = { url: '/detect', headers: {} };
      const refreshAttemptPromise = responseInterceptor({
        config: request,
        response: { status: 401, data: { detail: 'Expired' } },
      });

      // User logs out while refresh network request is in flight
      clearAuthTokens(); // Increments sessionEpoch and clears inMemoryAccessToken & sessionStorage

      // Now the refresh network request finishes with 200 OK
      resolveRefresh!({
        data: {
          access_token: 'resurrected-access-token',
          refresh_token: 'resurrected-refresh-token',
          token_type: 'bearer',
          expires_in: 3600,
        },
        status: 200,
        statusText: 'OK',
        headers: {},
        config: {} as any,
      });

      // The refresh attempt must reject because session was invalidated
      await expect(refreshAttemptPromise).rejects.toThrow(/Session terminated during token refresh/i);

      // CRITICAL ASSERTION: The new tokens MUST NOT be stored in memory or sessionStorage!
      expect(getAccessToken()).toBeNull();
      expect(getRefreshToken()).toBeNull();
      expect(sessionStorage.getItem('sqlshield_refresh_token')).toBeNull();
    });
  });
});
