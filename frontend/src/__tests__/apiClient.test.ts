/**
 * Unit Tests for Centralized Axios Client & Single-Flight Silent Refresh
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import axios from 'axios';
import { apiClient } from '../services/apiClient';
import {
  clearAuthTokens,
  clearAccessToken,
  getAccessToken,
  getRefreshToken,
  setAccessToken,
  setRefreshToken,
  onSessionExpired,
} from '../utils/tokens';
import { API_CONFIG, API_ENDPOINTS } from '../config/api';

describe('apiClient Configuration & Interceptor Architecture', () => {
  beforeEach(() => {
    clearAuthTokens();
    sessionStorage.clear();
    delete apiClient.defaults.headers.common.Authorization;
    vi.restoreAllMocks();
  });

  it('initializes with configured baseURL and timeout', () => {
    expect(apiClient.defaults.baseURL).toBe(API_CONFIG.baseURL);
    expect(apiClient.defaults.timeout).toBe(10000);
  });

  it('attaches in-memory Bearer token to outgoing requests', async () => {
    setAccessToken('jwt-access-token-xyz');

    const requestInterceptor = (apiClient.interceptors.request as any).handlers[0].fulfilled;
    const config = await requestInterceptor({ headers: {} });

    expect(config.headers.Authorization).toBe('Bearer jwt-access-token-xyz');
  });

  it('does not attach Bearer token when in-memory access token is null', async () => {
    clearAccessToken();
    const requestInterceptor = (apiClient.interceptors.request as any).handlers[0].fulfilled;
    const config = await requestInterceptor({ headers: {} });

    expect(config.headers.Authorization).toBeUndefined();
  });

  it('handles single-flight transparent token refresh on 401', async () => {
    setAccessToken('expired-access-token');
    setRefreshToken('valid-refresh-token');

    // Mock axios.post for the raw refresh call
    const postSpy = vi.spyOn(axios, 'post').mockResolvedValueOnce({
      data: {
        access_token: 'new-fresh-access-token',
        refresh_token: 'new-fresh-refresh-token',
        token_type: 'bearer',
        expires_in: 3600,
      },
      status: 200,
      statusText: 'OK',
      headers: {},
      config: {} as any,
    });

    // Mock apiClient.request for replaying request
    const clientSpy = vi.spyOn(apiClient, 'request').mockResolvedValueOnce({
      data: { result: 'success' },
      status: 200,
      statusText: 'OK',
      headers: {},
      config: {} as any,
    });

    const responseInterceptor = (apiClient.interceptors.response as any).handlers[0].rejected;

    const originalRequest = {
      url: '/history',
      method: 'get',
      headers: { Authorization: 'Bearer expired-access-token' },
    };

    const mock401Error = {
      config: originalRequest,
      response: {
        status: 401,
        data: { detail: 'Token has expired' },
      },
    };

    const result = await responseInterceptor(mock401Error);

    // Verify refresh was called with correct payload and endpoint
    expect(postSpy).toHaveBeenCalledTimes(1);
    expect(postSpy).toHaveBeenCalledWith(
      `${API_CONFIG.baseURL}${API_ENDPOINTS.AUTH_REFRESH}`,
      { refresh_token: 'valid-refresh-token' },
      expect.anything()
    );

    // Verify token updates
    expect(getAccessToken()).toBe('new-fresh-access-token');
    expect(getRefreshToken()).toBe('new-fresh-refresh-token');

    // Verify replay request was called with new token
    expect(originalRequest.headers.Authorization).toBe('Bearer new-fresh-access-token');
    expect(result.data.result).toBe('success');

    postSpy.mockRestore();
    clientSpy.mockRestore();
  });

  it('queues simultaneous 401 requests into a single refresh execution', async () => {
    setAccessToken('expired-token');
    setRefreshToken('refresh-token-multi');

    let resolveRefresh: (val: any) => void;
    const refreshPromise = new Promise((resolve) => {
      resolveRefresh = resolve;
    });

    const postSpy = vi.spyOn(axios, 'post').mockImplementation(() => refreshPromise as any);
    const clientSpy = vi.spyOn(apiClient, 'request').mockResolvedValue({
      data: { replayed: true },
      status: 200,
      statusText: 'OK',
      headers: {},
      config: {} as any,
    });

    const responseInterceptor = (apiClient.interceptors.response as any).handlers[0].rejected;

    const request1: { url: string; headers: Record<string, string> } = { url: '/detect', headers: {} };
    const request2: { url: string; headers: Record<string, string> } = { url: '/models', headers: {} };
    const request3: { url: string; headers: Record<string, string> } = { url: '/history', headers: {} };

    // Trigger 3 simultaneous 401 rejections
    const p1 = responseInterceptor({
      config: request1,
      response: { status: 401, data: { detail: 'Expired' } },
    });
    const p2 = responseInterceptor({
      config: request2,
      response: { status: 401, data: { detail: 'Expired' } },
    });
    const p3 = responseInterceptor({
      config: request3,
      response: { status: 401, data: { detail: 'Expired' } },
    });

    // Only 1 refresh request should be initiated
    expect(postSpy).toHaveBeenCalledTimes(1);

    // Resolve the single refresh call
    resolveRefresh!({
      data: {
        access_token: 'fresh-single-flight-token',
        refresh_token: 'fresh-single-flight-refresh',
        token_type: 'bearer',
        expires_in: 3600,
      },
      status: 200,
      statusText: 'OK',
      headers: {},
      config: {} as any,
    });

    const [res1, res2, res3] = await Promise.all([p1, p2, p3]);

    expect(res1.data.replayed).toBe(true);
    expect(res2.data.replayed).toBe(true);
    expect(res3.data.replayed).toBe(true);

    // All queued requests should have updated Bearer token
    expect(request1.headers.Authorization).toBe('Bearer fresh-single-flight-token');
    expect(request2.headers.Authorization).toBe('Bearer fresh-single-flight-token');
    expect(request3.headers.Authorization).toBe('Bearer fresh-single-flight-token');

    postSpy.mockRestore();
    clientSpy.mockRestore();
  });

  it('clears tokens and notifies session expiration when refresh fails (401 from refresh)', async () => {
    setAccessToken('expired-token');
    setRefreshToken('revoked-refresh-token');

    const sessionExpiredCallback = vi.fn();
    const unsubscribe = onSessionExpired(sessionExpiredCallback);

    // Refresh endpoint rejects with 401
    const postSpy = vi.spyOn(axios, 'post').mockRejectedValueOnce({
      response: { status: 401, data: { detail: 'Refresh token expired or revoked' } },
    });

    const responseInterceptor = (apiClient.interceptors.response as any).handlers[0].rejected;

    const request = { url: '/history', headers: {} };
    await expect(
      responseInterceptor({
        config: request,
        response: { status: 401, data: { detail: 'Expired' } },
      })
    ).rejects.toBeDefined();

    expect(sessionExpiredCallback).toHaveBeenCalledTimes(1);
    expect(getAccessToken()).toBeNull();
    expect(getRefreshToken()).toBeNull();

    unsubscribe();
    postSpy.mockRestore();
  });

  it('prevents infinite loops for refresh endpoint failures or retried requests', async () => {
    const sessionExpiredCallback = vi.fn();
    const unsubscribe = onSessionExpired(sessionExpiredCallback);
    const postSpy = vi.spyOn(axios, 'post');

    const responseInterceptor = (apiClient.interceptors.response as any).handlers[0].rejected;

    // 1. Error on /auth/refresh itself
    const refreshError = {
      config: { url: API_ENDPOINTS.AUTH_REFRESH },
      response: { status: 401, data: { detail: 'Invalid refresh' } },
    };
    await expect(responseInterceptor(refreshError)).rejects.toBeDefined();
    // Must NOT call refresh again
    expect(postSpy).not.toHaveBeenCalled();

    // 2. Error on request already marked _retry = true
    const retriedError = {
      config: { url: '/history', _retry: true },
      response: { status: 401, data: { detail: 'Still unauthorized' } },
    };
    await expect(responseInterceptor(retriedError)).rejects.toBeDefined();
    expect(postSpy).not.toHaveBeenCalled();

    unsubscribe();
    postSpy.mockRestore();
  });

  it('does NOT attempt token refresh on HTTP 403 Forbidden', async () => {
    const postSpy = vi.spyOn(axios, 'post');
    const responseInterceptor = (apiClient.interceptors.response as any).handlers[0].rejected;

    const forbiddenError = {
      config: { url: '/admin/users' },
      response: {
        status: 403,
        data: { detail: 'Operation not permitted. Required permission: users:manage' },
      },
    };

    await expect(responseInterceptor(forbiddenError)).rejects.toBeDefined();
    expect(postSpy).not.toHaveBeenCalled();

    postSpy.mockRestore();
  });
});
