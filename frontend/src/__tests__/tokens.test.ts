/**
 * Unit Tests for Client Token Management & Lifecycle
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import {
  getAccessToken,
  setAccessToken,
  clearAccessToken,
  getRefreshToken,
  setRefreshToken,
  clearRefreshToken,
  clearAuthTokens,
  onSessionExpired,
  notifySessionExpired,
} from '../utils/tokens';

describe('Token Management & Security Storage', () => {
  beforeEach(() => {
    clearAuthTokens();
    sessionStorage.clear();
  });

  it('keeps access token strictly in memory and allows get/set/clear', () => {
    expect(getAccessToken()).toBeNull();

    setAccessToken('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test');
    expect(getAccessToken()).toBe('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test');

    // Verify it is NOT in sessionStorage or localStorage
    expect(sessionStorage.getItem('access_token')).toBeNull();
    expect(localStorage.getItem('access_token')).toBeNull();

    clearAccessToken();
    expect(getAccessToken()).toBeNull();
  });

  it('stores and retrieves refresh token from sessionStorage', () => {
    expect(getRefreshToken()).toBeNull();

    setRefreshToken('refresh-token-opaque-abc123xyz');
    expect(getRefreshToken()).toBe('refresh-token-opaque-abc123xyz');

    clearRefreshToken();
    expect(getRefreshToken()).toBeNull();
  });

  it('clearAuthTokens clears both in-memory access token and sessionStorage refresh token', () => {
    setAccessToken('access-token-123');
    setRefreshToken('refresh-token-456');

    expect(getAccessToken()).toBe('access-token-123');
    expect(getRefreshToken()).toBe('refresh-token-456');

    clearAuthTokens();

    expect(getAccessToken()).toBeNull();
    expect(getRefreshToken()).toBeNull();
  });

  it('subscribes to session expiration events and unsubscribes cleanly', () => {
    const callback1 = vi.fn();
    const callback2 = vi.fn();

    const unsubscribe1 = onSessionExpired(callback1);
    const unsubscribe2 = onSessionExpired(callback2);

    setAccessToken('access-token');
    setRefreshToken('refresh-token');

    notifySessionExpired();

    expect(callback1).toHaveBeenCalledTimes(1);
    expect(callback2).toHaveBeenCalledTimes(1);
    expect(getAccessToken()).toBeNull();
    expect(getRefreshToken()).toBeNull();

    unsubscribe1();

    notifySessionExpired();
    expect(callback1).toHaveBeenCalledTimes(1);
    expect(callback2).toHaveBeenCalledTimes(2);

    unsubscribe2();
  });
});
