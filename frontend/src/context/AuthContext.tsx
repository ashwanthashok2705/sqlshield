/**
 * Centralized Authentication Context
 *
 * Implements:
 * 1. In-memory access token storage (zero disk/session persistence for JWT).
 * 2. SessionStorage refresh token persistence with XSS threat mitigation.
 * 3. Transparent session restoration on initial page load / refresh.
 * 4. Graceful session expiration handling via event subscriptions.
 * 5. Full RBAC permission check helpers integrated with backend matrix.
 */

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import {
  clearAuthTokens,
  getAccessToken,
  getRefreshToken,
  getSessionEpoch,
  onSessionExpired,
  setAccessToken,
  setRefreshToken,
} from '../utils/tokens';
import { authService } from '../services/authService';
import { apiClient, abortPendingRefresh } from '../services/apiClient';
import { LoginRequest, UserProfileResponse } from '../types/auth';
import { Permission, Role } from '../types/rbac';
import {
  hasAllPermissions as checkAllPermissions,
  hasAnyPermission as checkAnyPermission,
  hasPermission as checkPermission,
  hasRole as checkRole,
} from '../utils/rbac';
import { extractErrorMessage } from '../utils/errors';

export interface AuthContextType {
  user: UserProfileResponse | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: string | null;
  login: (credentials: LoginRequest) => Promise<UserProfileResponse>;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<UserProfileResponse | null>;
  clearError: () => void;
  // RBAC permission check helpers
  hasPermission: (permission: Permission) => boolean;
  hasAnyPermission: (permissions: Permission[]) => boolean;
  hasAllPermissions: (permissions: Permission[]) => boolean;
  hasRole: (role: Role | Role[]) => boolean;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfileResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const clearError = useCallback(() => setError(null), []);

  /**
   * Bootstrap authentication state on page load.
   * If a refresh token is present in sessionStorage, attempts silent token rotation
   * to acquire a fresh in-memory access token and user profile.
   */
  const bootstrapAuth = useCallback(async () => {
    const startEpoch = getSessionEpoch();
    const existingRefreshToken = getRefreshToken();
    if (!existingRefreshToken) {
      setIsLoading(false);
      return;
    }

    try {
      // Exchange refresh token for fresh token pair
      const tokenResponse = await authService.refreshToken(existingRefreshToken);
      if (startEpoch !== getSessionEpoch() || !getRefreshToken()) return;

      setAccessToken(tokenResponse.access_token);
      setRefreshToken(tokenResponse.refresh_token);
      apiClient.defaults.headers.common.Authorization = `Bearer ${tokenResponse.access_token}`;

      // Fetch user profile
      const profile = await authService.getProfile();
      if (startEpoch !== getSessionEpoch() || !getRefreshToken()) return;

      setUser(profile);
      setError(null);
    } catch {
      // Refresh failed (invalid, expired, or revoked)
      if (startEpoch === getSessionEpoch()) {
        clearAuthTokens();
        delete apiClient.defaults.headers.common.Authorization;
        setUser(null);
      }
    } finally {
      if (startEpoch === getSessionEpoch()) {
        setIsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    bootstrapAuth();
  }, [bootstrapAuth]);

  /**
   * Listen for session expiration events emitted by apiClient response interceptors.
   */
  useEffect(() => {
    const unsubscribe = onSessionExpired(() => {
      setUser(null);
      setError('Your session has expired. Please sign in again.');
      delete apiClient.defaults.headers.common.Authorization;
    });
    return unsubscribe;
  }, []);

  /**
   * Authenticate with username/password.
   */
  const login = useCallback(async (credentials: LoginRequest): Promise<UserProfileResponse> => {
    setIsLoading(true);
    setError(null);

    try {
      const tokenResponse = await authService.login(credentials);

      // Store access token in-memory and refresh token in sessionStorage
      setAccessToken(tokenResponse.access_token);
      setRefreshToken(tokenResponse.refresh_token);
      apiClient.defaults.headers.common.Authorization = `Bearer ${tokenResponse.access_token}`;

      // Retrieve full user profile
      const profile = await authService.getProfile();
      setUser(profile);
      return profile;
    } catch (err: unknown) {
      const message = extractErrorMessage(err, 'Authentication failed. Please verify credentials.');
      setError(message);
      clearAuthTokens();
      delete apiClient.defaults.headers.common.Authorization;
      setUser(null);
      throw err;
    } finally {
      setIsLoading(false);
    }
  }, []);

  /**
   * Log out current user, revoking server-side refresh token and clearing client state.
   */
  const logout = useCallback(async () => {
    const currentRefreshToken = getRefreshToken();
    try {
      if (getAccessToken() || currentRefreshToken) {
        await authService.logout(currentRefreshToken);
      }
    } catch {
      // Proceed with client clearance even if logout network call fails
    } finally {
      abortPendingRefresh();
      clearAuthTokens();
      delete apiClient.defaults.headers.common.Authorization;
      setUser(null);
      setError(null);
    }
  }, []);

  /**
   * Re-fetch the current user's profile.
   */
  const refreshProfile = useCallback(async (): Promise<UserProfileResponse | null> => {
    try {
      const profile = await authService.getProfile();
      setUser(profile);
      return profile;
    } catch {
      return null;
    }
  }, []);

  // RBAC helper callbacks
  const checkPerm = useCallback(
    (permission: Permission): boolean => {
      return checkPermission(user?.role, permission);
    },
    [user?.role]
  );

  const checkAnyPerm = useCallback(
    (permissions: Permission[]): boolean => {
      return checkAnyPermission(user?.role, permissions);
    },
    [user?.role]
  );

  const checkAllPerm = useCallback(
    (permissions: Permission[]): boolean => {
      return checkAllPermissions(user?.role, permissions);
    },
    [user?.role]
  );

  const checkUserRole = useCallback(
    (role: Role | Role[]): boolean => {
      const allowedRoles = Array.isArray(role) ? role : [role];
      return checkRole(user?.role, allowedRoles);
    },
    [user?.role]
  );

  const isAuthenticated = useMemo(() => {
    return !!user && !!getAccessToken();
  }, [user]);

  const value = useMemo<AuthContextType>(
    () => ({
      user,
      isAuthenticated,
      isLoading,
      error,
      login,
      logout,
      refreshProfile,
      clearError,
      hasPermission: checkPerm,
      hasAnyPermission: checkAnyPerm,
      hasAllPermissions: checkAllPerm,
      hasRole: checkUserRole,
    }),
    [
      user,
      isAuthenticated,
      isLoading,
      error,
      login,
      logout,
      refreshProfile,
      clearError,
      checkPerm,
      checkAnyPerm,
      checkAllPerm,
      checkUserRole,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
