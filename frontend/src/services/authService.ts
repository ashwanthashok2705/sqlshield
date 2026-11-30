/**
 * Authentication Service
 * Communicates with backend /api/v1/auth endpoints.
 */

import { apiClient } from './apiClient';
import { API_ENDPOINTS } from '../config/api';
import {
  LoginRequest,
  LogoutResponse,
  RefreshTokenRequest,
  TokenResponse,
  UserProfileResponse,
} from '../types/auth';

export const authService = {
  /**
   * Submit user credentials to exchange for access and refresh tokens.
   */
  async login(credentials: LoginRequest): Promise<TokenResponse> {
    const response = await apiClient.post<TokenResponse>(
      API_ENDPOINTS.AUTH_LOGIN,
      credentials
    );
    return response.data;
  },

  /**
   * Manually rotate a refresh token for a fresh token pair.
   */
  async refreshToken(token: string): Promise<TokenResponse> {
    const payload: RefreshTokenRequest = { refresh_token: token };
    const response = await apiClient.post<TokenResponse>(
      API_ENDPOINTS.AUTH_REFRESH,
      payload
    );
    return response.data;
  },

  /**
   * Terminate user session and revoke refresh token.
   */
  async logout(refreshToken?: string | null): Promise<LogoutResponse> {
    const payload = refreshToken ? { refresh_token: refreshToken } : undefined;
    const response = await apiClient.post<LogoutResponse>(
      API_ENDPOINTS.AUTH_LOGOUT,
      payload
    );
    return response.data;
  },

  /**
   * Fetch profile information for the currently authenticated user.
   */
  async getProfile(): Promise<UserProfileResponse> {
    const response = await apiClient.get<UserProfileResponse>(
      API_ENDPOINTS.AUTH_ME
    );
    return response.data;
  },
};

export default authService;
