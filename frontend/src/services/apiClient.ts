/**
 * Centralized Axios API Client with Transparent Single-Flight Refresh
 *
 * Implements:
 * 1. Automatic Authorization header injection from in-memory token.
 * 2. Transparent 401 handling with single-flight silent refresh queue.
 * 3. Prevention of infinite refresh loops (_retry flag & endpoint checks).
 * 4. Graceful session termination and event dispatch on unrecoverable 401.
 * 5. Distinct handling of 401 Unauthorized vs 403 Forbidden.
 */

import axios, { AxiosError, AxiosInstance, InternalAxiosRequestConfig } from 'axios';
import { API_CONFIG, API_ENDPOINTS } from '../config/api';
import {
  clearAuthTokens,
  getAccessToken,
  getRefreshToken,
  getSessionEpoch,
  notifySessionExpired,
  setAccessToken,
  setRefreshToken,
} from '../utils/tokens';
import { TokenResponse } from '../types/auth';

// Custom request configuration with retry tracking
interface CustomRequestConfig extends InternalAxiosRequestConfig {
  _retry?: boolean;
}

// Queue item for requests waiting on an in-flight refresh operation
interface QueueItem {
  resolve: (token: string) => void;
  reject: (error: unknown) => void;
}

// Single-flight refresh state tracking
let isRefreshing = false;
let failedQueue: QueueItem[] = [];

/**
 * Process and flush the queued requests waiting for token refresh.
 */
const processQueue = (error: unknown, token: string | null = null): void => {
  failedQueue.forEach((promise) => {
    if (error) {
      promise.reject(error);
    } else if (token) {
      promise.resolve(token);
    }
  });
  failedQueue = [];
};

/**
 * Abort and reject any pending refresh request queue upon user logout or manual session reset.
 */
export const abortPendingRefresh = (): void => {
  if (isRefreshing || failedQueue.length > 0) {
    processQueue(new Error('Session terminated by logout'), null);
    isRefreshing = false;
  }
};

/**
 * Create the configured Axios instance.
 */
export const apiClient: AxiosInstance = axios.create({
  baseURL: API_CONFIG.baseURL,
  timeout: API_CONFIG.timeout,
  headers: {
    ...API_CONFIG.headers,
  },
});

/**
 * Request Interceptor: Attach in-memory Bearer token if present.
 */
apiClient.interceptors.request.use(
  (config: InternalAxiosRequestConfig) => {
    const token = getAccessToken();
    if (token && !config.headers.Authorization) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error: unknown) => {
    return Promise.reject(error);
  }
);

/**
 * Response Interceptor: Catch 401 and handle transparent silent refresh.
 */
apiClient.interceptors.response.use(
  (response) => {
    return response;
  },
  async (error: AxiosError) => {
    const originalRequest = error.config as CustomRequestConfig | undefined;

    // If there is no request config or the error is not 401, reject immediately
    if (!originalRequest || !error.response || error.response.status !== 401) {
      return Promise.reject(error);
    }

    // Do NOT attempt refresh for the refresh endpoint itself or login endpoint
    const requestUrl = originalRequest.url || '';
    if (
      requestUrl.includes(API_ENDPOINTS.AUTH_REFRESH) ||
      requestUrl.includes(API_ENDPOINTS.AUTH_LOGIN)
    ) {
      clearAuthTokens();
      notifySessionExpired();
      return Promise.reject(error);
    }

    // Do NOT attempt refresh if this request has already been retried
    if (originalRequest._retry) {
      clearAuthTokens();
      notifySessionExpired();
      return Promise.reject(error);
    }

    // If another refresh operation is already in flight, queue this request
    if (isRefreshing) {
      return new Promise<string>((resolve, reject) => {
        failedQueue.push({ resolve, reject });
      })
        .then((newToken) => {
          originalRequest.headers.Authorization = `Bearer ${newToken}`;
          return apiClient.request(originalRequest);
        })
        .catch((err) => {
          return Promise.reject(err);
        });
    }

    // Initiate single-flight refresh operation
    originalRequest._retry = true;
    isRefreshing = true;
    const refreshEpoch = getSessionEpoch();

    const currentRefreshToken = getRefreshToken();

    if (!currentRefreshToken) {
      isRefreshing = false;
      clearAuthTokens();
      notifySessionExpired();
      processQueue(new Error('No refresh token available'), null);
      return Promise.reject(error);
    }

    try {
      // Execute refresh using raw axios call to avoid recursion in interceptors
      const refreshResponse = await axios.post<TokenResponse>(
        `${API_CONFIG.baseURL}${API_ENDPOINTS.AUTH_REFRESH}`,
        { refresh_token: currentRefreshToken },
        {
          headers: {
            'Content-Type': 'application/json',
          },
          timeout: API_CONFIG.timeout,
        }
      );

      // Verify that session was not cleared/invalidated while refresh was in-flight (e.g. logout occurred)
      if (refreshEpoch !== getSessionEpoch() || !getRefreshToken()) {
        processQueue(new Error('Session terminated during token refresh'), null);
        return Promise.reject(new Error('Session terminated during token refresh'));
      }

      const { access_token, refresh_token: newRefreshToken } = refreshResponse.data;

      // Update stored tokens
      setAccessToken(access_token);
      setRefreshToken(newRefreshToken);

      // Update default authorization header for future requests
      apiClient.defaults.headers.common.Authorization = `Bearer ${access_token}`;

      // Resume and resolve all requests waiting in the queue
      processQueue(null, access_token);

      // Replay the original failed request with the new access token
      originalRequest.headers.Authorization = `Bearer ${access_token}`;
      return apiClient.request(originalRequest);
    } catch (refreshError) {
      // Refresh failed (token revoked, expired, or invalid)
      processQueue(refreshError, null);
      clearAuthTokens();
      notifySessionExpired();
      return Promise.reject(refreshError);
    } finally {
      isRefreshing = false;
    }
  }
);

export default apiClient;
