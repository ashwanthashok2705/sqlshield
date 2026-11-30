/**
 * SQLShield Centralized API Configuration
 */

export const API_BASE_URL =
  (import.meta.env.VITE_API_BASE_URL as string | undefined) || '/api/v1';

export const API_CONFIG = {
  baseURL: API_BASE_URL,
  timeout: 10000,
  batchTimeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
} as const;

export const API_ENDPOINTS = {
  // Authentication
  AUTH_LOGIN: '/auth/login',
  AUTH_REFRESH: '/auth/refresh',
  AUTH_LOGOUT: '/auth/logout',
  AUTH_ME: '/auth/me',

  // System Health
  HEALTH: '/health',
  READY: '/ready',

  // Detection Engine
  DETECT: '/detect',
  DETECT_BATCH: '/detect/batch',
  EXPLAIN: '/explain',

  // Knowledge & Models
  RULES: '/rules',
  MODELS: '/models',

  // History & Forensics
  HISTORY: '/history',
  HISTORY_DETAIL: (id: string) => `/history/${id}`,

  // User Administration
  USERS: '/users',
  USER_DETAIL: (id: string) => `/users/${id}`,
  USER_ROLES: (id: string) => `/users/${id}/roles`,
  USER_STATUS: (id: string) => `/users/${id}/status`,

  // Security Audit Trail
  AUDIT_LOGS: '/audit-logs',
} as const;
