/**
 * Centralized API Error Handling Utilities
 *
 * Provides safe extraction and normalization of FastAPI error responses,
 * network errors, and HTTP status codes without token exposure or unsafe HTML.
 */

import axios, { AxiosError } from 'axios';

export interface ValidationErrorItem {
  loc: (string | number)[];
  msg: string;
  type: string;
}

export interface FastAPIErrorPayload {
  detail?: string | ValidationErrorItem[];
  message?: string;
  request_id?: string;
}

/**
 * Extract a human-readable, safe error message from any error object.
 */
export const extractErrorMessage = (
  error: unknown,
  fallbackMessage = 'An unexpected error occurred. Please try again.'
): string => {
  if (!error) return fallbackMessage;

  // Handle Axios errors with response payload from backend
  if (axios.isAxiosError(error)) {
    const axiosError = error as AxiosError<FastAPIErrorPayload>;

    // Network / connectivity error (no response received)
    if (!axiosError.response) {
      if (axiosError.code === 'ECONNABORTED' || axiosError.message.includes('timeout')) {
        return 'Request timed out. Please check your network connection and retry.';
      }
      return 'Unable to reach SQLShield backend. Verify service is operational.';
    }

    const { status, data } = axiosError.response;

    // Handle FastAPI detail field
    if (data && typeof data === 'object') {
      // If detail is a plain string
      if (typeof data.detail === 'string') {
        return sanitizeErrorMessage(data.detail);
      }

      // If detail is an array of validation errors (HTTP 422)
      if (Array.isArray(data.detail) && data.detail.length > 0) {
        const validationMessages = data.detail.map((item) => {
          const field = item.loc ? item.loc.slice(1).join('.') : 'Field';
          return `${field}: ${item.msg}`;
        });
        return sanitizeErrorMessage(validationMessages.join('; '));
      }

      // Alternative message field
      if (typeof data.message === 'string') {
        return sanitizeErrorMessage(data.message);
      }
    }

    // Standard HTTP status code fallbacks
    switch (status) {
      case 400:
        return 'Invalid request syntax or parameters.';
      case 401:
        return 'Authentication required or session has expired.';
      case 403:
        return 'Access denied. You do not have permission to perform this action.';
      case 404:
        return 'The requested resource was not found.';
      case 409:
        return 'Resource conflict. A record with these attributes already exists.';
      case 422:
        return 'Validation failed on the submitted data.';
      case 429:
        return 'Too many requests. Please slow down and try again.';
      case 500:
        return 'Internal server error. Incident logged for investigation.';
      case 503:
        return 'SQLShield detection engine is currently initializing or degraded.';
      default:
        return `Request failed with status code ${status}.`;
    }
  }

  // Handle standard JavaScript Error
  if (error instanceof Error) {
    return sanitizeErrorMessage(error.message);
  }

  // Handle plain string error
  if (typeof error === 'string') {
    return sanitizeErrorMessage(error);
  }

  return fallbackMessage;
};

/**
 * Check if an error represents an HTTP 401 Unauthorized.
 */
export const isUnauthorizedError = (error: unknown): boolean => {
  return axios.isAxiosError(error) && error.response?.status === 401;
};

/**
 * Check if an error represents an HTTP 403 Forbidden.
 */
export const isForbiddenError = (error: unknown): boolean => {
  return axios.isAxiosError(error) && error.response?.status === 403;
};

/**
 * Sanitize error message to prevent accidental token or credential leakage.
 */
const sanitizeErrorMessage = (message: string): string => {
  if (!message) return '';
  // Mask potential Bearer tokens or credential values
  return message
    .replace(/Bearer\s+[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*/gi, 'Bearer [REDACTED]')
    .replace(/(?:password|secret|access_token|refresh_token)\s*[:=]\s*["']([^"']+)["']/gi, 'token: [REDACTED]');
};
