/**
 * Unit Tests for Error Handling & Extraction Utilities
 */

import { describe, it, expect } from 'vitest';
import { AxiosError } from 'axios';
import {
  extractErrorMessage,
  isUnauthorizedError,
  isForbiddenError,
} from '../utils/errors';

describe('Error Extraction & Sanitization', () => {
  it('extracts detail string from FastAPI error response', () => {
    const error = new AxiosError(
      'Request failed',
      'ERR_BAD_REQUEST',
      undefined,
      undefined,
      {
        status: 400,
        statusText: 'Bad Request',
        headers: {},
        config: {} as any,
        data: { detail: 'Invalid query payload syntax.' },
      }
    );

    expect(extractErrorMessage(error)).toBe('Invalid query payload syntax.');
  });

  it('formats validation error list from FastAPI 422 responses', () => {
    const error = new AxiosError(
      'Validation failed',
      'ERR_BAD_REQUEST',
      undefined,
      undefined,
      {
        status: 422,
        statusText: 'Unprocessable Entity',
        headers: {},
        config: {} as any,
        data: {
          detail: [
            { loc: ['body', 'username'], msg: 'Field required', type: 'value_error.missing' },
            { loc: ['body', 'password'], msg: 'Ensure this value has at least 8 characters', type: 'value_error' },
          ],
        },
      }
    );

    const message = extractErrorMessage(error);
    expect(message).toContain('username: Field required');
    expect(message).toContain('password: Ensure this value has at least 8 characters');
  });

  it('handles network errors and timeouts gracefully', () => {
    const timeoutError = new AxiosError('timeout of 10000ms exceeded', 'ECONNABORTED');
    expect(extractErrorMessage(timeoutError)).toContain('Request timed out');

    const networkError = new AxiosError('Network Error', 'ERR_NETWORK');
    expect(extractErrorMessage(networkError)).toContain('Unable to reach SQLShield backend');
  });

  it('sanitizes potential Bearer tokens and sensitive passwords from error messages', () => {
    const leakyToken = 'Failed with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload.sig';
    expect(extractErrorMessage(new Error(leakyToken))).toBe('Failed with Bearer [REDACTED]');

    const leakyPassword = 'Payload rejected for password="supersecretpass123"';
    expect(extractErrorMessage(new Error(leakyPassword))).toContain('token: [REDACTED]');
  });

  it('identifies 401 Unauthorized errors correctly', () => {
    const authError = new AxiosError(
      'Unauthorized',
      'ERR_BAD_REQUEST',
      undefined,
      undefined,
      {
        status: 401,
        statusText: 'Unauthorized',
        headers: {},
        config: {} as any,
        data: { detail: 'Incorrect username or password' },
      }
    );

    expect(isUnauthorizedError(authError)).toBe(true);
    expect(isForbiddenError(authError)).toBe(false);
  });

  it('identifies 403 Forbidden errors distinctly from 401', () => {
    const forbiddenError = new AxiosError(
      'Forbidden',
      'ERR_BAD_REQUEST',
      undefined,
      undefined,
      {
        status: 403,
        statusText: 'Forbidden',
        headers: {},
        config: {} as any,
        data: { detail: 'Operation not permitted. Required permission: detection:submit' },
      }
    );

    expect(isForbiddenError(forbiddenError)).toBe(true);
    expect(isUnauthorizedError(forbiddenError)).toBe(false);
  });
});
