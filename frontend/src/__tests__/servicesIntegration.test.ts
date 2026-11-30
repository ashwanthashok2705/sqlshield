/**
 * Unit & Integration Regression Tests for API Services & Endpoint Contracts
 * Verifies that services construct correct URLs matching backend API contracts
 * and do not duplicate base URL paths (e.g. /api/v1/api/v1/...).
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { apiClient } from '../services/apiClient';
import { adminService } from '../services/adminService';
import { historyService } from '../services/historyService';
import { explainService } from '../services/explainService';
import { detectionService } from '../services/detectionService';
import { catalogService } from '../services/catalogService';
import { API_ENDPOINTS } from '../config/api';

describe('API Services & Endpoint Regression Suite', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  describe('adminService', () => {
    it('listUsers calls correct endpoint without /api/v1 duplication', async () => {
      const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
        data: { items: [], total: 0, page: 1, size: 20, pages: 1 },
      });

      await adminService.listUsers({ page: 2, size: 10 });

      expect(getSpy).toHaveBeenCalledTimes(1);
      const calledUrl = getSpy.mock.calls[0][0];
      expect(calledUrl).toBe(`${API_ENDPOINTS.USERS}?page=2&size=10`);
      expect(calledUrl).not.toContain('/api/v1/api/v1');
    });

    it('createUser calls POST on /users', async () => {
      const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
        data: { id: 'u-1', username: 'testuser', email: 'test@sqlshield.internal', role: 'analyst', is_active: true },
      });

      await adminService.createUser({
        username: 'testuser',
        email: 'test@sqlshield.internal',
        password: 'Password123!',
        role: 'analyst',
      });

      expect(postSpy).toHaveBeenCalledTimes(1);
      const [calledUrl, payload] = postSpy.mock.calls[0];
      expect(calledUrl).toBe(API_ENDPOINTS.USERS);
      expect(payload).toEqual(
        expect.objectContaining({ username: 'testuser', role: 'analyst' })
      );
    });

    it('getUser calls GET on /users/{id}', async () => {
      const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
        data: { id: 'u-123' },
      });

      await adminService.getUser('u-123');

      expect(getSpy).toHaveBeenCalledTimes(1);
      expect(getSpy.mock.calls[0][0]).toBe(API_ENDPOINTS.USER_DETAIL('u-123'));
    });

    it('updateUserRole calls PATCH on /users/{id}/roles', async () => {
      const patchSpy = vi.spyOn(apiClient, 'patch').mockResolvedValueOnce({
        data: { id: 'u-123', role: 'admin' },
      });

      await adminService.updateUserRole('u-123', 'admin');

      expect(patchSpy).toHaveBeenCalledTimes(1);
      expect(patchSpy.mock.calls[0][0]).toBe(API_ENDPOINTS.USER_ROLES('u-123'));
      expect(patchSpy.mock.calls[0][1]).toEqual({ role: 'admin' });
    });

    it('updateUserStatus calls PATCH on /users/{id}/status', async () => {
      const patchSpy = vi.spyOn(apiClient, 'patch').mockResolvedValueOnce({
        data: { id: 'u-123', is_active: false },
      });

      await adminService.updateUserStatus('u-123', false);

      expect(patchSpy).toHaveBeenCalledTimes(1);
      expect(patchSpy.mock.calls[0][0]).toBe(API_ENDPOINTS.USER_STATUS('u-123'));
      expect(patchSpy.mock.calls[0][1]).toEqual({ is_active: false });
    });

    it('listAuditLogs calls /audit-logs with action and pagination parameters', async () => {
      const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
        data: { items: [], total: 0, page: 1, size: 20, pages: 1 },
      });

      await adminService.listAuditLogs({ page: 1, size: 20, action: 'LOGIN_SUCCESS' });

      expect(getSpy).toHaveBeenCalledTimes(1);
      const calledUrl = getSpy.mock.calls[0][0];
      expect(calledUrl).toBe(`${API_ENDPOINTS.AUDIT_LOGS}?page=1&size=20&action=LOGIN_SUCCESS`);
      expect(calledUrl).not.toContain('/api/v1/api/v1');
    });
  });

  describe('explainService', () => {
    it('getExplanation calls POST on /explain', async () => {
      const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
        data: { query: 'test', predicted_class: 0, malicious_probability: 0.1 },
      });

      await explainService.getExplanation({ query: 'SELECT 1;', top_k: 5 });

      expect(postSpy).toHaveBeenCalledTimes(1);
      const [calledUrl, payload] = postSpy.mock.calls[0];
      expect(calledUrl).toBe(API_ENDPOINTS.EXPLAIN);
      expect(calledUrl).not.toContain('/api/v1/api/v1');
      expect(payload).toEqual({ query: 'SELECT 1;', top_k: 5 });
    });
  });

  describe('historyService', () => {
    it('getHistory calls /history with pagination and decision filtering', async () => {
      const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
        data: { items: [], total: 0, page: 1, size: 20, pages: 1 },
      });

      await historyService.getHistory({ page: 1, size: 10, decision: 'BLOCK' });

      expect(getSpy).toHaveBeenCalledTimes(1);
      const calledUrl = getSpy.mock.calls[0][0];
      expect(calledUrl).toBe(`${API_ENDPOINTS.HISTORY}?page=1&size=10&decision=BLOCK`);
      expect(calledUrl).not.toContain('/api/v1/api/v1');
    });

    it('getDetectionDetail calls /history/{id}', async () => {
      const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
        data: { id: 'det-abc', prediction: 'NORMAL' },
      });

      await historyService.getDetectionDetail('det-abc');

      expect(getSpy).toHaveBeenCalledTimes(1);
      expect(getSpy.mock.calls[0][0]).toBe(API_ENDPOINTS.HISTORY_DETAIL('det-abc'));
    });

    it('deleteDetection calls DELETE on /history/{id}', async () => {
      const deleteSpy = vi.spyOn(apiClient, 'delete').mockResolvedValueOnce({
        data: { detail: 'Deleted' },
      });

      await historyService.deleteDetection('det-abc');

      expect(deleteSpy).toHaveBeenCalledTimes(1);
      expect(deleteSpy.mock.calls[0][0]).toBe(API_ENDPOINTS.HISTORY_DETAIL('det-abc'));
    });
  });

  describe('detectionService', () => {
    it('detectSingle calls POST on /detect', async () => {
      const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
        data: { query: 'SELECT 1;', hybrid_risk_score: 5, decision: 'ALLOW' },
      });

      await detectionService.detectSingle({ query: 'SELECT 1;' });

      expect(postSpy).toHaveBeenCalledTimes(1);
      const [calledUrl] = postSpy.mock.calls[0];
      expect(calledUrl).toBe(API_ENDPOINTS.DETECT);
      expect(calledUrl).not.toContain('/api/v1/api/v1');
    });

    it('detectBatch calls POST on /detect/batch', async () => {
      const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
        data: { results: [], total_queries: 2, batch_latency_ms: 5 },
      });

      await detectionService.detectBatch({ queries: ['SELECT 1;', 'SELECT 2;'] });

      expect(postSpy).toHaveBeenCalledTimes(1);
      const [calledUrl] = postSpy.mock.calls[0];
      expect(calledUrl).toBe(API_ENDPOINTS.DETECT_BATCH);
      expect(calledUrl).not.toContain('/api/v1/api/v1');
    });
  });

  describe('catalogService', () => {
    it('getRuleCatalog calls GET on /rules', async () => {
      const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
        data: { rules: [], total_rules: 15 },
      });

      await catalogService.getRuleCatalog();

      expect(getSpy).toHaveBeenCalledTimes(1);
      expect(getSpy.mock.calls[0][0]).toBe(API_ENDPOINTS.RULES);
      expect(getSpy.mock.calls[0][0]).not.toContain('/api/v1/api/v1');
    });

    it('getModelInfo calls GET on /models', async () => {
      const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
        data: { subsystems: [] },
      });

      await catalogService.getModelInfo();

      expect(getSpy).toHaveBeenCalledTimes(1);
      expect(getSpy.mock.calls[0][0]).toBe(API_ENDPOINTS.MODELS);
      expect(getSpy.mock.calls[0][0]).not.toContain('/api/v1/api/v1');
    });
  });
});
