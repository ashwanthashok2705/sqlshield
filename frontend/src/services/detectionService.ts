/**
 * Detection API Service
 * Handles single query and batch SQL injection detection via apiClient.
 */

import { apiClient } from './apiClient';
import { API_ENDPOINTS } from '../config/api';
import {
  DetectionRequest,
  DetectionResponse,
  BatchDetectionRequest,
  BatchDetectionResponse,
} from '../types/detection';

export const detectionService = {
  /**
   * Analyze a single SQL query string for injection vulnerabilities.
   */
  detectSingle: async (payload: DetectionRequest): Promise<DetectionResponse> => {
    const response = await apiClient.post<DetectionResponse>(API_ENDPOINTS.DETECT, payload);
    return response.data;
  },

  /**
   * Analyze a batch of SQL query strings (up to 100 queries).
   */
  detectBatch: async (payload: BatchDetectionRequest): Promise<BatchDetectionResponse> => {
    const response = await apiClient.post<BatchDetectionResponse>(API_ENDPOINTS.DETECT_BATCH, payload);
    return response.data;
  },
};

export default detectionService;
