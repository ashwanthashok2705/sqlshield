/**
 * SHAP Explainability API Service
 */

import { apiClient } from './apiClient';
import { API_ENDPOINTS } from '../config/api';
import { ExplainRequest, ExplainResponse } from '../types/explain';

export const explainService = {
  /**
   * Compute closed-form SHAP feature attributions for a query string.
   */
  getExplanation: async (payload: ExplainRequest): Promise<ExplainResponse> => {
    const response = await apiClient.post<ExplainResponse>(API_ENDPOINTS.EXPLAIN, payload);
    return response.data;
  },
};

export default explainService;
