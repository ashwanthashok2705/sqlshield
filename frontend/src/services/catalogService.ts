/**
 * Rules and Model Catalog API Service
 */

import { apiClient } from './apiClient';
import { API_ENDPOINTS } from '../config/api';
import { RuleCatalogResponse } from '../types/rules';
import { ModelInfoResponse } from '../types/models';

export const catalogService = {
  /**
   * Fetch all 15 deterministic detection rules.
   */
  getRuleCatalog: async (): Promise<RuleCatalogResponse> => {
    const response = await apiClient.get<RuleCatalogResponse>(API_ENDPOINTS.RULES);
    return response.data;
  },

  /**
   * Fetch metadata and configuration for all detection subsystems.
   */
  getModelInfo: async (): Promise<ModelInfoResponse> => {
    const response = await apiClient.get<ModelInfoResponse>(API_ENDPOINTS.MODELS);
    return response.data;
  },
};

export default catalogService;
