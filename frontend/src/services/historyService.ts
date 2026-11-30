/**
 * Detection History API Service
 * Manages retrieval, filtering, pagination, and deletion of persistent detection logs.
 */

import { apiClient } from './apiClient';
import { API_ENDPOINTS } from '../config/api';
import {
  DetectionHistoryListResponse,
  DetectionHistoryDetail,
} from '../types/history';

export interface HistoryFilterParams {
  page?: number;
  size?: number;
  decision?: string;
}

export const historyService = {
  /**
   * List paginated detection history.
   */
  getHistory: async (params?: HistoryFilterParams): Promise<DetectionHistoryListResponse> => {
    const queryParams = new URLSearchParams();
    if (params?.page) queryParams.set('page', params.page.toString());
    if (params?.size) queryParams.set('size', params.size.toString());
    if (params?.decision && params.decision !== 'ALL') {
      queryParams.set('decision', params.decision);
    }

    const queryString = queryParams.toString();
    const url = `${API_ENDPOINTS.HISTORY}${queryString ? `?${queryString}` : ''}`;
    const response = await apiClient.get<DetectionHistoryListResponse>(url);
    return response.data;
  },

  /**
   * Retrieve forensic details for a single detection record by UUID.
   */
  getDetectionDetail: async (id: string): Promise<DetectionHistoryDetail> => {
    const response = await apiClient.get<DetectionHistoryDetail>(API_ENDPOINTS.HISTORY_DETAIL(id));
    return response.data;
  },

  /**
   * Delete a detection record by UUID (Admin only).
   */
  deleteDetection: async (id: string): Promise<{ detail?: string }> => {
    const response = await apiClient.delete<{ detail?: string }>(API_ENDPOINTS.HISTORY_DETAIL(id));
    return response.data;
  },
};

export default historyService;
