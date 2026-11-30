/**
 * User Service
 * Communicates with backend /api/v1/users endpoints.
 * Aligned with backend/app/schemas/user.py
 */

import { apiClient } from './apiClient';
import { API_ENDPOINTS } from '../config/api';
import { UserResponse, UserUpdateRequest } from '../types/user';

export const userService = {
  /**
   * Retrieve user details by UUID.
   * Path: GET /api/v1/users/{id}
   */
  async getUser(id: string): Promise<UserResponse> {
    const response = await apiClient.get<UserResponse>(API_ENDPOINTS.USER_DETAIL(id));
    return response.data;
  },

  /**
   * Update profile details for a user account (full_name, email, password).
   * Path: PATCH /api/v1/users/{id}
   */
  async updateUser(id: string, payload: UserUpdateRequest): Promise<UserResponse> {
    const response = await apiClient.patch<UserResponse>(
      API_ENDPOINTS.USER_DETAIL(id),
      payload
    );
    return response.data;
  },
};

export default userService;
