/**
 * User Administration and Audit Log API Service
 */

import { apiClient } from './apiClient';
import { API_ENDPOINTS } from '../config/api';
import {
  UserCreateRequest,
  UserListResponse,
  UserResponse,
  UserRoleUpdateRequest,
  UserStatusUpdateRequest,
  UserUpdateRequest,
} from '../types/user';
import { Role } from '../types/rbac';
import { AuditLogListResponse } from '../types/audit';

export interface UserListParams {
  page?: number;
  size?: number;
}

export interface AuditLogParams {
  page?: number;
  size?: number;
  action?: string;
}

export const adminService = {
  /**
   * List user accounts with pagination (Admin only).
   */
  listUsers: async (params?: UserListParams): Promise<UserListResponse> => {
    const query = new URLSearchParams();
    if (params?.page) query.set('page', params.page.toString());
    if (params?.size) query.set('size', params.size.toString());
    const queryString = query.toString();
    const url = `${API_ENDPOINTS.USERS}${queryString ? `?${queryString}` : ''}`;
    const res = await apiClient.get<UserListResponse>(url);
    return res.data;
  },

  /**
   * Create a new user account (Admin only).
   */
  createUser: async (payload: UserCreateRequest): Promise<UserResponse> => {
    const res = await apiClient.post<UserResponse>(API_ENDPOINTS.USERS, payload);
    return res.data;
  },

  /**
   * Get user by ID.
   */
  getUser: async (userId: string): Promise<UserResponse> => {
    const res = await apiClient.get<UserResponse>(API_ENDPOINTS.USER_DETAIL(userId));
    return res.data;
  },

  /**
   * Update profile fields for a user account.
   */
  updateUser: async (userId: string, payload: UserUpdateRequest): Promise<UserResponse> => {
    const res = await apiClient.patch<UserResponse>(API_ENDPOINTS.USER_DETAIL(userId), payload);
    return res.data;
  },

  /**
   * Update a user's role (Admin only).
   */
  updateUserRole: async (userId: string, role: Role): Promise<UserResponse> => {
    const payload: UserRoleUpdateRequest = { role };
    const res = await apiClient.patch<UserResponse>(API_ENDPOINTS.USER_ROLES(userId), payload);
    return res.data;
  },

  /**
   * Activate or deactivate a user account (Admin only).
   */
  updateUserStatus: async (userId: string, isActive: boolean): Promise<UserResponse> => {
    const payload: UserStatusUpdateRequest = { is_active: isActive };
    const res = await apiClient.patch<UserResponse>(API_ENDPOINTS.USER_STATUS(userId), payload);
    return res.data;
  },

  /**
   * List paginated audit logs (Admin and Analyst).
   */
  listAuditLogs: async (params?: AuditLogParams): Promise<AuditLogListResponse> => {
    const query = new URLSearchParams();
    if (params?.page) query.set('page', params.page.toString());
    if (params?.size) query.set('size', params.size.toString());
    if (params?.action && params.action !== 'ALL') {
      query.set('action', params.action);
    }
    const queryString = query.toString();
    const url = `${API_ENDPOINTS.AUDIT_LOGS}${queryString ? `?${queryString}` : ''}`;
    const res = await apiClient.get<AuditLogListResponse>(url);
    return res.data;
  },
};

export default adminService;
