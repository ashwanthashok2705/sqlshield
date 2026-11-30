/**
 * User Administration Pydantic-aligned request and response types.
 * Matches backend/app/schemas/user.py
 */

import { Role } from './rbac';

export interface UserCreateRequest {
  username: string;
  email: string;
  password: string;
  full_name?: string | null;
  role: Role;
}

export interface UserUpdateRequest {
  email?: string;
  full_name?: string | null;
  password?: string;
}

export interface UserRoleUpdateRequest {
  role: Role;
}

export interface UserStatusUpdateRequest {
  is_active: boolean;
}

export interface UserResponse {
  id: string; // UUID string
  username: string;
  email: string;
  full_name: string | null;
  role: Role;
  is_active: boolean;
  last_login_at: string | null; // ISO datetime string
  created_at: string; // ISO datetime string
  updated_at: string; // ISO datetime string
}

export interface UserListResponse {
  items: UserResponse[];
  total: number;
  page: number;
  size: number;
  pages: number;
}
