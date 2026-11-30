/**
 * Authentication Pydantic-aligned request and response types.
 * Matches backend/app/schemas/auth.py
 */

import { Role } from './rbac';

export interface LoginRequest {
  username: string;
  password: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number; // lifetime in seconds (e.g. 3600)
}

export interface RefreshTokenRequest {
  refresh_token: string;
}

export interface UserProfileResponse {
  id: string; // UUID string
  username: string;
  email: string;
  full_name: string | null;
  role: Role;
  is_active: boolean;
  last_login_at: string | null; // ISO datetime string
  created_at: string; // ISO datetime string
}

export interface LogoutResponse {
  detail: string;
}

export interface AuthState {
  user: UserProfileResponse | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: string | null;
}
