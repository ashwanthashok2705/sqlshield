/**
 * Role-Based Access Control (RBAC) definitions and permission matrix.
 * Aligned 1:1 with backend/app/core/rbac.py
 */

export type Role = 'admin' | 'analyst' | 'developer' | 'ml_engineer' | 'viewer';

export const RoleEnum = {
  ADMIN: 'admin',
  ANALYST: 'analyst',
  DEVELOPER: 'developer',
  ML_ENGINEER: 'ml_engineer',
  VIEWER: 'viewer',
} as const;

export type Permission =
  // Detection permissions
  | 'detection:submit'
  | 'detection:view_all'
  | 'detection:view_own'
  | 'detection:delete'
  // Explanation and model permissions
  | 'explanation:view'
  | 'model:view'
  // Security & Audit permissions
  | 'audit:view'
  // Administrative permissions
  | 'users:manage'
  | 'roles:manage'
  | 'system:config';

export const PermissionEnum = {
  DETECTION_SUBMIT: 'detection:submit',
  DETECTION_VIEW_ALL: 'detection:view_all',
  DETECTION_VIEW_OWN: 'detection:view_own',
  DETECTION_DELETE: 'detection:delete',
  EXPLANATION_VIEW: 'explanation:view',
  MODEL_VIEW: 'model:view',
  AUDIT_VIEW: 'audit:view',
  USERS_MANAGE: 'users:manage',
  ROLES_MANAGE: 'roles:manage',
  SYSTEM_CONFIG: 'system:config',
} as const;

/**
 * Exact role-to-permission mapping verified against backend/app/core/rbac.py
 */
export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  admin: [
    'detection:submit',
    'detection:view_all',
    'detection:view_own',
    'detection:delete',
    'explanation:view',
    'model:view',
    'audit:view',
    'users:manage',
    'roles:manage',
    'system:config',
  ],
  analyst: [
    'detection:submit',
    'detection:view_all',
    'detection:view_own',
    'explanation:view',
    'model:view',
    'audit:view',
  ],
  developer: [
    'detection:submit',
    'detection:view_own',
    'model:view',
  ],
  ml_engineer: [
    'detection:submit',
    'detection:view_all',
    'detection:view_own',
    'explanation:view',
    'model:view',
  ],
  viewer: [
    'detection:view_all',
    'model:view',
  ],
};
