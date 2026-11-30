/**
 * RBAC Helper Utilities
 *
 * Enforces frontend role and permission checks aligned with backend/app/core/rbac.py.
 * Note: Frontend RBAC enhances UX and prevents unauthorized UI interactions,
 * but the backend remains the authoritative enforcement layer.
 */

import { Permission, Role, ROLE_PERMISSIONS } from '../types/rbac';

/**
 * Check if a role possesses a specific granular permission.
 */
export const hasPermission = (
  role: Role | undefined | null,
  permission: Permission
): boolean => {
  if (!role) return false;
  const permissions = ROLE_PERMISSIONS[role];
  if (!permissions) return false;
  return permissions.includes(permission);
};

/**
 * Check if a role possesses ANY of the specified permissions.
 */
export const hasAnyPermission = (
  role: Role | undefined | null,
  permissions: Permission[]
): boolean => {
  if (!role || permissions.length === 0) return false;
  return permissions.some((perm) => hasPermission(role, perm));
};

/**
 * Check if a role possesses ALL of the specified permissions.
 */
export const hasAllPermissions = (
  role: Role | undefined | null,
  permissions: Permission[]
): boolean => {
  if (!role || permissions.length === 0) return false;
  return permissions.every((perm) => hasPermission(role, perm));
};

/**
 * Check if a user's role matches any in an allowed roles list.
 */
export const hasRole = (
  userRole: Role | undefined | null,
  allowedRoles: Role[]
): boolean => {
  if (!userRole) return false;
  return allowedRoles.includes(userRole);
};

/**
 * Retrieve the full list of permissions assigned to a role.
 */
export const getRolePermissions = (
  role: Role | undefined | null
): readonly Permission[] => {
  if (!role) return [];
  return ROLE_PERMISSIONS[role] || [];
};

/**
 * Get human-readable display label for a role.
 */
export const getRoleDisplayName = (role: Role): string => {
  switch (role) {
    case 'admin':
      return 'Security Administrator';
    case 'analyst':
      return 'SOC Analyst';
    case 'developer':
      return 'Application Developer';
    case 'ml_engineer':
      return 'ML / Detection Engineer';
    case 'viewer':
      return 'Audit / Read-Only Viewer';
    default:
      return role;
  }
};

/**
 * Get styling tokens for role badge.
 */
export const getRoleBadgeStyle = (
  role: Role
): { bg: string; color: string; border: string } => {
  switch (role) {
    case 'admin':
      return {
        bg: 'rgba(244, 63, 94, 0.12)',
        color: '#B91C1C',
        border: 'rgba(244, 63, 94, 0.3)',
      };
    case 'analyst':
      return {
        bg: 'rgba(79, 70, 229, 0.12)',
        color: '#4F46E5',
        border: 'rgba(79, 70, 229, 0.3)',
      };
    case 'ml_engineer':
      return {
        bg: 'rgba(139, 92, 246, 0.12)',
        color: '#6D28D9',
        border: 'rgba(139, 92, 246, 0.3)',
      };
    case 'developer':
      return {
        bg: 'rgba(245, 158, 11, 0.12)',
        color: '#B45309',
        border: 'rgba(245, 158, 11, 0.3)',
      };
    case 'viewer':
      return {
        bg: 'rgba(148, 163, 184, 0.12)',
        color: '#64748B',
        border: 'rgba(148, 163, 184, 0.3)',
      };
  }
};
