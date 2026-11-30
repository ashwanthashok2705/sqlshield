/**
 * Unit Tests for RBAC Matrix and Permission Evaluation
 * Aligned 1:1 with backend/app/core/rbac.py
 */

import { describe, it, expect } from 'vitest';
import {
  hasPermission,
  hasAnyPermission,
  hasAllPermissions,
  hasRole,
  getRolePermissions,
  getRoleDisplayName,
  getRoleBadgeStyle,
} from '../utils/rbac';
import { Permission, Role, ROLE_PERMISSIONS } from '../types/rbac';

describe('RBAC Definitions & Verification', () => {
  const allTenPermissions: Permission[] = [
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
  ];

  it('admin role possesses exactly all 10 permissions', () => {
    expect(ROLE_PERMISSIONS.admin).toHaveLength(10);
    allTenPermissions.forEach((perm) => {
      expect(hasPermission('admin', perm)).toBe(true);
    });
    expect(hasAllPermissions('admin', allTenPermissions)).toBe(true);
  });

  it('analyst role possesses 6 permissions and lacks destructive/admin permissions', () => {
    expect(ROLE_PERMISSIONS.analyst).toHaveLength(6);
    expect(hasPermission('analyst', 'detection:submit')).toBe(true);
    expect(hasPermission('analyst', 'detection:view_all')).toBe(true);
    expect(hasPermission('analyst', 'detection:view_own')).toBe(true);
    expect(hasPermission('analyst', 'explanation:view')).toBe(true);
    expect(hasPermission('analyst', 'model:view')).toBe(true);
    expect(hasPermission('analyst', 'audit:view')).toBe(true);

    // Forbidden for analyst
    expect(hasPermission('analyst', 'detection:delete')).toBe(false);
    expect(hasPermission('analyst', 'users:manage')).toBe(false);
    expect(hasPermission('analyst', 'roles:manage')).toBe(false);
    expect(hasPermission('analyst', 'system:config')).toBe(false);
  });

  it('developer role possesses 3 permissions (submit, view_own, model:view)', () => {
    expect(ROLE_PERMISSIONS.developer).toHaveLength(3);
    expect(hasPermission('developer', 'detection:submit')).toBe(true);
    expect(hasPermission('developer', 'detection:view_own')).toBe(true);
    expect(hasPermission('developer', 'model:view')).toBe(true);

    // Forbidden for developer
    expect(hasPermission('developer', 'detection:view_all')).toBe(false);
    expect(hasPermission('developer', 'explanation:view')).toBe(false);
    expect(hasPermission('developer', 'audit:view')).toBe(false);
    expect(hasPermission('developer', 'users:manage')).toBe(false);
  });

  it('ml_engineer role possesses 5 permissions', () => {
    expect(ROLE_PERMISSIONS.ml_engineer).toHaveLength(5);
    expect(hasPermission('ml_engineer', 'detection:submit')).toBe(true);
    expect(hasPermission('ml_engineer', 'detection:view_all')).toBe(true);
    expect(hasPermission('ml_engineer', 'detection:view_own')).toBe(true);
    expect(hasPermission('ml_engineer', 'explanation:view')).toBe(true);
    expect(hasPermission('ml_engineer', 'model:view')).toBe(true);

    // Forbidden for ml_engineer
    expect(hasPermission('ml_engineer', 'audit:view')).toBe(false);
    expect(hasPermission('ml_engineer', 'users:manage')).toBe(false);
    expect(hasPermission('ml_engineer', 'detection:delete')).toBe(false);
  });

  it('viewer role is strictly read-only with exactly 2 permissions (RBAC-P9-001)', () => {
    expect(ROLE_PERMISSIONS.viewer).toHaveLength(2);
    expect(hasPermission('viewer', 'detection:view_all')).toBe(true);
    expect(hasPermission('viewer', 'model:view')).toBe(true);

    // Crucial restriction: viewer CANNOT submit detections (RBAC-P9-001)
    expect(hasPermission('viewer', 'detection:submit')).toBe(false);
    expect(hasPermission('viewer', 'detection:delete')).toBe(false);
    expect(hasPermission('viewer', 'explanation:view')).toBe(false);
    expect(hasPermission('viewer', 'audit:view')).toBe(false);
    expect(hasPermission('viewer', 'users:manage')).toBe(false);
  });

  it('handles null, undefined, or unassigned roles gracefully', () => {
    expect(hasPermission(null, 'detection:submit')).toBe(false);
    expect(hasPermission(undefined, 'detection:submit')).toBe(false);
    expect(hasPermission('guest' as Role, 'detection:submit')).toBe(false);
    expect(getRolePermissions(null)).toEqual([]);
    expect(getRolePermissions(undefined)).toEqual([]);
  });

  it('evaluates hasAnyPermission correctly', () => {
    // Viewer has model:view but not detection:submit
    expect(hasAnyPermission('viewer', ['detection:submit', 'model:view'])).toBe(true);
    expect(hasAnyPermission('viewer', ['detection:submit', 'audit:view'])).toBe(false);
    expect(hasAnyPermission(null, ['detection:submit'])).toBe(false);
    expect(hasAnyPermission('admin', [])).toBe(false);
  });

  it('evaluates hasAllPermissions correctly', () => {
    expect(hasAllPermissions('analyst', ['detection:submit', 'audit:view'])).toBe(true);
    expect(hasAllPermissions('analyst', ['detection:submit', 'users:manage'])).toBe(false);
    expect(hasAllPermissions('viewer', ['detection:view_all', 'model:view'])).toBe(true);
    expect(hasAllPermissions('viewer', ['detection:view_all', 'detection:submit'])).toBe(false);
  });

  it('evaluates hasRole correctly', () => {
    expect(hasRole('admin', ['admin', 'analyst'])).toBe(true);
    expect(hasRole('viewer', ['admin', 'analyst'])).toBe(false);
    expect(hasRole(null, ['admin'])).toBe(false);
  });

  it('provides descriptive display names and badge styles for all roles', () => {
    const roles: Role[] = ['admin', 'analyst', 'developer', 'ml_engineer', 'viewer'];
    roles.forEach((r) => {
      const name = getRoleDisplayName(r);
      expect(name).toBeTruthy();
      const badge = getRoleBadgeStyle(r);
      expect(badge.bg).toBeTruthy();
      expect(badge.color).toBeTruthy();
      expect(badge.border).toBeTruthy();
    });
  });
});
