/**
 * PermissionRoute Guard
 * Verifies that the current user's role has the required granular RBAC permissions.
 * If unauthorized, renders a 403 ForbiddenCard instead of an uninformative broken page.
 */

import React from 'react';
import { Outlet } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { Permission, Role } from '../../types/rbac';
import { ForbiddenCard } from '../common/ForbiddenCard';

interface PermissionRouteProps {
  requiredPermission?: Permission;
  requiredPermissions?: Permission[];
  requireAll?: boolean;
  allowedRoles?: Role[];
  children?: React.ReactNode;
}

export const PermissionRoute: React.FC<PermissionRouteProps> = ({
  requiredPermission,
  requiredPermissions = [],
  requireAll = false,
  allowedRoles = [],
  children,
}) => {
  const { hasAnyPermission, hasAllPermissions, hasRole } = useAuth();

  // Combine single permission into list if provided
  const permissionsToCheck = requiredPermission
    ? [requiredPermission, ...requiredPermissions]
    : requiredPermissions;

  let isAuthorized = true;
  let missingPermissionName: string | undefined = undefined;

  // Check specific permissions if specified
  if (permissionsToCheck.length > 0) {
    if (requireAll) {
      isAuthorized = hasAllPermissions(permissionsToCheck);
      if (!isAuthorized) {
        missingPermissionName = permissionsToCheck.join(' AND ');
      }
    } else {
      isAuthorized = hasAnyPermission(permissionsToCheck);
      if (!isAuthorized) {
        missingPermissionName = permissionsToCheck.join(' OR ');
      }
    }
  }

  // Check role if role-based constraint specified
  if (isAuthorized && allowedRoles.length > 0) {
    isAuthorized = hasRole(allowedRoles);
    if (!isAuthorized) {
      missingPermissionName = `Role in [${allowedRoles.join(', ')}]`;
    }
  }

  if (!isAuthorized) {
    return <ForbiddenCard requiredPermission={missingPermissionName} />;
  }

  return children ? <>{children}</> : <Outlet />;
};

export default PermissionRoute;
