"""Role-Based Access Control (RBAC) Definitions and Permissions Matrix."""

from enum import StrEnum


class Role(StrEnum):
    """User roles recognized by SQLShield."""

    ADMIN = "admin"
    ANALYST = "analyst"
    DEVELOPER = "developer"
    ML_ENGINEER = "ml_engineer"
    VIEWER = "viewer"


class Permission(StrEnum):
    """Granular permissions for API operations."""

    # Detection permissions
    DETECTION_SUBMIT = "detection:submit"
    DETECTION_VIEW_ALL = "detection:view_all"
    DETECTION_VIEW_OWN = "detection:view_own"
    DETECTION_DELETE = "detection:delete"

    # Explanation and model permissions
    EXPLANATION_VIEW = "explanation:view"
    MODEL_VIEW = "model:view"

    # Security & Audit permissions
    AUDIT_VIEW = "audit:view"

    # Administrative permissions
    USERS_MANAGE = "users:manage"
    ROLES_MANAGE = "roles:manage"
    SYSTEM_CONFIG = "system:config"


ROLE_PERMISSIONS: dict[str, set[Permission]] = {
    Role.ADMIN: {
        Permission.DETECTION_SUBMIT,
        Permission.DETECTION_VIEW_ALL,
        Permission.DETECTION_VIEW_OWN,
        Permission.DETECTION_DELETE,
        Permission.EXPLANATION_VIEW,
        Permission.MODEL_VIEW,
        Permission.AUDIT_VIEW,
        Permission.USERS_MANAGE,
        Permission.ROLES_MANAGE,
        Permission.SYSTEM_CONFIG,
    },
    Role.ANALYST: {
        Permission.DETECTION_SUBMIT,
        Permission.DETECTION_VIEW_ALL,
        Permission.DETECTION_VIEW_OWN,
        Permission.EXPLANATION_VIEW,
        Permission.MODEL_VIEW,
        Permission.AUDIT_VIEW,
    },
    Role.DEVELOPER: {
        Permission.DETECTION_SUBMIT,
        Permission.DETECTION_VIEW_OWN,
        Permission.MODEL_VIEW,
    },
    Role.ML_ENGINEER: {
        Permission.DETECTION_SUBMIT,
        Permission.DETECTION_VIEW_ALL,
        Permission.DETECTION_VIEW_OWN,
        Permission.EXPLANATION_VIEW,
        Permission.MODEL_VIEW,
    },
    Role.VIEWER: {
        Permission.DETECTION_VIEW_ALL,
        Permission.MODEL_VIEW,
    },
}


def has_permission(role: str, permission: Permission | str) -> bool:
    """Check if a given role possesses the specified permission."""
    permissions = ROLE_PERMISSIONS.get(role, set())
    if isinstance(permission, str):
        try:
            permission = Permission(permission)
        except ValueError:
            return False
    return permission in permissions
