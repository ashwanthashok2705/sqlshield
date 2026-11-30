"""FastAPI Dependencies Export Module."""

from backend.app.dependencies.auth import (
    get_current_user,
    get_optional_current_user,
    require_permission,
    require_role,
)

__all__ = [
    "get_current_user",
    "get_optional_current_user",
    "require_permission",
    "require_role",
]
