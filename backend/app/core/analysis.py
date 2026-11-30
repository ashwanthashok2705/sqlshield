"""Shared detection/SHAP budget, initialized without threads or I/O."""

from backend.app.core.config import settings
from backend.app.core.workload import Workload

analysis_workload = Workload(settings.ANALYSIS_CAPACITY, settings.ANALYSIS_TIMEOUT_SECONDS)
password_workload = Workload(2, 5.0)  # Separate Argon2 CPU/memory budget.
