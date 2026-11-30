"""Pure Phase 11.5 runtime admission/command builders. No operation executor.

These checks establish resource/byte identity, never artifact provenance or user
authorization. Operators must supply both independently before executing a plan.
"""

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from backend.testing.integration_policy import integration_environment

ARTIFACTS = (
    "ml/artifacts/models/champion_model.joblib",
    "ml/artifacts/models/champion_model_metadata.json",
    "ml/artifacts/preprocessing/fitted_pipeline.joblib",
    "ml/artifacts/preprocessing/feature_extractor.joblib",
    "ml/artifacts/preprocessing/feature_metadata.json",
    "ml/artifacts/anomaly/isolation_forest_model.joblib",
    "ml/artifacts/anomaly/isolation_forest_metadata.json",
    "ml/artifacts/explainability/background_sample.npz",
)


class UnsafeRuntimePlan(ValueError):
    """Fixed messages only; never include inspect objects, URLs, or credentials."""


def verify_artifact_identity(root: Path, expected: Mapping[str, str]) -> None:
    """Read bytes only; caller must independently establish manifest provenance."""
    if set(expected) != set(ARTIFACTS):
        raise UnsafeRuntimePlan("An exact eight-file artifact manifest is required.")
    root = root.resolve(strict=True)
    for relative in ARTIFACTS:
        path = root / relative
        if any(part.is_symlink() or part.is_junction() for part in (path, *path.parents) if part != root):
            raise UnsafeRuntimePlan("Linked artifact paths are forbidden.")
        if not path.is_file() or not path.resolve().is_relative_to(root):
            raise UnsafeRuntimePlan("Artifact is missing or outside the snapshot.")
        digest = expected[relative]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise UnsafeRuntimePlan("Invalid artifact fingerprint.")
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != digest.lower():
            raise UnsafeRuntimePlan("Artifact fingerprint mismatch; loading remains blocked.")


def require_local_context(endpoint: str) -> None:
    if (
        not isinstance(endpoint, str)
        or not (endpoint.startswith("npipe:////./pipe/") or endpoint.startswith("unix:///"))
        or any(c.isspace() for c in endpoint)
    ):
        raise UnsafeRuntimePlan("An explicit local Docker socket is required.")


@dataclass(frozen=True)
class RuntimePlan:
    run_id: str
    context: str = "desktop-linux"

    def __post_init__(self):
        if not re.fullmatch(r"[0-9a-f]{12}", self.run_id) or self.context != "desktop-linux":
            raise UnsafeRuntimePlan("Use a fresh twelve-hex run identity and reviewed local context.")

    @property
    def database(self):
        return "sqlshield_test_p115_" + self.run_id

    @property
    def container(self):
        return "sqlshield-p115-db-" + self.run_id

    @property
    def network(self):
        return "sqlshield-p115-net-" + self.run_id

    @property
    def label(self):
        return "sqlshield.preflight=" + self.run_id

    def network_command(self):
        return [
            "docker",
            "--context",
            self.context,
            "network",
            "create",
            "--internal",
            "--label",
            self.label,
            self.network,
        ]

    def postgres_command(self):
        # Pass environment variable names, never their values, on the command line.
        return [
            "docker",
            "--context",
            self.context,
            "run",
            "--detach",
            "--pull=never",
            "--name",
            self.container,
            "--label",
            self.label,
            "--network",
            self.network,
            "--publish",
            "127.0.0.1:55432:5432",
            "--memory",
            "512m",
            "--cpus",
            "1",
            "--tmpfs",
            "/var/lib/postgresql/data:rw,noexec,nosuid,size=256m",
            "-e",
            "POSTGRES_USER",
            "-e",
            "POSTGRES_DB",
            "-e",
            "POSTGRES_PASSWORD",
            "--health-cmd",
            f"pg_isready -U sqlshield_test -d {self.database}",
            "--health-interval",
            "2s",
            "--health-timeout",
            "2s",
            "--health-retries",
            "30",
            "postgres:16-alpine",
        ]

    def admit_environment(self, environment: Mapping[str, str]) -> None:
        """Validate exact destination before any connection/migration/startup."""
        url = environment.get("DATABASE_URL", "")
        admitted = integration_environment({"SQLSHIELD_RUN_DB_TESTS": "1", "SQLSHIELD_TEST_DATABASE_URL": url})
        from urllib.parse import urlsplit

        parsed = urlsplit(url)
        required = {
            "ENVIRONMENT": "production",
            "BOOTSTRAP_ADMIN": "false",
            "DEBUG": "false",
            "ALLOW_ANONYMOUS_DETECTION": "false",
            "STORE_RAW_PAYLOADS": "false",
            "POSTGRES_USER": "sqlshield_test",
            "POSTGRES_DB": self.database,
            "POSTGRES_SERVER": "127.0.0.1",
            "POSTGRES_PORT": "55432",
            "DEMO_DATABASE": ":memory:",
            "DEMO_HOST": "127.0.0.1",
            "DEMO_PORT": "18012",
            "DEMO_DETECTOR_API_URL": "http://127.0.0.1:18011/api/v1",
            "ASYNC_DATABASE_URL": admitted["ASYNC_DATABASE_URL"],
        }
        if (
            any(environment.get(k) != v for k, v in required.items())
            or parsed.hostname != "127.0.0.1"
            or parsed.port != 55432
            or parsed.path != "/" + self.database
            or parsed.password != environment.get("POSTGRES_PASSWORD")
            or any(k.startswith("PG") for k in environment)
        ):
            raise UnsafeRuntimePlan("Runtime environment does not match the disposable plan.")

    def admit_container(self, info: Mapping, *, healthy=True) -> None:
        """Use selected docker-inspect fields; never print the complete object."""
        if (
            info.get("Name") != "/" + self.container
            or info.get("Config", {}).get("Labels", {}).get("sqlshield.preflight") != self.run_id
            or info.get("HostConfig", {}).get("PortBindings")
            != {"5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "55432"}]}
            or info.get("HostConfig", {}).get("Binds") not in (None, [])
            or info.get("HostConfig", {}).get("Mounts") not in (None, [])
            or info.get("HostConfig", {}).get("Tmpfs") != {"/var/lib/postgresql/data": "rw,noexec,nosuid,size=256m"}
            or set(info.get("NetworkSettings", {}).get("Networks", {})) != {self.network}
            or any(
                m.get("Type") != "tmpfs" or m.get("Destination") != "/var/lib/postgresql/data"
                for m in info.get("Mounts", [])
            )
            or (healthy and info.get("State", {}).get("Health", {}).get("Status") != "healthy")
        ):
            raise UnsafeRuntimePlan("Container ownership or isolation verification failed.")

    def container_cleanup(self, info: Mapping):
        self.admit_container(info, healthy=False)
        return ["docker", "--context", self.context, "rm", "--force", self.container]

    def network_cleanup(self, info: Mapping):
        if (
            info.get("Name") != self.network
            or info.get("Labels", {}).get("sqlshield.preflight") != self.run_id
            or info.get("Internal") is not True
            or info.get("Containers") != {}
        ):
            raise UnsafeRuntimePlan("Network ownership verification failed.")
        return ["docker", "--context", self.context, "network", "rm", self.network]
