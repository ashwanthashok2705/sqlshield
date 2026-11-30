# Publication review: URI literals below are non-live validation fixtures; never deployment credentials.
"""No Docker, sockets, application imports, serialized loading or subprocesses."""

import copy
import hashlib

import pytest

from backend.testing.integration_policy import UnsafeTestConfiguration
from backend.testing.runtime_plan import (
    ARTIFACTS,
    RuntimePlan,
    UnsafeRuntimePlan,
    require_local_context,
    verify_artifact_identity,
)

PLAN = RuntimePlan("012345abcdef")


def environment():
    url = f"postgresql://sqlshield_test:synthetic-only@127.0.0.1:55432/{PLAN.database}"
    return {
        "DATABASE_URL": url,
        "ASYNC_DATABASE_URL": url.replace("postgresql://", "postgresql+asyncpg://"),
        "ENVIRONMENT": "production",
        "BOOTSTRAP_ADMIN": "false",
        "DEBUG": "false",
        "ALLOW_ANONYMOUS_DETECTION": "false",
        "STORE_RAW_PAYLOADS": "false",
        "POSTGRES_USER": "sqlshield_test",
        "POSTGRES_DB": PLAN.database,
        "POSTGRES_PASSWORD": "synthetic-only",
        "POSTGRES_SERVER": "127.0.0.1",
        "POSTGRES_PORT": "55432",
        "DEMO_DATABASE": ":memory:",
        "DEMO_HOST": "127.0.0.1",
        "DEMO_PORT": "18012",
        "DEMO_DETECTOR_API_URL": "http://127.0.0.1:18011/api/v1",
    }


def container():
    return {
        "Name": "/" + PLAN.container,
        "Config": {"Labels": {"sqlshield.preflight": PLAN.run_id}},
        "HostConfig": {
            "PortBindings": {"5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "55432"}]},
            "Binds": None,
            "Mounts": [],
            "Tmpfs": {"/var/lib/postgresql/data": "rw,noexec,nosuid,size=256m"},
        },
        "Mounts": [],
        "NetworkSettings": {"Networks": {PLAN.network: {}}},
        "State": {"Health": {"Status": "healthy"}},
    }


def test_exact_commands_are_scoped_and_contain_no_secret_values():
    command = PLAN.postgres_command()
    assert command[:3] == ["docker", "--context", "desktop-linux"]
    assert "--pull=never" in command
    assert "127.0.0.1:55432:5432" in command
    assert "--volume" not in command and "-v" not in command
    assert "synthetic-only" not in " ".join(command)
    assert "--internal" in PLAN.network_command()
    PLAN.admit_environment(environment())
    PLAN.admit_container(container())
    assert PLAN.container_cleanup(container())[-1] == PLAN.container
    assert "-v" not in PLAN.container_cleanup(container())


@pytest.mark.parametrize(
    "key,value",
    [
        ("DATABASE_URL", ""),
        ("DATABASE_URL", "postgresql://production.invalid/live"),
        ("ASYNC_DATABASE_URL", "postgresql+asyncpg://production.invalid/live"),
        ("BOOTSTRAP_ADMIN", "true"),
        ("ENVIRONMENT", "development"),
        ("DEBUG", "true"),
        ("ALLOW_ANONYMOUS_DETECTION", "true"),
        ("STORE_RAW_PAYLOADS", "true"),
        ("POSTGRES_DB", "existing_database"),
        ("POSTGRES_PASSWORD", "different"),
        ("POSTGRES_PORT", "5432"),
        ("POSTGRES_SERVER", "database.invalid"),
        ("DEMO_DATABASE", "existing.sqlite3"),
        ("DEMO_HOST", "0.0.0.0"),
        ("DEMO_DETECTOR_API_URL", "http://other.invalid/api/v1"),
        ("PGSERVICE", "existing"),
    ],
)
def test_environment_mismatch_is_rejected_without_echoing_values(key, value):
    env = environment()
    env[key] = value
    with pytest.raises((UnsafeRuntimePlan, UnsafeTestConfiguration)) as caught:
        PLAN.admit_environment(env)
    assert "synthetic-only" not in str(caught.value)
    assert "production.invalid" not in str(caught.value)


@pytest.mark.parametrize(
    "section,key,value",
    [
        (None, "Name", "/other"),
        ("Config", "Labels", {}),
        ("HostConfig", "PortBindings", {"5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "55432"}]}),
        ("HostConfig", "Binds", ["existing-volume:/var/lib/postgresql/data"]),
        ("HostConfig", "Mounts", [{"Source": "existing-volume"}]),
        ("HostConfig", "Tmpfs", {}),
        (None, "Mounts", [{"Type": "volume", "Destination": "/other"}]),
        ("NetworkSettings", "Networks", {"bridge": {}}),
    ],
)
def test_unsafe_container_never_admitted_or_removed(section, key, value):
    info = copy.deepcopy(container())
    (info if section is None else info[section])[key] = value
    for check in (PLAN.admit_container, PLAN.container_cleanup):
        with pytest.raises(UnsafeRuntimePlan):
            check(info)


def test_unhealthy_container_can_only_be_cleaned_up():
    info = container()
    info["State"]["Health"]["Status"] = "unhealthy"
    with pytest.raises(UnsafeRuntimePlan):
        PLAN.admit_container(info)
    assert PLAN.container_cleanup(info)[-1] == PLAN.container


@pytest.mark.parametrize(
    "key,value", [("Name", "other"), ("Labels", {}), ("Internal", False), ("Containers", {"foreign": {}})]
)
def test_network_cleanup_requires_exact_empty_owned_network(key, value):
    info = {"Name": PLAN.network, "Labels": {"sqlshield.preflight": PLAN.run_id}, "Internal": True, "Containers": {}}
    assert PLAN.network_cleanup(info)[-1] == PLAN.network
    info[key] = value
    with pytest.raises(UnsafeRuntimePlan):
        PLAN.network_cleanup(info)


@pytest.mark.parametrize(
    "endpoint", ["tcp://localhost:2375", "ssh://remote", "npipe://remote/pipe/docker", "", "unix:///tmp/socket\n"]
)
def test_remote_or_malformed_contexts_fail(endpoint):
    with pytest.raises(UnsafeRuntimePlan):
        require_local_context(endpoint)


@pytest.mark.parametrize("endpoint", ["npipe:////./pipe/docker_engine", "unix:///var/run/docker.sock"])
def test_local_context(endpoint):
    require_local_context(endpoint)


@pytest.mark.parametrize("identity", ["", "existing", "../012345abcd", "012345ABCDEf", "012345abcdef0"])
def test_invalid_resource_identity(identity):
    with pytest.raises(UnsafeRuntimePlan):
        RuntimePlan(identity)


def test_artifact_byte_identity_is_not_deserialization_or_provenance(tmp_path):
    manifest = {}
    for name in ARTIFACTS:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        data = b"Synthetic bytes, deliberately not a serialized object."
        path.write_bytes(data)
        manifest[name] = hashlib.sha256(data).hexdigest()
    verify_artifact_identity(tmp_path, manifest)
    (tmp_path / ARTIFACTS[0]).write_bytes(b"changed")
    with pytest.raises(UnsafeRuntimePlan, match="mismatch"):
        verify_artifact_identity(tmp_path, manifest)
    with pytest.raises(UnsafeRuntimePlan, match="eight-file"):
        verify_artifact_identity(tmp_path, {})
