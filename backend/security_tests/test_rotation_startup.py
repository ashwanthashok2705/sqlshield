"""Synthetic rotation configuration/provisioning; guarded I/O, no live operations."""

import io
import json
import stat
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from backend.app.core import rotation_startup as startup
from backend.app.core.secret_policy import ConfigurationError


@pytest.fixture
def bundle():
    cutoff = int(time.time()) - 1
    inherited = {"SQLSHIELD_ROTATION_ID": "a" * 32, "SQLSHIELD_SESSION_FLOOR": str(cutoff)}
    document = {
        "version": 1,
        "rotation_id": inherited["SQLSHIELD_ROTATION_ID"],
        "secret_key": startup.generate_signing_key(),
        "session_not_before": cutoff,
        "environment": {
            "ENVIRONMENT": "production",
            "DEBUG": "false",
            "BOOTSTRAP_ADMIN": "false",
            "ALLOW_ANONYMOUS_DETECTION": "false",
            "IP_HASH_SECRET": startup.generate_signing_key(),
            "POSTGRES_PASSWORD": startup.generate_signing_key(),
            "POSTGRES_SERVER": "database.invalid",
        },
    }
    return document, inherited


def prepare(bundle):
    document, inherited = bundle
    return startup.prepare_environment(json.dumps(document).encode(), inherited, int(time.time()))


def test_synthetic_generation_and_real_production_settings_loading(bundle, monkeypatch, security_modules):
    from backend.app.core.config import Settings

    document, _ = bundle
    result = prepare(bundle)
    assert len(document["secret_key"]) == 64
    assert document["secret_key"] != startup.generate_signing_key()
    assert "SECRET_KEY" not in bundle[1]  # No Docker configuration key required.
    for name in Settings.model_fields:
        monkeypatch.delenv(name, raising=False)
    for name, value in result.items():
        monkeypatch.setenv(name, value)
    settings = Settings(_env_file=None)
    assert settings.SECRET_KEY == document["secret_key"]
    assert settings.AUTH_SESSION_NOT_BEFORE == document["session_not_before"]
    assert not settings.DEBUG and not settings.bootstrap_admin_enabled
    assert document["secret_key"] not in repr(settings)


@pytest.mark.parametrize("value", [True, -1, 1.5, "-1", "01", "Infinity", "SYNTHETIC_PRIVATE", 999999999999])
def test_invalid_session_cutoff_is_safely_rejected(value, security_modules):
    from backend.app.core.config import Settings

    with pytest.raises(ConfigurationError) as error:
        Settings(_env_file=None, AUTH_SESSION_NOT_BEFORE=value)
    assert "SYNTHETIC_PRIVATE" not in str(error.value)


@pytest.mark.parametrize(
    "mutation",
    [
        "default_key",
        "short_key",
        "wrong_id",
        "wrong_floor",
        "old_floor",
        "bool_floor",
        "future",
        "version",
        "unknown",
        "debug",
        "bootstrap",
        "anonymous",
        "nonproduction",
        "env_key",
        "unknown_env",
        "oversized_env",
        "bad_env_type",
    ],
)
def test_rotation_bundle_mutations_refused(bundle, mutation, security_modules):
    from backend.app.core.config import Settings

    document, inherited = bundle
    if mutation == "default_key":
        document["secret_key"] = Settings.model_fields["SECRET_KEY"].default
    elif mutation == "short_key":
        document["secret_key"] = "short"
    elif mutation == "wrong_id":
        inherited["SQLSHIELD_ROTATION_ID"] = "b" * 32
    elif mutation == "wrong_floor":
        inherited["SQLSHIELD_SESSION_FLOOR"] = "1"
    elif mutation == "old_floor":
        document["session_not_before"] -= 1
    elif mutation == "bool_floor":
        document["session_not_before"] = True
    elif mutation == "future":
        document["session_not_before"] = int(time.time()) + 1000
    elif mutation == "version":
        document["version"] = 0
    elif mutation == "unknown":
        document["SYNTHETIC_PRIVATE"] = "private"
    elif mutation in {"debug", "bootstrap", "anonymous", "nonproduction"}:
        name = {
            "debug": "DEBUG",
            "bootstrap": "BOOTSTRAP_ADMIN",
            "anonymous": "ALLOW_ANONYMOUS_DETECTION",
            "nonproduction": "ENVIRONMENT",
        }[mutation]
        document["environment"][name] = "testing" if mutation == "nonproduction" else "true"
    elif mutation == "env_key":
        document["environment"]["SECRET_KEY"] = startup.generate_signing_key()
    elif mutation == "unknown_env":
        document["environment"]["PYTHONSTARTUP"] = "SYNTHETIC_PRIVATE"
    elif mutation == "oversized_env":
        document["environment"]["PROJECT_NAME"] = "x" * 8193
    elif mutation == "bad_env_type":
        document["environment"]["DEBUG"] = False
    with pytest.raises(ConfigurationError):
        prepare(bundle)


@pytest.mark.parametrize(
    "raw",
    [b"{}", b"[]", b"private-invalid-json", b'{"version":1,"version":1}', b"x" * 65537],
    ids=["empty", "array", "malformed", "duplicate", "oversized"],
)
def test_malformed_or_unbounded_bundles_refused_without_input(raw):
    with pytest.raises(ConfigurationError) as error:
        startup.prepare_environment(raw, {}, int(time.time()))
    assert "private-invalid-json" not in str(error.value)


def test_existing_environment_secret_cannot_shadow_bundle(bundle):
    bundle[1]["SECRET_KEY"] = "SYNTHETIC_PRIVATE_INHERITED"
    with pytest.raises(ConfigurationError):
        prepare(bundle)


@pytest.mark.parametrize(
    "mode,owner,links,valid", [(0o600, 0, 1, True), (0o644, 0, 1, False), (0o600, 1, 1, False), (0o600, 0, 2, False)]
)
def test_linux_private_file_contract_with_mocked_posix(mode, owner, links, valid, monkeypatch):
    fake_os = SimpleNamespace(
        name="posix",
        O_NOFOLLOW=1,
        O_RDONLY=2,
        O_NONBLOCK=4,
        geteuid=lambda: 0,
        open=Mock(return_value=9),
        close=Mock(),
        fstat=lambda fd: SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=owner, st_nlink=links, st_size=2),
        fdopen=lambda *a, **kw: io.BytesIO(b"{}"),
    )
    path = Mock()
    path.parent.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
    monkeypatch.setattr(startup, "os", fake_os)
    if valid:
        assert startup.read_private_bundle(path) == b"{}"
    else:
        with pytest.raises(ConfigurationError):
            startup.read_private_bundle(path)
    fake_os.close.assert_called_once_with(9)


def test_private_read_failure_never_leaks_exception_or_starts_app(monkeypatch, capsys):
    path = Mock()
    path.exists.return_value = True
    monkeypatch.setattr(startup, "BUNDLE", path)
    monkeypatch.setattr(startup, "read_private_bundle", Mock(side_effect=ValueError("SYNTHETIC_PRIVATE_SECRET")))
    execute = Mock()
    monkeypatch.setattr(startup.os, "execvp", execute)
    assert startup.main(["--validate-only"]) == 1
    output = capsys.readouterr()
    assert "rotation_stage=private_delivery" in output.err
    assert "SYNTHETIC_PRIVATE" not in output.err + output.out
    execute.assert_not_called()


@pytest.mark.parametrize("kind", ["shared_windows_mount", "writable_parent", "symlink_parent", "wrong_owner"])
def test_unsafe_secret_delivery_rejected_before_open(kind, monkeypatch):
    fake_os = SimpleNamespace(name="posix", O_NOFOLLOW=1, geteuid=lambda: 0, open=Mock())
    path = Mock()
    path.parent.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
    if kind == "shared_windows_mount":
        fake_os.name = "nt"
    elif kind == "writable_parent":
        path.parent.lstat.return_value.st_mode = stat.S_IFDIR | 0o777
    elif kind == "symlink_parent":
        path.parent.lstat.return_value.st_mode = stat.S_IFLNK | 0o700
    else:
        path.parent.lstat.return_value.st_uid = 1
    monkeypatch.setattr(startup, "os", fake_os)
    with pytest.raises(ConfigurationError):
        startup.read_private_bundle(path)
    fake_os.open.assert_not_called()


def test_missing_delivery_fails_without_app_import(monkeypatch, capsys):
    path = Mock()
    path.exists.return_value = False
    monkeypatch.setattr(startup, "BUNDLE", path)
    assert startup.main(["--validate-only"]) == 1
    assert "rotation_preflight_failed" in capsys.readouterr().err


def test_entrypoint_uses_fixed_authentication_only_command(bundle, security_modules, monkeypatch):
    from backend.app.core.config import settings

    path = Mock()
    path.exists.return_value = True
    monkeypatch.setattr(startup, "BUNDLE", path)
    monkeypatch.setattr(startup, "read_private_bundle", lambda _: json.dumps(bundle[0]).encode())
    # Environment installation is mocked; configuration singleton remains synthetic.
    fake_env = dict(bundle[1])
    fake_exec = Mock()
    monkeypatch.setattr(startup, "os", SimpleNamespace(environ=fake_env, execvp=fake_exec))
    monkeypatch.setattr(settings, "AUTH_SESSION_NOT_BEFORE", bundle[0]["session_not_before"])
    monkeypatch.setattr(settings, "SECRET_KEY", bundle[0]["secret_key"])
    monkeypatch.setattr(settings, "IP_HASH_SECRET", bundle[0]["environment"]["IP_HASH_SECRET"])
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "DEBUG", False)
    monkeypatch.setattr(settings, "BOOTSTRAP_ADMIN", False)
    assert startup.main([]) == 0
    command = fake_exec.call_args.args
    assert command == (
        "uvicorn",
        ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8001", "--lifespan", "off"],
    )
    path.unlink.assert_called_once()
    assert bundle[0]["secret_key"] not in repr(command)


def test_provisioning_failure_is_sanitized_and_stdin_is_bounded(monkeypatch, capsys):
    from backend.app.core import rotation_provision

    reader = Mock(return_value=b"SYNTHETIC_PRIVATE")
    monkeypatch.setattr(rotation_provision.sys, "stdin", SimpleNamespace(buffer=SimpleNamespace(read=reader)))
    monkeypatch.setattr(rotation_provision, "provision", Mock(side_effect=ValueError("SYNTHETIC_PRIVATE")))
    assert rotation_provision.main() == 1
    reader.assert_called_once_with(startup.MAX_BYTES + 1)
    result = capsys.readouterr()
    assert "rotation_delivery_failed" in result.err
    assert "SYNTHETIC_PRIVATE" not in result.err + result.out


def test_provisioner_requires_private_linux_tmpfs_before_creating_files(bundle, monkeypatch):
    from backend.app.core import rotation_provision

    fake_os = SimpleNamespace(name="posix", environ=bundle[1], open=Mock())
    fake_path = Mock()
    fake_path.return_value.read_text.return_value = "1 2 0:1 / /run/sqlshield-rotation rw - ext4 /dev/test rw"
    monkeypatch.setattr(rotation_provision, "os", fake_os)
    monkeypatch.setattr(rotation_provision, "Path", fake_path)
    with pytest.raises(ConfigurationError):
        rotation_provision.provision(json.dumps(bundle[0]).encode())
    fake_os.open.assert_not_called()


def test_provisioner_publishes_exclusively_with_private_mode_after_complete_write(monkeypatch):
    from backend.app.core import rotation_provision

    parent = MagicMock()
    parent.__str__.return_value = "/run/sqlshield-rotation"
    parent.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
    bundle_path = MagicMock()
    bundle_path.parent = parent
    bundle_path.exists.return_value = False
    pending = bundle_path.with_name.return_value
    output = MagicMock()
    writer = output.__enter__.return_value
    fake_os = SimpleNamespace(
        name="posix",
        environ={},
        geteuid=lambda: 0,
        open=Mock(return_value=9),
        close=Mock(),
        O_CREAT=1,
        O_EXCL=2,
        O_WRONLY=4,
        O_NOFOLLOW=8,
        fdopen=Mock(return_value=output),
        fsync=Mock(),
    )
    source = Mock()
    source.return_value.read_text.return_value = (
        "1 2 0:1 / /run/sqlshield-rotation rw,nosuid,nodev,noexec - tmpfs tmpfs rw"
    )
    monkeypatch.setattr(rotation_provision, "prepare_environment", lambda *a: {})
    monkeypatch.setattr(rotation_provision, "BUNDLE", bundle_path)
    monkeypatch.setattr(rotation_provision, "Path", source)
    monkeypatch.setattr(rotation_provision, "os", fake_os)
    rotation_provision.provision(b"SYNTHETIC_ONLY")
    assert all(call.args[-1] == 0o600 for call in fake_os.open.call_args_list)
    writer.write.assert_called_once_with(b"SYNTHETIC_ONLY")
    writer.flush.assert_called_once()
    pending.rename.assert_called_once_with(bundle_path)
