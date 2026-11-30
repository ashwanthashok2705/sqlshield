"""Opt-in incident startup. No migration/ML imports; never prints secret values.

Provision the bounded JSON bundle into private Linux tmpfs through Docker stdin.
Ordinary application startup is unchanged. This entrypoint is AUTH-ONLY maintenance.
"""

import argparse
import ast
import hmac
import json
import os
import re
import secrets
import stat
import sys
import time
from pathlib import Path

from backend.app.core.secret_policy import ConfigurationError, require_secret
from backend.app.core.session_policy import ROTATION_PROTOCOL

BUNDLE = Path("/run/sqlshield-rotation/bundle.json")
MAX_BYTES = 65536


def generate_signing_key() -> str:
    return secrets.token_urlsafe(48)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigurationError("rotation_bundle_duplicate_field")
        result[key] = value
    return result


def prepare_environment(raw: bytes, inherited: dict[str, str], now: int) -> dict[str, str]:
    if len(raw) > MAX_BYTES:
        raise ConfigurationError("rotation_bundle_size")
    try:
        bundle = json.loads(raw, object_pairs_hook=unique_object)
    except ConfigurationError:
        raise
    except Exception:
        raise ConfigurationError("rotation_bundle_format") from None
    fields = {"version", "rotation_id", "secret_key", "session_not_before", "environment"}
    if type(bundle) is not dict or set(bundle) != fields or type(bundle["version"]) is not int:
        raise ConfigurationError("rotation_bundle_schema")
    if bundle["version"] != ROTATION_PROTOCOL:
        raise ConfigurationError("rotation_protocol_mismatch")
    run = bundle["rotation_id"]
    cutoff = bundle["session_not_before"]
    if type(run) is not str or re.fullmatch(r"[0-9a-f]{32}", run) is None:
        raise ConfigurationError("rotation_identity_invalid")
    if run != inherited.get("SQLSHIELD_ROTATION_ID"):
        raise ConfigurationError("rotation_identity_mismatch")
    if type(cutoff) is not int or not 0 < cutoff <= now + 30:
        raise ConfigurationError("rotation_cutoff_invalid")
    if str(cutoff) != inherited.get("SQLSHIELD_SESSION_FLOOR"):
        raise ConfigurationError("rotation_cutoff_mismatch")
    key = bundle["secret_key"]
    require_secret("SECRET_KEY", key, explicit=True, minimum=64)
    if re.fullmatch(r"[A-Za-z0-9_-]{64}", key) is None:
        raise ConfigurationError("rotation_key_format")
    # Avoid importing config (and its singleton/dotenv) before private inputs are set.
    tree = ast.parse(Path(__file__).with_name("config.py").read_text(encoding="utf-8"))
    settings_class = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Settings")
    allowed = {node.target.id for node in settings_class.body if isinstance(node, ast.AnnAssign)}
    incoming = bundle["environment"]
    reserved = {"SECRET_KEY", "AUTH_SESSION_NOT_BEFORE"}
    if (
        type(incoming) is not dict
        or not set(incoming) <= allowed - reserved
        or any(type(v) is not str or len(v) > 8192 or "\x00" in v for v in incoming.values())
        or set(inherited).intersection(allowed)
    ):
        raise ConfigurationError("rotation_environment_ambiguous")
    for name, expected in {
        "ENVIRONMENT": "production",
        "DEBUG": "false",
        "BOOTSTRAP_ADMIN": "false",
        "ALLOW_ANONYMOUS_DETECTION": "false",
    }.items():
        if incoming.get(name) != expected:
            raise ConfigurationError("rotation_production_policy")
    return {
        **inherited,
        **incoming,
        "SECRET_KEY": key,
        "AUTH_SESSION_NOT_BEFORE": str(cutoff),
        "SQLSHIELD_DISABLE_DOTENV": "1",
    }


def read_private_bundle(path: Path) -> bytes:
    # Linux production only. Refuse Windows/shared host mounts with unverifiable mode.
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise ConfigurationError("rotation_requires_linux_private_tmpfs")
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_mode & 0o077 or parent.st_uid != os.geteuid():
        raise ConfigurationError("rotation_directory_permissions")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        item = os.fstat(descriptor)
        if (
            not stat.S_ISREG(item.st_mode)
            or item.st_mode & 0o077
            or item.st_uid != os.geteuid()
            or item.st_nlink != 1
            or not 0 < item.st_size <= MAX_BYTES
        ):
            raise ConfigurationError("rotation_file_permissions_or_size")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            return stream.read(MAX_BYTES + 1)
    finally:
        os.close(descriptor)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Guarded authentication-only incident startup")
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args(argv)
    stage = "private_delivery"
    try:
        deadline = time.monotonic() + 60
        while not BUNDLE.exists():
            if args.validate_only or time.monotonic() >= deadline:
                raise ConfigurationError("rotation_delivery_missing")
            time.sleep(0.1)
        environment = prepare_environment(read_private_bundle(BUNDLE), dict(os.environ), int(time.time()))
        os.environ.clear()
        os.environ.update(environment)
        stage = "configuration"
        from backend.app.core.config import settings

        if (
            settings.AUTH_SESSION_NOT_BEFORE != int(environment["SQLSHIELD_SESSION_FLOOR"])
            or not hmac.compare_digest(settings.SECRET_KEY, environment["SECRET_KEY"])
            or not hmac.compare_digest(settings.IP_HASH_SECRET, environment["IP_HASH_SECRET"])
            or settings.ENVIRONMENT != "production"
            or settings.DEBUG
            or settings.bootstrap_admin_enabled
            or settings.ALLOW_ANONYMOUS_DETECTION
        ):
            raise ConfigurationError("rotation_policy_unsupported")
        # Cutoff is generated AFTER all old issuers stop, rounded up by one second.
        while time.time() < settings.AUTH_SESSION_NOT_BEFORE:
            time.sleep(0.1)
        if args.validate_only:
            print("rotation_configuration=PASS mode=authentication_only")
            return 0
        BUNDLE.unlink()
        stage = "authentication_only_start"
        os.execvp(
            "uvicorn",
            ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8001", "--lifespan", "off"],
        )
    except Exception:
        # Values, validation objects, exception strings and tracebacks are forbidden.
        print(f"STOP rotation_stage={stage} category=rotation_preflight_failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
