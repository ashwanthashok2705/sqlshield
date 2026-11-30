"""Receive secrets through stdin into private Linux tmpfs, never Docker argv/env."""

import os
import sys
import time
from pathlib import Path

from backend.app.core.rotation_startup import BUNDLE, MAX_BYTES, prepare_environment
from backend.app.core.secret_policy import ConfigurationError


def provision(raw: bytes) -> None:
    prepare_environment(raw, dict(os.environ), int(time.time()))
    if os.name != "posix":
        raise ConfigurationError("rotation_requires_linux_tmpfs")
    # This exact dedicated mount must be tmpfs; do not accept a shared host bind.
    mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    if not any(
        (parts := line.split())[4] == str(BUNDLE.parent)
        and parts[parts.index("-") + 1] == "tmpfs"
        and {"nosuid", "nodev", "noexec"} <= set(parts[5].split(","))
        for line in mounts
    ):
        raise ConfigurationError("rotation_private_tmpfs_missing")
    parent = BUNDLE.parent.lstat()
    if parent.st_mode & 0o077 or parent.st_uid != os.geteuid():
        raise ConfigurationError("rotation_directory_permissions")
    # Exclusive lock prevents two provisioners from publishing different bundles.
    descriptor = os.open(BUNDLE.parent / "delivery.lock", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(descriptor)
    pending = BUNDLE.with_name("bundle.pending")
    if BUNDLE.exists():
        raise ConfigurationError("rotation_already_provisioned")
    descriptor = os.open(pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    pending.rename(BUNDLE)  # Atomic publication after bounded content is complete.


def main() -> int:
    try:
        provision(sys.stdin.buffer.read(MAX_BYTES + 1))
    except Exception:
        print("STOP category=rotation_delivery_failed", file=sys.stderr)
        return 1
    print("rotation_delivery=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
