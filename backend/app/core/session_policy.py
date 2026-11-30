"""Optional incident boundary; no persistence or per-user policy changes."""

from datetime import UTC, datetime

ROTATION_PROTOCOL = 1


def refresh_session_allowed(created_at: object, cutoff: int) -> bool:
    if cutoff == 0:
        return True
    # Missing/naive/corrupt creation times fail closed when the incident policy is enabled.
    if not isinstance(created_at, datetime) or created_at.tzinfo is None or created_at.utcoffset() is None:
        return False
    return cutoff <= created_at.timestamp() <= datetime.now(UTC).timestamp() + 30
