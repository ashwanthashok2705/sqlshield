"""Production secret policy. Historical defaults are stored only as deny-list hashes."""

import hashlib


class ConfigurationError(RuntimeError):
    """A configuration error whose message never includes configuration values."""


KNOWN_DEFAULT_DIGESTS = frozenset(
    {
        "26863103457590943494a100bca2700f1dbdef6d7b5cfefed6ef51153e8df524",
        "3609ab1baf14b1a5a7c0f25e94382806cf0f1446c91b919d22004c20956a712f",
        "73fc6e5ff55d7c683089035524b4d04060ef77fcb03a34e765995de3124602d4",
        "7c62e8a764613cc00bdaff4f877789201ead8461000ca94cb17d2cbf5c033604",
        "815205fdb1e356d2b2d9b4901585d1f510a475bc98f4125f10b4f5cb714b53b3",
        "b76b30b5db7dbaf16e610f3389592bd955fd630d850e45340c7bf7c7a90d5d43",
    }
)


def require_secret(name: str, value: str | None, *, explicit: bool, minimum: int) -> None:
    if (
        not explicit
        or not isinstance(value, str)
        or len(value) < minimum
        or value != value.strip()
        or len(set(value)) < 8
        or hashlib.sha256(value.encode()).hexdigest() in KNOWN_DEFAULT_DIGESTS
        or any(word in value.lower() for word in ("change-me", "changeme", "replace-me", "your-secret"))
    ):
        raise ConfigurationError(f"{name} requires an explicit nondefault secret (minimum {minimum} characters).")
