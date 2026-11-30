"""Explicit local launch; no implicit app/database/model startup on import."""

import logging

import uvicorn

from demo.protected_app.app import create_app
from demo.protected_app.config import DemoConfigurationError, DemoSettings


def main():
    try:
        settings = DemoSettings.from_environment()
    except DemoConfigurationError:
        raise SystemExit(
            "Protected demo configuration is missing or invalid; see demo/protected_app/README.md."
        ) from None
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, access_log=False)


if __name__ == "__main__":
    main()
