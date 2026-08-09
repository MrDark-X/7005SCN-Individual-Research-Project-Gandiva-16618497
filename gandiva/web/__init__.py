"""Project Gandiva Web UI v1."""

from typing import Any


def create_app(config: dict[str, Any] | None = None):
    """Lazily create the Flask app without preloading the module entry point."""
    from gandiva.web.app import create_app as factory
    return factory(config)


__all__ = ["create_app"]
