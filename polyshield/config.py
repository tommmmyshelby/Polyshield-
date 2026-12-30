"""Configuration for each environment.

All settings come from environment variables (loaded from a .env file in
development), so no secret is ever written into the code or committed to git.
"""

import os
from pathlib import Path

DEFAULT_DATA_DIR = Path.home() / "polyshield-data"
INSECURE_DEV_KEY = "dev-only-insecure-key"  # noqa: S105 - placeholder, refused in production
MB = 1024 * 1024


def _env_int(name: str, default: int) -> int:
    value = os.environ.get(name)
    return int(value) if value else default


class BaseConfig:
    SECRET_KEY = os.environ.get("SECRET_KEY", INSECURE_DEV_KEY)

    # Storage: samples and datasets live outside the repository.
    DATA_DIR = Path(os.environ.get("POLYSHIELD_DATA_DIR", DEFAULT_DATA_DIR))
    QUARANTINE_DIR = Path(os.environ.get("QUARANTINE_DIR", DATA_DIR / "quarantine"))

    # Services
    DATABASE_URL = os.environ.get(
        "DATABASE_URL", "postgresql+psycopg://polyshield@localhost/polyshield"
    )
    SQLALCHEMY_DATABASE_URI = DATABASE_URL
    # Check a pooled connection is still alive before using it (avoids errors
    # after PostgreSQL restarts or drops idle connections).
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}
    REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

    # Upload rules
    MAX_UPLOAD_MB = _env_int("MAX_UPLOAD_MB", 50)
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * MB  # Flask rejects larger requests with 413

    # Daily limits per user (admins have none). Static analysis is cheap, so the
    # limit is generous; sandbox runs are scarce (one guest VM), so it is tight.
    DAILY_STATIC_QUOTA = _env_int("DAILY_STATIC_QUOTA", 100)
    DAILY_SANDBOX_QUOTA = _env_int("DAILY_SANDBOX_QUOTA", 15)

    # Session cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False

    DEBUG = False
    TESTING = False


class DevelopmentConfig(BaseConfig):
    DEBUG = True


class TestingConfig(BaseConfig):
    TESTING = True
    SECRET_KEY = "test-secret-key"  # noqa: S105 - test only
    # In-memory SQLite by default (fast, needs nothing installed). CI also runs
    # the tests against a real PostgreSQL by setting TEST_DATABASE_URL.
    DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or "sqlite:///:memory:"
    SQLALCHEMY_DATABASE_URI = DATABASE_URL
    SQLALCHEMY_ENGINE_OPTIONS = {}


class ProductionConfig(BaseConfig):
    SESSION_COOKIE_SECURE = True  # cookie only sent over HTTPS

    @classmethod
    def validate(cls) -> None:
        if cls.SECRET_KEY == INSECURE_DEV_KEY or len(cls.SECRET_KEY) < 32:
            raise RuntimeError(
                "SECRET_KEY must be set to a random value of at least 32 characters in production."
            )


CONFIGS = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(name: str | None):
    name = name or os.environ.get("POLYSHIELD_ENV", "development")
    try:
        return CONFIGS[name]
    except KeyError:
        choices = ", ".join(CONFIGS)
        raise ValueError(f"Unknown environment '{name}'. Use one of: {choices}") from None
