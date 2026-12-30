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
    REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

    # Upload rules
    MAX_UPLOAD_MB = _env_int("MAX_UPLOAD_MB", 25)
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * MB  # Flask rejects larger requests with 413
    DAILY_UPLOAD_QUOTA = _env_int("DAILY_UPLOAD_QUOTA", 20)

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
    DATABASE_URL = "sqlite:///:memory:"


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
