"""SecureLab configuration profiles."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "securelab.db"


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Default hardened local educational configuration."""

    APP_NAME = "SecureLab"
    APP_VERSION = "1.0.0"
    SECRET_KEY = os.environ.get("SECURELAB_SECRET_KEY") or secrets.token_hex(32)
    DATABASE_PATH = Path(os.environ.get("SECURELAB_DB_PATH", str(DEFAULT_DB_PATH)))

    # Isolated educational environment flags
    LOCAL_LAB_MODE = _as_bool(os.environ.get("SECURELAB_LOCAL_MODE"), default=True)
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MiB request body cap

    # Hardened cookie defaults (set SECURELAB_SECURE_COOKIES=1 behind HTTPS)
    SESSION_COOKIE_NAME = "securelab_sid"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _as_bool(
        os.environ.get("SECURELAB_SECURE_COOKIES"), default=False
    )

    # Response hardening
    SECURITY_HEADERS_ENABLED = True
    ENABLE_HSTS = _as_bool(os.environ.get("SECURELAB_ENABLE_HSTS"), default=False)
    JSON_SORT_KEYS = False

    # Per-IP sliding-window API rate limiting
    RATE_LIMIT_ENABLED = _as_bool(os.environ.get("SECURELAB_RATE_LIMIT"), default=True)
    RATE_LIMIT_MAX_REQUESTS = int(os.environ.get("SECURELAB_RATE_LIMIT_MAX", "180"))
    RATE_LIMIT_WINDOW_SECONDS = int(os.environ.get("SECURELAB_RATE_LIMIT_WINDOW", "60"))


class TestConfig(Config):
    """Isolated test configuration using temporary SQLite storage."""

    TESTING = True
    SECRET_KEY = "test-only-ephemeral-key-not-for-production"
    SESSION_COOKIE_SECURE = False
    WTF_CSRF_ENABLED = True
    RATE_LIMIT_ENABLED = False
