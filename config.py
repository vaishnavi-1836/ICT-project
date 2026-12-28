"""Centralized environment-driven configuration for Secure API Access Monitoring & Threat Detection."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int) -> int:
    if value is None or not str(value).strip():
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _as_list(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


class Config:
    """Application settings loaded securely from environment variables."""

    APP_TITLE = "Secure API Access Monitoring & Threat Detection"
    BASE_DIR = BASE_DIR
    REPORTS_DIR = BASE_DIR / "reports"

    # Flask
    ENV = os.getenv("FLASK_ENV", "development")
    DEBUG = _as_bool(os.getenv("FLASK_DEBUG"), default=False)
    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = _as_int(os.getenv("PORT"), 5000)
    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)

    # JWT Authentication
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY") or SECRET_KEY
    JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_EXPIRES_MINUTES = _as_int(os.getenv("JWT_EXPIRES_MINUTES"), 60)

    # Database (MySQL primary; explicit sqlite mode available for local preview/testing)
    DB_ENGINE = os.getenv("DB_ENGINE", "mysql").strip().lower()
    MYSQL_HOST = os.getenv("MYSQL_HOST", "localhost")
    MYSQL_PORT = _as_int(os.getenv("MYSQL_PORT"), 3306)
    MYSQL_USER = os.getenv("MYSQL_USER", "root")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
    MYSQL_DATABASE = os.getenv("MYSQL_DATABASE", "api_threat_detection")

    _sqlite_raw = os.getenv("SQLITE_PATH", "database/dev_preview.db")
    SQLITE_PATH = (
        Path(_sqlite_raw)
        if Path(_sqlite_raw).is_absolute()
        else BASE_DIR / _sqlite_raw
    )

    # Admin Identity
    ADMIN_NAME = os.getenv("ADMIN_NAME", "Vaishnavi")
    ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "vaishnavi")
    ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "vaishnavi127716@gmail.com")
    ADMIN_INITIAL_PASSWORD = os.getenv("ADMIN_INITIAL_PASSWORD", "")

    # Gmail SMTP Alert System (secrets stay strictly on backend)
    SMTP_ENABLED = _as_bool(os.getenv("SMTP_ENABLED"), default=True)
    SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
    SMTP_PORT = _as_int(os.getenv("SMTP_PORT"), 587)
    SMTP_USE_TLS = _as_bool(os.getenv("SMTP_USE_TLS"), default=True)
    SMTP_EMAIL = os.getenv("SMTP_EMAIL", ADMIN_EMAIL)
    SMTP_APP_PASSWORD = os.getenv("SMTP_APP_PASSWORD", "").replace(" ", "")
    ADMIN_ALERT_EMAIL = os.getenv("ADMIN_ALERT_EMAIL", ADMIN_EMAIL)
    ALERT_EMAIL_COOLDOWN_SECONDS = _as_int(os.getenv("ALERT_EMAIL_COOLDOWN_SECONDS"), 300)

    # Security & Threat Detection Thresholds
    RATE_LIMIT_REQUESTS = _as_int(os.getenv("RATE_LIMIT_REQUESTS"), 30)
    RATE_LIMIT_WINDOW_SECONDS = _as_int(os.getenv("RATE_LIMIT_WINDOW_SECONDS"), 60)
    FAILED_LOGIN_ALERT_THRESHOLD = _as_int(os.getenv("FAILED_LOGIN_ALERT_THRESHOLD"), 3)
    BRUTE_FORCE_THRESHOLD = _as_int(os.getenv("BRUTE_FORCE_THRESHOLD"), 5)
    FAILED_LOGIN_WINDOW_MINUTES = _as_int(os.getenv("FAILED_LOGIN_WINDOW_MINUTES"), 10)
    AUTO_BLOCK_DURATION_MINUTES = _as_int(os.getenv("AUTO_BLOCK_DURATION_MINUTES"), 30)
    ABNORMAL_FREQ_REQUESTS = _as_int(os.getenv("ABNORMAL_FREQ_REQUESTS"), 15)
    ABNORMAL_FREQ_WINDOW_SECONDS = _as_int(os.getenv("ABNORMAL_FREQ_WINDOW_SECONDS"), 10)
    SUSPICIOUS_IP_WATCHLIST = set(
        _as_list(
            os.getenv(
                "SUSPICIOUS_IP_WATCHLIST",
                "198.51.100.45,203.0.113.99,185.220.101.1,45.155.205.233",
            )
        )
    )
    TRUST_PROXY_HEADERS = _as_bool(os.getenv("TRUST_PROXY_HEADERS"), default=False)
    SEED_SAMPLE_DATA = _as_bool(os.getenv("SEED_SAMPLE_DATA"), default=True)
    CORS_ORIGINS = _as_list(os.getenv("CORS_ORIGINS", "*"))

    # Events configured for automatic email alerting
    CRITICAL_EMAIL_EVENTS = {
        "FAILED_LOGIN_THRESHOLD",
        "BRUTE_FORCE_ATTACK",
        "UNAUTHORIZED_ACCESS",
        "SUSPICIOUS_IP",
        "ABNORMAL_FREQUENCY",
        "RATE_LIMIT_EXCEEDED",
        "API_ABUSE",
        "UNUSUAL_API_ACTIVITY",
    }

    @classmethod
    def smtp_is_configured(cls) -> bool:
        """Return True only when SMTP alerting is enabled and credentials exist."""
        return bool(
            cls.SMTP_ENABLED
            and cls.SMTP_HOST
            and cls.SMTP_PORT
            and cls.SMTP_EMAIL
            and cls.SMTP_APP_PASSWORD
            and cls.ADMIN_ALERT_EMAIL
        )

    @classmethod
    def safe_public_status(cls) -> dict:
        """Expose non-sensitive config status for the admin dashboard."""
        return {
            "app_title": cls.APP_TITLE,
            "admin_name": cls.ADMIN_NAME,
            "admin_email": cls.ADMIN_EMAIL,
            "db_engine": cls.DB_ENGINE,
            "mysql_database": cls.MYSQL_DATABASE,
            "jwt_expires_minutes": cls.JWT_EXPIRES_MINUTES,
            "smtp_enabled": cls.SMTP_ENABLED,
            "smtp_configured": cls.smtp_is_configured(),
            "smtp_host": cls.SMTP_HOST,
            "smtp_port": cls.SMTP_PORT,
            "smtp_sender_masked": _mask_email(cls.SMTP_EMAIL),
            "alert_recipient": cls.ADMIN_ALERT_EMAIL,
            "alert_cooldown_seconds": cls.ALERT_EMAIL_COOLDOWN_SECONDS,
            "rate_limit_requests": cls.RATE_LIMIT_REQUESTS,
            "rate_limit_window_seconds": cls.RATE_LIMIT_WINDOW_SECONDS,
            "failed_login_alert_threshold": cls.FAILED_LOGIN_ALERT_THRESHOLD,
            "brute_force_threshold": cls.BRUTE_FORCE_THRESHOLD,
            "failed_login_window_minutes": cls.FAILED_LOGIN_WINDOW_MINUTES,
            "auto_block_duration_minutes": cls.AUTO_BLOCK_DURATION_MINUTES,
            "abnormal_freq_requests": cls.ABNORMAL_FREQ_REQUESTS,
            "abnormal_freq_window_seconds": cls.ABNORMAL_FREQ_WINDOW_SECONDS,
            "watchlist_count": len(cls.SUSPICIOUS_IP_WATCHLIST),
        }


def _mask_email(email: str) -> str:
    if not email or "@" not in email:
        return "Not configured"
    local, domain = email.split("@", 1)
    if len(local) <= 3:
        return f"{local[0]}***@{domain}"
    return f"{local[:3]}***{local[-1]}@{domain}"
