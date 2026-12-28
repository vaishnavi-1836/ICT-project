"""Database layer supporting MySQL (primary via PyMySQL) and explicit SQLite preview mode.

Core tables required by the specification:
  1. users
  2. api_logs
  3. threat_alerts
  4. login_history
  5. blocked_ips
Helper table for secure JWT logout revocation:
  6. revoked_tokens
"""

from __future__ import annotations

import logging
import random
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Generator

import bcrypt
import pymysql
from pymysql.cursors import DictCursor

from config import Config

logger = logging.getLogger(__name__)

_sqlite_lock = threading.RLock()


def utc_now() -> datetime:
    """Return current naive UTC datetime compatible with MySQL DATETIME and SQLite."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc_str(dt: datetime | None = None) -> str:
    """Format a datetime as 'YYYY-MM-DD HH:MM:SS'."""
    target = dt or utc_now()
    return target.strftime("%Y-%m-%d %H:%M:%S")


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Safely verify a plaintext password against a stored bcrypt hash."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def is_sqlite() -> bool:
    return Config.DB_ENGINE == "sqlite"


def _adapt_sql(query: str) -> str:
    """Convert MySQL %s placeholders to SQLite ? placeholders when running in sqlite mode."""
    if is_sqlite():
        return query.replace("%s", "?")
    return query


def _serialize_row(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    if isinstance(row, sqlite3.Row):
        return dict(row)
    result = dict(row)
    for key, val in result.items():
        if isinstance(val, datetime):
            result[key] = val.strftime("%Y-%m-%d %H:%M:%S")
    return result


def _ensure_mysql_database() -> None:
    """Create the configured MySQL database if it does not yet exist."""
    conn = pymysql.connect(
        host=Config.MYSQL_HOST,
        port=Config.MYSQL_PORT,
        user=Config.MYSQL_USER,
        password=Config.MYSQL_PASSWORD,
        charset="utf8mb4",
        cursorclass=DictCursor,
        autocommit=True,
        connect_timeout=5,
    )
    try:
        with conn.cursor() as cur:
            db_name = Config.MYSQL_DATABASE.replace("`", "")
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{db_name}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
    finally:
        conn.close()


@contextmanager
def get_connection() -> Generator[Any, None, None]:
    """Yield an active database connection and ensure clean commit/rollback/close."""
    if is_sqlite():
        Config.SQLITE_PATH.parent.mkdir(parents=True, exist_ok=True)
        with _sqlite_lock:
            conn = sqlite3.connect(str(Config.SQLITE_PATH), timeout=15, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
    else:
        conn = pymysql.connect(
            host=Config.MYSQL_HOST,
            port=Config.MYSQL_PORT,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
            database=Config.MYSQL_DATABASE,
            charset="utf8mb4",
            cursorclass=DictCursor,
            autocommit=False,
            connect_timeout=5,
        )
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def fetch_one(query: str, params: tuple | list | None = None) -> dict[str, Any] | None:
    sql = _adapt_sql(query)
    args = tuple(params or ())
    with get_connection() as conn:
        if is_sqlite():
            cur = conn.execute(sql, args)
            return _serialize_row(cur.fetchone())
        with conn.cursor() as cur:
            cur.execute(sql, args)
            return _serialize_row(cur.fetchone())


def fetch_all(query: str, params: tuple | list | None = None) -> list[dict[str, Any]]:
    sql = _adapt_sql(query)
    args = tuple(params or ())
    with get_connection() as conn:
        if is_sqlite():
            cur = conn.execute(sql, args)
            return [_serialize_row(r) for r in cur.fetchall() if r is not None]
        with conn.cursor() as cur:
            cur.execute(sql, args)
            return [_serialize_row(r) for r in cur.fetchall() if r is not None]


def execute(
    query: str,
    params: tuple | list | None = None,
    return_lastrowid: bool = False,
) -> int:
    sql = _adapt_sql(query)
    args = tuple(params or ())
    with get_connection() as conn:
        if is_sqlite():
            cur = conn.execute(sql, args)
            return int(cur.lastrowid) if return_lastrowid else int(cur.rowcount)
        with conn.cursor() as cur:
            cur.execute(sql, args)
            return int(cur.lastrowid) if return_lastrowid else int(cur.rowcount)


def health_check() -> dict[str, Any]:
    """Check database connectivity and return safe diagnostics."""
    try:
        row = fetch_one("SELECT 1 AS ok")
        return {
            "connected": bool(row and row.get("ok") == 1),
            "engine": Config.DB_ENGINE,
            "database": str(Config.SQLITE_PATH.name) if is_sqlite() else Config.MYSQL_DATABASE,
        }
    except Exception as exc:
        return {
            "connected": False,
            "engine": Config.DB_ENGINE,
            "database": str(Config.SQLITE_PATH.name) if is_sqlite() else Config.MYSQL_DATABASE,
            "error": str(exc),
        }


MYSQL_DDL_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        full_name VARCHAR(120) NOT NULL,
        email VARCHAR(160) NOT NULL UNIQUE,
        username VARCHAR(80) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        role ENUM('admin', 'analyst', 'user') NOT NULL DEFAULT 'user',
        is_active TINYINT(1) NOT NULL DEFAULT 1,
        last_login_at DATETIME NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_users_role (role),
        INDEX idx_users_active (is_active)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS api_logs (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NULL,
        ip_address VARCHAR(45) NOT NULL,
        http_method VARCHAR(10) NOT NULL,
        endpoint VARCHAR(255) NOT NULL,
        status_code INT NOT NULL,
        response_time_ms FLOAT NOT NULL DEFAULT 0,
        user_agent VARCHAR(255) NULL,
        request_payload_summary VARCHAR(500) NULL,
        is_authenticated TINYINT(1) NOT NULL DEFAULT 0,
        threat_flag TINYINT(1) NOT NULL DEFAULT 0,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_api_logs_ip (ip_address),
        INDEX idx_api_logs_method (http_method),
        INDEX idx_api_logs_status (status_code),
        INDEX idx_api_logs_created (created_at),
        INDEX idx_api_logs_threat (threat_flag),
        CONSTRAINT fk_api_logs_user
            FOREIGN KEY (user_id) REFERENCES users(id)
            ON DELETE SET NULL ON UPDATE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS threat_alerts (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NULL,
        api_log_id BIGINT NULL,
        threat_type VARCHAR(64) NOT NULL,
        severity ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
        ip_address VARCHAR(45) NOT NULL,
        endpoint VARCHAR(255) NULL,
        request_details TEXT NOT NULL,
        action_taken VARCHAR(255) NOT NULL,
        email_sent TINYINT(1) NOT NULL DEFAULT 0,
        email_status ENUM('sent', 'skipped_duplicate', 'not_configured', 'failed', 'not_required') NOT NULL DEFAULT 'not_required',
        email_error VARCHAR(255) NULL,
        status ENUM('open', 'investigating', 'resolved') NOT NULL DEFAULT 'open',
        resolved_by INT NULL,
        resolved_at DATETIME NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_alerts_type (threat_type),
        INDEX idx_alerts_severity (severity),
        INDEX idx_alerts_ip (ip_address),
        INDEX idx_alerts_status (status),
        INDEX idx_alerts_created (created_at),
        CONSTRAINT fk_alerts_user
            FOREIGN KEY (user_id) REFERENCES users(id)
            ON DELETE SET NULL ON UPDATE CASCADE,
        CONSTRAINT fk_alerts_api_log
            FOREIGN KEY (api_log_id) REFERENCES api_logs(id)
            ON DELETE SET NULL ON UPDATE CASCADE,
        CONSTRAINT fk_alerts_resolved_by
            FOREIGN KEY (resolved_by) REFERENCES users(id)
            ON DELETE SET NULL ON UPDATE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS login_history (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NULL,
        identifier VARCHAR(160) NOT NULL,
        ip_address VARCHAR(45) NOT NULL,
        user_agent VARCHAR(255) NULL,
        status ENUM('success', 'failed', 'blocked') NOT NULL,
        failure_reason VARCHAR(255) NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_login_ip (ip_address),
        INDEX idx_login_status (status),
        INDEX idx_login_created (created_at),
        CONSTRAINT fk_login_user
            FOREIGN KEY (user_id) REFERENCES users(id)
            ON DELETE SET NULL ON UPDATE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS blocked_ips (
        id INT AUTO_INCREMENT PRIMARY KEY,
        ip_address VARCHAR(45) NOT NULL UNIQUE,
        reason VARCHAR(255) NOT NULL,
        threat_type VARCHAR(64) NOT NULL DEFAULT 'MANUAL_BLOCK',
        blocked_by INT NULL,
        is_active TINYINT(1) NOT NULL DEFAULT 1,
        expires_at DATETIME NULL,
        unblocked_at DATETIME NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_blocked_active (is_active),
        INDEX idx_blocked_expires (expires_at),
        CONSTRAINT fk_blocked_by_user
            FOREIGN KEY (blocked_by) REFERENCES users(id)
            ON DELETE SET NULL ON UPDATE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS revoked_tokens (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        jti VARCHAR(64) NOT NULL UNIQUE,
        user_id INT NULL,
        expires_at DATETIME NOT NULL,
        revoked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_revoked_expires (expires_at),
        CONSTRAINT fk_revoked_user
            FOREIGN KEY (user_id) REFERENCES users(id)
            ON DELETE SET NULL ON UPDATE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
]

SQLITE_DDL_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin', 'analyst', 'user')),
        is_active INTEGER NOT NULL DEFAULT 1,
        last_login_at TEXT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS api_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NULL,
        ip_address TEXT NOT NULL,
        http_method TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        response_time_ms REAL NOT NULL DEFAULT 0,
        user_agent TEXT NULL,
        request_payload_summary TEXT NULL,
        is_authenticated INTEGER NOT NULL DEFAULT 0,
        threat_flag INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS threat_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NULL,
        api_log_id INTEGER NULL,
        threat_type TEXT NOT NULL,
        severity TEXT NOT NULL DEFAULT 'medium' CHECK(severity IN ('low', 'medium', 'high', 'critical')),
        ip_address TEXT NOT NULL,
        endpoint TEXT NULL,
        request_details TEXT NOT NULL,
        action_taken TEXT NOT NULL,
        email_sent INTEGER NOT NULL DEFAULT 0,
        email_status TEXT NOT NULL DEFAULT 'not_required'
            CHECK(email_status IN ('sent', 'skipped_duplicate', 'not_configured', 'failed', 'not_required')),
        email_error TEXT NULL,
        status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'investigating', 'resolved')),
        resolved_by INTEGER NULL,
        resolved_at TEXT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
        FOREIGN KEY (api_log_id) REFERENCES api_logs(id) ON DELETE SET NULL,
        FOREIGN KEY (resolved_by) REFERENCES users(id) ON DELETE SET NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS login_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NULL,
        identifier TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        user_agent TEXT NULL,
        status TEXT NOT NULL CHECK(status IN ('success', 'failed', 'blocked')),
        failure_reason TEXT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS blocked_ips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT NOT NULL UNIQUE,
        reason TEXT NOT NULL,
        threat_type TEXT NOT NULL DEFAULT 'MANUAL_BLOCK',
        blocked_by INTEGER NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        expires_at TEXT NULL,
        unblocked_at TEXT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (blocked_by) REFERENCES users(id) ON DELETE SET NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS revoked_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        jti TEXT NOT NULL UNIQUE,
        user_id INTEGER NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_api_logs_ip ON api_logs(ip_address)",
    "CREATE INDEX IF NOT EXISTS idx_api_logs_created ON api_logs(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_created ON threat_alerts(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON threat_alerts(severity)",
    "CREATE INDEX IF NOT EXISTS idx_login_created ON login_history(created_at)",
]


def init_db() -> None:
    """Create database schema and seed initial admin account + optional sample telemetry."""
    if not is_sqlite():
        _ensure_mysql_database()

    with get_connection() as conn:
        statements = SQLITE_DDL_STATEMENTS if is_sqlite() else MYSQL_DDL_STATEMENTS
        if is_sqlite():
            for stmt in statements:
                conn.execute(stmt)
        else:
            with conn.cursor() as cur:
                for stmt in statements:
                    cur.execute(stmt)

    _seed_admin_user()
    if Config.SEED_SAMPLE_DATA:
        _seed_sample_data_if_empty()


def _seed_admin_user() -> None:
    existing = fetch_one("SELECT id FROM users WHERE email = %s", (Config.ADMIN_EMAIL.lower(),))
    if existing:
        return

    admin_password = Config.ADMIN_INITIAL_PASSWORD or "ChangeMe@Admin2026!"
    now = utc_str()
    execute(
        """
        INSERT INTO users (full_name, email, username, password_hash, role, is_active, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            Config.ADMIN_NAME,
            Config.ADMIN_EMAIL.lower(),
            Config.ADMIN_USERNAME.lower(),
            hash_password(admin_password),
            "admin",
            1,
            now,
            now,
        ),
    )
    logger.info("Seeded default admin account for %s (%s)", Config.ADMIN_NAME, Config.ADMIN_EMAIL)


def _seed_sample_data_if_empty() -> None:
    """Populate realistic starter telemetry once so the dashboard is immediately rich."""
    log_count = fetch_one("SELECT COUNT(*) AS cnt FROM api_logs")
    if log_count and int(log_count["cnt"]) > 0:
        return

    now = utc_now()
    admin = fetch_one("SELECT id FROM users WHERE email = %s", (Config.ADMIN_EMAIL.lower(),))
    admin_id = admin["id"] if admin else None

    # Create two non-admin demo accounts for realistic RBAC & testing
    demo_users = [
        ("Arjun Mehta", "arjun.mehta@example.com", "arjun_analyst", "Analyst@2026!", "analyst"),
        ("Priya Sharma", "priya.sharma@example.com", "priya_user", "UserPass@2026!", "user"),
        ("Rohan Verma", "rohan.verma@example.com", "rohan_dev", "DevUser@2026!", "user"),
    ]
    user_ids: list[int | None] = [admin_id]
    for full_name, email, username, pwd, role in demo_users:
        exists = fetch_one("SELECT id FROM users WHERE email = %s", (email,))
        if exists:
            user_ids.append(exists["id"])
        else:
            created = utc_str(now - timedelta(days=random.randint(3, 14)))
            uid = execute(
                """
                INSERT INTO users (full_name, email, username, password_hash, role, is_active, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, 1, %s, %s)
                """,
                (full_name, email, username, hash_password(pwd), role, created, created),
                return_lastrowid=True,
            )
            user_ids.append(uid)

    rng = random.Random(42)
    benign_ips = ["10.0.14.22", "192.168.1.18", "172.16.4.105", "10.0.14.54"]
    suspicious_ips = ["198.51.100.45", "203.0.113.99", "185.220.101.1", "45.155.205.233"]
    endpoints = [
        ("GET", "/api/protected/items", 200),
        ("POST", "/api/protected/items", 201),
        ("PUT", "/api/protected/items/101", 200),
        ("DELETE", "/api/protected/items/105", 200),
        ("GET", "/api/dashboard/overview", 200),
        ("GET", "/api/logs", 200),
        ("GET", "/api/alerts", 200),
        ("GET", "/api/auth/me", 200),
        ("GET", "/api/users", 403),
        ("GET", "/api/protected/items", 401),
        ("POST", "/api/auth/login", 401),
        ("GET", "/api/protected/items?q=' OR 1=1--", 400),
    ]
    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
        "PostmanRuntime/7.43.0",
        "curl/8.9.1",
        "python-requests/2.34.2",
        "ScannerBot/2.4",
    ]

    log_ids: list[int] = []
    for i in range(68):
        hours_ago = rng.uniform(0.2, 23.5)
        ts = utc_str(now - timedelta(hours=hours_ago))
        is_bad = i % 5 == 0
        if is_bad:
            method, endpoint, status = rng.choice(endpoints[8:])
            ip = rng.choice(suspicious_ips)
            uid = None if status == 401 else rng.choice(user_ids[2:])
            auth_flag = 0 if status == 401 else 1
            threat_flag = 1
            ua = rng.choice(["curl/8.9.1", "python-requests/2.34.2", "ScannerBot/2.4"])
            payload = "Suspicious payload or unauthorized probe"
        else:
            method, endpoint, status = rng.choice(endpoints[:8])
            ip = rng.choice(benign_ips)
            uid = rng.choice(user_ids)
            auth_flag = 1
            threat_flag = 0
            ua = rng.choice(user_agents[:2])
            payload = "Validated JSON request"

        lid = execute(
            """
            INSERT INTO api_logs
                (user_id, ip_address, http_method, endpoint, status_code, response_time_ms,
                 user_agent, request_payload_summary, is_authenticated, threat_flag, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                uid,
                ip,
                method,
                endpoint,
                status,
                round(rng.uniform(14.5, 248.0), 2),
                ua,
                payload,
                auth_flag,
                threat_flag,
                ts,
            ),
            return_lastrowid=True,
        )
        if is_bad:
            log_ids.append(lid)

    # Seed realistic threat alerts
    sample_alerts = [
        (
            "BRUTE_FORCE_ATTACK",
            "critical",
            "185.220.101.1",
            "/api/auth/login",
            "7 consecutive failed login attempts targeting account 'vaishnavi' within 2 minutes.",
            "IP auto-blocked for 30 minutes & critical alert queued for Admin Gmail.",
            "not_configured",
            "open",
            0.6,
        ),
        (
            "API_ABUSE",
            "critical",
            "45.155.205.233",
            "/api/protected/items?q=' OR 1=1--",
            "SQL injection pattern detected in query parameter 'q' during GET request.",
            "Request rejected with HTTP 400; payload sanitized and alert logged.",
            "not_configured",
            "open",
            1.8,
        ),
        (
            "RATE_LIMIT_EXCEEDED",
            "high",
            "203.0.113.99",
            "/api/protected/items",
            "Client sent 42 requests in 60 seconds (configured limit: 30 req/min).",
            "HTTP 429 Too Many Requests returned; IP temporarily throttled.",
            "not_configured",
            "investigating",
            3.4,
        ),
        (
            "UNAUTHORIZED_ACCESS",
            "high",
            "198.51.100.45",
            "/api/users",
            "Missing or invalid Bearer JWT token on admin-restricted endpoint.",
            "Request denied with HTTP 401; event recorded in audit log.",
            "skipped_duplicate",
            "open",
            5.2,
        ),
        (
            "SUSPICIOUS_IP",
            "high",
            "198.51.100.45",
            "/api/logs",
            "Source IP matched threat intelligence watchlist and probed 4 sensitive routes.",
            "Elevated monitoring applied; flagged for admin review.",
            "not_configured",
            "investigating",
            7.5,
        ),
        (
            "ABNORMAL_FREQUENCY",
            "medium",
            "203.0.113.99",
            "/api/protected/items",
            "Burst traffic spike: 18 requests received in 10-second sliding window.",
            "Traffic burst flagged for anomaly tracking.",
            "not_configured",
            "resolved",
            11.0,
        ),
        (
            "FAILED_LOGIN_THRESHOLD",
            "medium",
            "198.51.100.45",
            "/api/auth/login",
            "3 failed authentication attempts recorded for user 'arjun_analyst'.",
            "Warning alert issued; account remains active pending review.",
            "not_configured",
            "resolved",
            15.5,
        ),
    ]
    for idx, (ttype, sev, ip, ep, details, action, em_stat, st, hrs) in enumerate(sample_alerts):
        created = utc_str(now - timedelta(hours=hrs))
        resolved_by = admin_id if st == "resolved" else None
        resolved_at = utc_str(now - timedelta(hours=max(0.1, hrs - 0.8))) if st == "resolved" else None
        lid = log_ids[idx % len(log_ids)] if log_ids else None
        execute(
            """
            INSERT INTO threat_alerts
                (user_id, api_log_id, threat_type, severity, ip_address, endpoint,
                 request_details, action_taken, email_sent, email_status, email_error,
                 status, resolved_by, resolved_at, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                None,
                lid,
                ttype,
                sev,
                ip,
                ep,
                details,
                action,
                0,
                em_stat,
                "Configure SMTP_APP_PASSWORD in .env to enable live Gmail alerts"
                if em_stat == "not_configured"
                else None,
                st,
                resolved_by,
                resolved_at,
                created,
            ),
        )

    # Seed login history
    login_events = [
        (admin_id, Config.ADMIN_EMAIL, "127.0.0.1", "Mozilla/5.0 Chrome/131.0", "success", None, 0.3),
        (user_ids[1], "arjun_analyst", "10.0.14.22", "Mozilla/5.0 Chrome/131.0", "success", None, 1.4),
        (None, Config.ADMIN_EMAIL, "185.220.101.1", "python-requests/2.34.2", "blocked", "IP blocked due to brute-force detection", 0.5),
        (None, Config.ADMIN_EMAIL, "185.220.101.1", "python-requests/2.34.2", "failed", "Invalid password", 0.6),
        (None, Config.ADMIN_EMAIL, "185.220.101.1", "python-requests/2.34.2", "failed", "Invalid password", 0.62),
        (None, "arjun_analyst", "198.51.100.45", "curl/8.9.1", "failed", "Invalid password", 4.1),
        (user_ids[2], "priya_user", "192.168.1.18", "PostmanRuntime/7.43.0", "success", None, 6.8),
        (None, "unknown_admin", "203.0.113.99", "ScannerBot/2.4", "failed", "Account not found", 9.2),
    ]
    for uid, ident, ip, ua, st, reason, hrs in login_events:
        execute(
            """
            INSERT INTO login_history
                (user_id, identifier, ip_address, user_agent, status, failure_reason, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (uid, ident, ip, ua, st, reason, utc_str(now - timedelta(hours=hrs))),
        )

    # Seed blocked IPs
    blocked_rows = [
        (
            "185.220.101.1",
            "Auto-blocked after 7 failed login attempts (brute-force attack).",
            "BRUTE_FORCE_ATTACK",
            admin_id,
            1,
            utc_str(now + timedelta(minutes=25)),
            None,
            utc_str(now - timedelta(minutes=35)),
        ),
        (
            "45.155.205.233",
            "Blocked for repeated SQL injection probing attempts.",
            "API_ABUSE",
            admin_id,
            1,
            utc_str(now + timedelta(hours=6)),
            None,
            utc_str(now - timedelta(hours=2)),
        ),
        (
            "192.0.2.77",
            "Temporary rate-limit cooldown expired.",
            "RATE_LIMIT_EXCEEDED",
            admin_id,
            0,
            utc_str(now - timedelta(hours=4)),
            utc_str(now - timedelta(hours=4)),
            utc_str(now - timedelta(hours=5)),
        ),
    ]
    for row in blocked_rows:
        execute(
            """
            INSERT INTO blocked_ips
                (ip_address, reason, threat_type, blocked_by, is_active, expires_at, unblocked_at, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            row,
        )
