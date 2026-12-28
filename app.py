"""Main Flask application for Secure API Access Monitoring & Threat Detection."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import re
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable

import jwt
from flask import (
    Flask,
    Response,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_cors import CORS
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from config import Config
from database import (
    execute,
    fetch_all,
    fetch_one,
    hash_password,
    health_check,
    init_db,
    is_sqlite,
    utc_now,
    utc_str,
    verify_password,
)
from email_alert import email_service
from threat_detection import threat_engine

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Thread-safe in-memory CRUD fixture for /api/protected/items testing
# ---------------------------------------------------------------------------
_items_lock = threading.Lock()
_items_next_id = 104
_protected_items: dict[int, dict[str, Any]] = {
    101: {
        "id": 101,
        "name": "Payment Gateway API",
        "category": "Financial",
        "sensitivity": "critical",
        "status": "active",
        "owner": "Vaishnavi",
        "updated_at": utc_str(),
    },
    102: {
        "id": 102,
        "name": "Customer Identity Service",
        "category": "Authentication",
        "sensitivity": "high",
        "status": "active",
        "owner": "Arjun Mehta",
        "updated_at": utc_str(),
    },
    103: {
        "id": 103,
        "name": "Audit Telemetry Feed",
        "category": "Observability",
        "sensitivity": "medium",
        "status": "active",
        "owner": "Priya Sharma",
        "updated_at": utc_str(),
    },
}

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,40}$")
SENSITIVE_KEYS = {
    "password",
    "confirm_password",
    "current_password",
    "new_password",
    "token",
    "access_token",
    "authorization",
    "smtp_app_password",
    "secret",
    "api_key",
}


# ---------------------------------------------------------------------------
# Security & Helper Functions
# ---------------------------------------------------------------------------
def get_client_ip() -> str:
    """Resolve client IP address safely (optionally trusting X-Forwarded-For)."""
    if Config.TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("X-Forwarded-For", "").strip()
        if forwarded:
            candidate = forwarded.split(",")[0].strip()
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    remote = request.remote_addr or "127.0.0.1"
    try:
        ipaddress.ip_address(remote)
        return remote
    except ValueError:
        return "127.0.0.1"


def validate_ip_address(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except (ValueError, AttributeError):
        return None


def redact_sensitive(data: Any) -> Any:
    """Recursively mask sensitive fields before storing request summaries."""
    if isinstance(data, dict):
        return {
            k: ("***REDACTED***" if str(k).lower() in SENSITIVE_KEYS else redact_sensitive(v))
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [redact_sensitive(v) for v in data[:20]]
    if isinstance(data, str) and len(data) > 160:
        return data[:160] + "..."
    return data


def summarize_request_payload() -> str:
    """Produce a safe, truncated summary of request parameters or JSON body."""
    parts: list[str] = []
    if request.args:
        safe_args = redact_sensitive(dict(request.args))
        parts.append(f"query={json.dumps(safe_args)}")
    if request.method in {"POST", "PUT", "PATCH"}:
        body = request.get_json(silent=True)
        if body is not None:
            safe_body = redact_sensitive(body)
            parts.append(f"body={json.dumps(safe_body)}")
    summary = " | ".join(parts)
    return summary[:490]


def raw_payload_for_scan() -> str:
    """Collect request path, query string, and JSON payload text for attack signatures."""
    chunks = [request.full_path or request.path]
    if request.method in {"POST", "PUT", "PATCH"}:
        try:
            body_text = request.get_data(cache=True, as_text=True) or ""
            # Avoid false positives on passwords containing punctuation during login
            if request.path.startswith("/api/auth/"):
                parsed = request.get_json(silent=True)
                if isinstance(parsed, dict):
                    filtered = {k: v for k, v in parsed.items() if k.lower() not in SENSITIVE_KEYS}
                    chunks.append(json.dumps(filtered))
            else:
                chunks.append(body_text[:2000])
        except Exception:
            pass
    return " ".join(chunks)


def sanitize_text(value: Any, max_len: int = 160) -> str:
    text = str(value or "").strip()
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)[:max_len]


def is_valid_password(password: str) -> tuple[bool, str]:
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Za-z]", password):
        return False, "Password must contain at least one letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one number."
    return True, ""


def serialize_user(row: dict[str, Any]) -> dict[str, Any]:
    """Return user record without exposing password_hash."""
    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "username": row["username"],
        "role": row["role"],
        "is_active": bool(row.get("is_active", 1)),
        "last_login_at": row.get("last_login_at"),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


def create_access_token(user: dict[str, Any]) -> tuple[str, str, int]:
    """Generate a signed JWT with unique jti and automatic expiration."""
    now = datetime.now(timezone.utc)
    expires_delta = timedelta(minutes=Config.JWT_EXPIRES_MINUTES)
    exp = now + expires_delta
    jti = uuid.uuid4().hex
    payload = {
        "sub": str(user["id"]),
        "email": user["email"],
        "username": user["username"],
        "full_name": user["full_name"],
        "role": user["role"],
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, Config.JWT_SECRET_KEY, algorithm=Config.JWT_ALGORITHM)
    return token, jti, int(expires_delta.total_seconds())


def extract_bearer_token() -> str | None:
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        return token or None
    return None


def decode_and_validate_token(token: str) -> tuple[dict[str, Any] | None, str | None]:
    """Verify JWT signature, expiry, revocation status, and active user status."""
    try:
        payload = jwt.decode(
            token,
            Config.JWT_SECRET_KEY,
            algorithms=[Config.JWT_ALGORITHM],
            options={"require": ["sub", "jti", "exp"]},
        )
    except jwt.ExpiredSignatureError:
        return None, "JWT token has expired. Please log in again."
    except jwt.InvalidTokenError:
        return None, "Invalid JWT token."

    revoked = fetch_one("SELECT id FROM revoked_tokens WHERE jti = %s", (payload["jti"],))
    if revoked:
        return None, "JWT token has been revoked (logged out)."

    user = fetch_one("SELECT * FROM users WHERE id = %s", (int(payload["sub"]),))
    if not user or not user.get("is_active"):
        return None, "User account is inactive or no longer exists."

    return {"payload": payload, "user": user}, None


def _is_dashboard_poll() -> bool:
    """Allow authenticated admin dashboard live auto-refresh polls to avoid log/rate noise."""
    return (
        request.headers.get("X-Dashboard-Poll") == "1"
        and request.method == "GET"
        and request.path in {
            "/api/dashboard/overview",
            "/api/logs",
            "/api/alerts",
            "/api/blocked-ips",
            "/api/login-history",
            "/api/admin/email-status",
        }
    )


def _should_skip_monitoring(path: str) -> bool:
    return (
        not path.startswith("/api/")
        or path == "/api/health"
    )


def record_api_log(
    *,
    ip_address: str,
    http_method: str,
    endpoint: str,
    status_code: int,
    response_time_ms: float,
    user_id: int | None = None,
    is_authenticated: bool = False,
    threat_flag: bool = False,
    summary: str = "",
) -> int | None:
    try:
        ua = sanitize_text(request.headers.get("User-Agent", ""), 250)
        return execute(
            """
            INSERT INTO api_logs
                (user_id, ip_address, http_method, endpoint, status_code, response_time_ms,
                 user_agent, request_payload_summary, is_authenticated, threat_flag, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                user_id,
                ip_address,
                http_method[:10],
                endpoint[:255],
                int(status_code),
                round(float(response_time_ms), 2),
                ua,
                summary[:500],
                1 if is_authenticated else 0,
                1 if threat_flag else 0,
                utc_str(),
            ),
            return_lastrowid=True,
        )
    except Exception as exc:
        logger.error("Failed to insert api_logs record: %s", exc)
        return None


def record_login_history(
    *,
    identifier: str,
    ip_address: str,
    status: str,
    user_id: int | None = None,
    failure_reason: str | None = None,
) -> None:
    try:
        ua = sanitize_text(request.headers.get("User-Agent", ""), 250)
        execute(
            """
            INSERT INTO login_history
                (user_id, identifier, ip_address, user_agent, status, failure_reason, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (user_id, sanitize_text(identifier, 150), ip_address, ua, status, failure_reason, utc_str()),
        )
    except Exception as exc:
        logger.error("Failed to record login history: %s", exc)


# ---------------------------------------------------------------------------
# Auth & RBAC Decorators
# ---------------------------------------------------------------------------
def jwt_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        token = extract_bearer_token()
        if not token:
            g.threat_flag = True
            threat_engine.record_unauthorized_access(
                get_client_ip(),
                request.path,
                "Missing Authorization Bearer JWT token.",
            )
            return jsonify({"error": "Authentication required. Provide a Bearer JWT token."}), 401

        auth_info, err = decode_and_validate_token(token)
        if err or not auth_info:
            g.threat_flag = True
            threat_engine.record_unauthorized_access(
                get_client_ip(),
                request.path,
                err or "Invalid JWT token.",
            )
            return jsonify({"error": err or "Invalid token."}), 401

        g.current_user = auth_info["user"]
        g.jwt_payload = auth_info["payload"]
        g.is_authenticated = True
        return fn(*args, **kwargs)

    return wrapper


def roles_required(*allowed_roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        @jwt_required
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = g.current_user
            if user["role"] not in allowed_roles:
                g.threat_flag = True
                threat_engine.record_unauthorized_access(
                    get_client_ip(),
                    request.path,
                    f"Role '{user['role']}' denied access (requires: {', '.join(allowed_roles)}).",
                    user_id=user["id"],
                )
                return jsonify(
                    {
                        "error": f"Forbidden: requires role {' or '.join(allowed_roles)}.",
                    }
                ), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


# ---------------------------------------------------------------------------
# Application Factory
# ---------------------------------------------------------------------------
def create_app() -> Flask:
    application = Flask(__name__)
    application.config["SECRET_KEY"] = Config.SECRET_KEY
    application.config["JSON_SORT_KEYS"] = False
    CORS(application, resources={r"/api/*": {"origins": Config.CORS_ORIGINS}})
    Config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # Ensure database & tables exist at startup
    init_db()

    # -----------------------------------------------------------------------
    # Middleware: Security Monitoring, IP Blocking, Rate Limiting, Abuse Scan
    # -----------------------------------------------------------------------
    @application.before_request
    def before_request_security() -> Any:
        g.start_time = time.perf_counter()
        g.client_ip = get_client_ip()
        g.current_user = None
        g.jwt_payload = None
        g.is_authenticated = False
        g.threat_flag = False
        g.skip_api_log = _should_skip_monitoring(request.path) or _is_dashboard_poll()
        g.rate_info = None

        if request.method == "OPTIONS" or _should_skip_monitoring(request.path):
            return None

        # 1. Check active IP block list (skip unblock endpoint for authenticated admin)
        if not (request.path.startswith("/api/blocked-ips") and request.method in {"GET", "DELETE"}):
            block = threat_engine.is_ip_blocked(g.client_ip)
            if block:
                g.threat_flag = True
                if request.path == "/api/auth/login" and request.method == "POST":
                    payload = request.get_json(silent=True) or {}
                    ident = sanitize_text(payload.get("email") or payload.get("username") or "unknown", 150)
                    record_login_history(
                        identifier=ident,
                        ip_address=g.client_ip,
                        status="blocked",
                        failure_reason=f"IP blocked: {block['reason']}",
                    )
                return jsonify(
                    {
                        "error": "Access denied: your IP address is temporarily blocked due to suspicious activity.",
                        "ip_address": g.client_ip,
                        "threat_type": block["threat_type"],
                        "reason": block["reason"],
                        "expires_at": block["expires_at"],
                    }
                ), 403

        # 2. Skip noisy background polling from rate limiter & watchlist spam
        if _is_dashboard_poll():
            return None

        # 3. Sliding-window rate limiting & abnormal frequency detection
        # Exempt admin-only management routes from blocking the admin console itself if authenticated as admin
        is_exempt_route = request.path in {"/api/auth/logout", "/api/auth/me"}
        if not is_exempt_route:
            rate_info = threat_engine.check_rate_limit(g.client_ip, request.path)
            g.rate_info = rate_info
            if rate_info["abnormal_frequency"]:
                g.threat_flag = True
            if not rate_info["allowed"]:
                g.threat_flag = True
                resp = jsonify(
                    {
                        "error": "Too Many Requests: API rate limit exceeded.",
                        "limit": rate_info["limit"],
                        "window_seconds": rate_info["window_seconds"],
                        "auto_blocked": rate_info["auto_blocked"],
                    }
                )
                resp.status_code = 429
                resp.headers["Retry-After"] = str(rate_info["window_seconds"])
                return resp

        # 4. Payload & query-string abuse detection (SQLi, XSS, path traversal, CMDi)
        if not request.path.startswith("/api/alerts/simulate"):
            abuse_label = threat_engine.inspect_payload_abuse(
                raw_payload_for_scan(),
                g.client_ip,
                request.path,
            )
            if abuse_label:
                g.threat_flag = True
                return jsonify(
                    {
                        "error": "Malicious input detected and blocked by API Threat Protection.",
                        "threat_type": "API_ABUSE",
                        "signature": abuse_label,
                    }
                ), 400

        return None

    @application.after_request
    def after_request_monitor(response: Response) -> Response:
        # Security response headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"

        rate_info = getattr(g, "rate_info", None)
        if rate_info:
            response.headers["X-RateLimit-Limit"] = str(rate_info["limit"])
            response.headers["X-RateLimit-Remaining"] = str(rate_info["remaining"])
            response.headers["X-RateLimit-Window"] = f"{rate_info['window_seconds']}s"

        if (
            request.method != "OPTIONS"
            and request.path.startswith("/api/")
            and not getattr(g, "skip_api_log", True)
        ):
            elapsed_ms = (time.perf_counter() - getattr(g, "start_time", time.perf_counter())) * 1000
            user = getattr(g, "current_user", None)
            threat_flag = bool(getattr(g, "threat_flag", False) or response.status_code in {401, 403, 429})
            endpoint = request.path
            if request.query_string:
                qs = request.query_string.decode("utf-8", errors="ignore")[:80]
                endpoint = f"{endpoint}?{qs}"

            log_id = record_api_log(
                ip_address=getattr(g, "client_ip", "127.0.0.1"),
                http_method=request.method,
                endpoint=endpoint,
                status_code=response.status_code,
                response_time_ms=elapsed_ms,
                user_id=user["id"] if user else None,
                is_authenticated=bool(getattr(g, "is_authenticated", False)),
                threat_flag=threat_flag,
                summary=summarize_request_payload(),
            )

            # Check suspicious IP watchlist once request is logged
            ip = getattr(g, "client_ip", "127.0.0.1")
            if ip in Config.SUSPICIOUS_IP_WATCHLIST and not request.path.startswith("/api/alerts/simulate"):
                threat_engine.inspect_suspicious_ip(ip, endpoint, api_log_id=log_id)

        return response

    # -----------------------------------------------------------------------
    # Global Error Handlers
    # -----------------------------------------------------------------------
    @application.errorhandler(400)
    def err_400(exc: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Bad request."}), 400
        return exc

    @application.errorhandler(404)
    def err_404(exc: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"error": "API endpoint not found."}), 404
        return render_template("login.html", app_title=Config.APP_TITLE), 404

    @application.errorhandler(405)
    def err_405(exc: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"error": "HTTP method not allowed for this endpoint."}), 405
        return exc

    @application.errorhandler(500)
    def err_500(exc: Any) -> Any:
        logger.exception("Unhandled server error: %s", exc)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return jsonify({"error": "Internal server error."}), 500

    # -----------------------------------------------------------------------
    # Web Pages
    # -----------------------------------------------------------------------
    @application.route("/")
    def index_page() -> Any:
        return redirect(url_for("login_page"))

    @application.route("/login")
    def login_page() -> Any:
        return render_template(
            "login.html",
            app_title=Config.APP_TITLE,
            admin_email=Config.ADMIN_EMAIL,
        )

    @application.route("/dashboard")
    def dashboard_page() -> Any:
        return render_template(
            "dashboard.html",
            app_title=Config.APP_TITLE,
            admin_name=Config.ADMIN_NAME,
            admin_email=Config.ADMIN_EMAIL,
        )

    # -----------------------------------------------------------------------
    # User Notes app (every request here is monitored like any other API)
    # -----------------------------------------------------------------------
    from database import execute as db_run, fetch_all as db_all, is_sqlite

    id_column = "INTEGER PRIMARY KEY AUTOINCREMENT" if is_sqlite() else "INT AUTO_INCREMENT PRIMARY KEY"
    db_run(f"CREATE TABLE IF NOT EXISTS user_notes (id {id_column}, user_id INT NOT NULL, body VARCHAR(500) NOT NULL)")

    @application.route("/notes")
    def notes_page() -> Any:
        return render_template("notes.html")

    @application.route("/api/notes", methods=["GET", "POST"])
    @jwt_required
    def api_notes() -> Any:
        uid = g.current_user["id"]
        if request.method == "POST":
            text = sanitize_text((request.get_json(silent=True) or {}).get("body"), 500)
            if not text:
                return jsonify({"error": "Note is empty."}), 400
            db_run("INSERT INTO user_notes (user_id, body) VALUES (%s, %s)", (uid, text))
            return jsonify({"message": "Saved"}), 201
        rows = db_all("SELECT id, body FROM user_notes WHERE user_id = %s ORDER BY id DESC", (uid,))
        return jsonify({"notes": rows}), 200

    @application.route("/api/notes/<int:note_id>", methods=["PUT", "DELETE"])
    @jwt_required
    def api_note(note_id: int) -> Any:
        uid = g.current_user["id"]
        if request.method == "DELETE":
            count = db_run("DELETE FROM user_notes WHERE id = %s AND user_id = %s", (note_id, uid))
            return (jsonify({"message": "Deleted"}), 200) if count else (jsonify({"error": "Note not found."}), 404)
        text = sanitize_text((request.get_json(silent=True) or {}).get("body"), 500)
        if not text:
            return jsonify({"error": "Note is empty."}), 400
        db_run("UPDATE user_notes SET body = %s WHERE id = %s AND user_id = %s", (text, note_id, uid))
        return jsonify({"message": "Updated"}), 200

    # -----------------------------------------------------------------------
    # Health Check
    # -----------------------------------------------------------------------
    @application.route("/api/health", methods=["GET"])
    def api_health() -> Any:
        db_status = health_check()
        return jsonify(
            {
                "status": "healthy" if db_status["connected"] else "degraded",
                "service": Config.APP_TITLE,
                "timestamp": f"{utc_str()} UTC",
                "database": db_status,
                "smtp_configured": Config.smtp_is_configured(),
            }
        ), (200 if db_status["connected"] else 503)

    # -----------------------------------------------------------------------
    # Authentication APIs (JWT + Bcrypt + Login History + Brute Force Check)
    # -----------------------------------------------------------------------
    @application.route("/api/auth/register", methods=["POST"])
    def api_register() -> Any:
        data = request.get_json(silent=True) or {}
        full_name = sanitize_text(data.get("full_name"), 120)
        email = sanitize_text(data.get("email"), 160).lower()
        username = sanitize_text(data.get("username"), 80).lower()
        password = str(data.get("password") or "")

        if len(full_name) < 2:
            return jsonify({"error": "Full name must be at least 2 characters."}), 400
        if not EMAIL_RE.match(email):
            return jsonify({"error": "Please provide a valid email address."}), 400
        if not USERNAME_RE.match(username):
            return jsonify({"error": "Username must be 3-40 chars (letters, numbers, ., _, -)."}), 400

        pwd_ok, pwd_err = is_valid_password(password)
        if not pwd_ok:
            return jsonify({"error": pwd_err}), 400

        existing = fetch_one(
            "SELECT id, email, username FROM users WHERE email = %s OR username = %s",
            (email, username),
        )
        if existing:
            return jsonify({"error": "An account with this email or username already exists."}), 409

        now = utc_str()
        user_id = execute(
            """
            INSERT INTO users
                (full_name, email, username, password_hash, role, is_active, created_at, updated_at)
            VALUES (%s, %s, %s, %s, 'user', 1, %s, %s)
            """,
            (full_name, email, username, hash_password(password), now, now),
            return_lastrowid=True,
        )
        user = fetch_one("SELECT * FROM users WHERE id = %s", (user_id,))
        token, _, expires_in = create_access_token(user)  # type: ignore[arg-type]

        return jsonify(
            {
                "message": "Account registered successfully.",
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "user": serialize_user(user),  # type: ignore[arg-type]
            }
        ), 201

    @application.route("/api/auth/login", methods=["POST"])
    def api_login() -> Any:
        data = request.get_json(silent=True) or {}
        identifier = sanitize_text(data.get("identifier") or data.get("email") or data.get("username"), 160).lower()
        password = str(data.get("password") or "")
        ip = g.client_ip

        if not identifier or not password:
            return jsonify({"error": "Email/username and password are required."}), 400

        user = fetch_one(
            "SELECT * FROM users WHERE email = %s OR username = %s",
            (identifier, identifier),
        )

        if not user or not verify_password(password, user["password_hash"]):
            g.threat_flag = True
            reason = "Account not found" if not user else "Invalid password"
            record_login_history(
                identifier=identifier,
                ip_address=ip,
                status="failed",
                user_id=user["id"] if user else None,
                failure_reason=reason,
            )
            analysis = threat_engine.analyze_failed_login(ip, identifier, request.path)
            return jsonify(
                {
                    "error": "Invalid credentials.",
                    "failed_attempts": analysis["attempts"],
                    "threat_detected": analysis["threat"],
                    "ip_blocked": analysis["blocked"],
                }
            ), 401

        if not user.get("is_active"):
            g.threat_flag = True
            record_login_history(
                identifier=identifier,
                ip_address=ip,
                status="blocked",
                user_id=user["id"],
                failure_reason="Account disabled by administrator",
            )
            return jsonify({"error": "This account has been deactivated by an administrator."}), 403

        now = utc_str()
        execute("UPDATE users SET last_login_at = %s, updated_at = %s WHERE id = %s", (now, now, user["id"]))
        record_login_history(identifier=identifier, ip_address=ip, status="success", user_id=user["id"])

        g.current_user = user
        g.is_authenticated = True
        token, _, expires_in = create_access_token(user)
        refreshed = fetch_one("SELECT * FROM users WHERE id = %s", (user["id"],)) or user

        return jsonify(
            {
                "message": "Login successful.",
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "user": serialize_user(refreshed),
            }
        ), 200

    @application.route("/api/auth/logout", methods=["POST"])
    @jwt_required
    def api_logout() -> Any:
        payload = g.jwt_payload
        exp_ts = payload.get("exp")
        expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc).replace(tzinfo=None)
        existing = fetch_one("SELECT id FROM revoked_tokens WHERE jti = %s", (payload["jti"],))
        if not existing:
            execute(
                """
                INSERT INTO revoked_tokens (jti, user_id, expires_at, revoked_at)
                VALUES (%s, %s, %s, %s)
                """,
                (payload["jti"], g.current_user["id"], utc_str(expires_at), utc_str()),
            )
        return jsonify({"message": "Logged out securely. Token has been revoked."}), 200

    @application.route("/api/auth/me", methods=["GET"])
    @jwt_required
    def api_me() -> Any:
        return jsonify(
            {
                "user": serialize_user(g.current_user),
                "token_expires_at": g.jwt_payload.get("exp"),
            }
        ), 200

    # -----------------------------------------------------------------------
    # Protected Monitored CRUD Resource (GET, POST, PUT, DELETE testing)
    # -----------------------------------------------------------------------
    @application.route("/api/protected/items", methods=["GET"])
    @jwt_required
    def list_protected_items() -> Any:
        with _items_lock:
            items = list(_protected_items.values())
        return jsonify({"items": items, "count": len(items)}), 200

    @application.route("/api/protected/items/<int:item_id>", methods=["GET"])
    @jwt_required
    def get_protected_item(item_id: int) -> Any:
        with _items_lock:
            item = _protected_items.get(item_id)
        if not item:
            return jsonify({"error": f"Item {item_id} not found."}), 404
        return jsonify({"item": item}), 200

    @application.route("/api/protected/items", methods=["POST"])
    @jwt_required
    def create_protected_item() -> Any:
        global _items_next_id
        data = request.get_json(silent=True) or {}
        name = sanitize_text(data.get("name"), 120)
        category = sanitize_text(data.get("category") or "General", 60)
        sensitivity = sanitize_text(data.get("sensitivity") or "medium", 20).lower()
        if not name:
            return jsonify({"error": "Field 'name' is required."}), 400
        if sensitivity not in {"low", "medium", "high", "critical"}:
            sensitivity = "medium"

        with _items_lock:
            item_id = _items_next_id
            _items_next_id += 1
            item = {
                "id": item_id,
                "name": name,
                "category": category,
                "sensitivity": sensitivity,
                "status": "active",
                "owner": g.current_user["full_name"],
                "updated_at": utc_str(),
            }
            _protected_items[item_id] = item
        return jsonify({"message": "Protected item created.", "item": item}), 201

    @application.route("/api/protected/items/<int:item_id>", methods=["PUT"])
    @jwt_required
    def update_protected_item(item_id: int) -> Any:
        data = request.get_json(silent=True) or {}
        with _items_lock:
            item = _protected_items.get(item_id)
            if not item:
                return jsonify({"error": f"Item {item_id} not found."}), 404
            if "name" in data and sanitize_text(data["name"]):
                item["name"] = sanitize_text(data["name"], 120)
            if "category" in data and sanitize_text(data["category"]):
                item["category"] = sanitize_text(data["category"], 60)
            if "sensitivity" in data:
                sens = sanitize_text(data["sensitivity"], 20).lower()
                if sens in {"low", "medium", "high", "critical"}:
                    item["sensitivity"] = sens
            if "status" in data:
                st = sanitize_text(data["status"], 20).lower()
                if st in {"active", "archived", "monitoring"}:
                    item["status"] = st
            item["updated_at"] = utc_str()
        return jsonify({"message": "Protected item updated.", "item": item}), 200

    @application.route("/api/protected/items/<int:item_id>", methods=["DELETE"])
    @jwt_required
    def delete_protected_item(item_id: int) -> Any:
        with _items_lock:
            removed = _protected_items.pop(item_id, None)
        if not removed:
            return jsonify({"error": f"Item {item_id} not found."}), 404
        return jsonify({"message": "Protected item deleted.", "deleted_id": item_id}), 200

    # -----------------------------------------------------------------------
    # Admin Dashboard Overview Analytics
    # -----------------------------------------------------------------------
    @application.route("/api/dashboard/overview", methods=["GET"])
    @roles_required("admin", "analyst")
    def api_dashboard_overview() -> Any:
        total_req = fetch_one("SELECT COUNT(*) AS cnt FROM api_logs") or {"cnt": 0}
        success_req = fetch_one("SELECT COUNT(*) AS cnt FROM api_logs WHERE status_code < 400") or {"cnt": 0}
        failed_req = fetch_one("SELECT COUNT(*) AS cnt FROM api_logs WHERE status_code >= 400") or {"cnt": 0}
        total_threats = fetch_one("SELECT COUNT(*) AS cnt FROM threat_alerts") or {"cnt": 0}
        open_threats = fetch_one("SELECT COUNT(*) AS cnt FROM threat_alerts WHERE status = 'open'") or {"cnt": 0}
        blocked_count = fetch_one("SELECT COUNT(*) AS cnt FROM blocked_ips WHERE is_active = 1") or {"cnt": 0}
        suspicious_ip_count = fetch_one(
            "SELECT COUNT(DISTINCT ip_address) AS cnt FROM threat_alerts"
        ) or {"cnt": 0}
        email_sent_count = fetch_one(
            "SELECT COUNT(*) AS cnt FROM threat_alerts WHERE email_status = 'sent'"
        ) or {"cnt": 0}
        email_skipped_count = fetch_one(
            "SELECT COUNT(*) AS cnt FROM threat_alerts WHERE email_status = 'skipped_duplicate'"
        ) or {"cnt": 0}
        email_failed_count = fetch_one(
            "SELECT COUNT(*) AS cnt FROM threat_alerts WHERE email_status = 'failed'"
        ) or {"cnt": 0}
        email_unconf_count = fetch_one(
            "SELECT COUNT(*) AS cnt FROM threat_alerts WHERE email_status = 'not_configured'"
        ) or {"cnt": 0}
        avg_latency = fetch_one("SELECT AVG(response_time_ms) AS avg_ms FROM api_logs") or {"avg_ms": 0}

        # Hourly traffic bucket (compatible with both MySQL and SQLite)
        cutoff = utc_str(utc_now() - timedelta(hours=24))
        logs_24h = fetch_all(
            "SELECT created_at, status_code, http_method FROM api_logs WHERE created_at >= %s ORDER BY created_at ASC",
            (cutoff,),
        )
        hourly_buckets: dict[str, dict[str, int]] = {}
        now_dt = utc_now()
        for h in range(11, -1, -1):
            label = (now_dt - timedelta(hours=h * 2)).strftime("%H:00")
            hourly_buckets[label] = {"success": 0, "failed": 0}
        # Map each log into nearest 2-hour label in the last 24h
        bucket_keys = list(hourly_buckets.keys())
        for row in logs_24h:
            try:
                ts = datetime.strptime(str(row["created_at"])[:19], "%Y-%m-%d %H:%M:%S")
                diff_h = max(0.0, (now_dt - ts).total_seconds() / 3600.0)
                idx = min(11, max(0, 11 - int(diff_h // 2)))
                key = bucket_keys[idx]
                if int(row["status_code"]) < 400:
                    hourly_buckets[key]["success"] += 1
                else:
                    hourly_buckets[key]["failed"] += 1
            except Exception:
                continue

        method_rows = fetch_all(
            "SELECT http_method, COUNT(*) AS cnt FROM api_logs GROUP BY http_method ORDER BY cnt DESC"
        )
        severity_rows = fetch_all(
            "SELECT severity, COUNT(*) AS cnt FROM threat_alerts GROUP BY severity"
        )
        type_rows = fetch_all(
            "SELECT threat_type, COUNT(*) AS cnt FROM threat_alerts GROUP BY threat_type ORDER BY cnt DESC LIMIT 8"
        )
        top_ips = fetch_all(
            """
            SELECT ip_address,
                   COUNT(*) AS alert_count,
                   MAX(created_at) AS last_seen,
                   MAX(severity) AS top_severity
            FROM threat_alerts
            GROUP BY ip_address
            ORDER BY alert_count DESC
            LIMIT 6
            """
        )
        # Annotate active block status
        for item in top_ips:
            blk = threat_engine.is_ip_blocked(item["ip_address"])
            item["is_blocked"] = bool(blk)

        recent_alerts = fetch_all(
            "SELECT * FROM threat_alerts ORDER BY created_at DESC LIMIT 6"
        )
        recent_logins = fetch_all(
            "SELECT * FROM login_history ORDER BY created_at DESC LIMIT 6"
        )

        return jsonify(
            {
                "kpis": {
                    "total_requests": int(total_req["cnt"]),
                    "successful_requests": int(success_req["cnt"]),
                    "failed_requests": int(failed_req["cnt"]),
                    "total_threats": int(total_threats["cnt"]),
                    "open_threats": int(open_threats["cnt"]),
                    "blocked_ips": int(blocked_count["cnt"]),
                    "suspicious_ips": int(suspicious_ip_count["cnt"]),
                    "avg_latency_ms": round(float(avg_latency["avg_ms"] or 0), 1),
                },
                "email_stats": {
                    "sent": int(email_sent_count["cnt"]),
                    "skipped_duplicate": int(email_skipped_count["cnt"]),
                    "failed": int(email_failed_count["cnt"]),
                    "not_configured": int(email_unconf_count["cnt"]),
                    "configured": Config.smtp_is_configured(),
                    "recipient": Config.ADMIN_ALERT_EMAIL,
                    "subject": email_service.SUBJECT,
                },
                "charts": {
                    "traffic_labels": bucket_keys,
                    "traffic_success": [hourly_buckets[k]["success"] for k in bucket_keys],
                    "traffic_failed": [hourly_buckets[k]["failed"] for k in bucket_keys],
                    "methods": method_rows,
                    "severities": severity_rows,
                    "threat_types": type_rows,
                },
                "top_suspicious_ips": top_ips,
                "recent_alerts": recent_alerts,
                "recent_logins": recent_logins,
                "system": Config.safe_public_status(),
                "database": health_check(),
                "generated_at": f"{utc_str()} UTC",
            }
        ), 200

    # -----------------------------------------------------------------------
    # API Monitoring Logs
    # -----------------------------------------------------------------------
    @application.route("/api/logs", methods=["GET"])
    @roles_required("admin", "analyst")
    def api_get_logs() -> Any:
        method = sanitize_text(request.args.get("method"), 10).upper()
        status = sanitize_text(request.args.get("status"), 10)
        ip = sanitize_text(request.args.get("ip"), 45)
        threat_only = request.args.get("threat_only", "").lower() in {"1", "true", "yes"}
        search = sanitize_text(request.args.get("search"), 100)
        limit = min(200, max(5, int(request.args.get("limit", 50) or 50)))
        page = max(1, int(request.args.get("page", 1) or 1))
        offset = (page - 1) * limit

        clauses: list[str] = []
        params: list[Any] = []
        if method in {"GET", "POST", "PUT", "DELETE", "PATCH"}:
            clauses.append("l.http_method = %s")
            params.append(method)
        if status == "2xx":
            clauses.append("l.status_code BETWEEN 200 AND 299")
        elif status == "4xx":
            clauses.append("l.status_code BETWEEN 400 AND 499")
        elif status == "5xx":
            clauses.append("l.status_code >= 500")
        elif status.isdigit():
            clauses.append("l.status_code = %s")
            params.append(int(status))
        if ip:
            clauses.append("l.ip_address LIKE %s")
            params.append(f"%{ip}%")
        if threat_only:
            clauses.append("l.threat_flag = 1")
        if search:
            clauses.append("(l.endpoint LIKE %s OR l.ip_address LIKE %s OR l.user_agent LIKE %s)")
            like = f"%{search}%"
            params.extend([like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        total_row = fetch_one(f"SELECT COUNT(*) AS cnt FROM api_logs l {where}", params) or {"cnt": 0}
        rows = fetch_all(
            f"""
            SELECT l.*, u.username, u.email AS user_email
            FROM api_logs l
            LEFT JOIN users u ON l.user_id = u.id
            {where}
            ORDER BY l.created_at DESC, l.id DESC
            LIMIT %s OFFSET %s
            """,
            [*params, limit, offset],
        )
        return jsonify({"logs": rows, "total": int(total_row["cnt"]), "page": page, "limit": limit}), 200

    # -----------------------------------------------------------------------
    # Threat Alerts Management
    # -----------------------------------------------------------------------
    @application.route("/api/alerts", methods=["GET"])
    @roles_required("admin", "analyst")
    def api_get_alerts() -> Any:
        severity = sanitize_text(request.args.get("severity"), 20).lower()
        status = sanitize_text(request.args.get("status"), 20).lower()
        threat_type = sanitize_text(request.args.get("threat_type"), 64).upper()
        search = sanitize_text(request.args.get("search"), 100)
        limit = min(200, max(5, int(request.args.get("limit", 50) or 50)))
        page = max(1, int(request.args.get("page", 1) or 1))
        offset = (page - 1) * limit

        clauses: list[str] = []
        params: list[Any] = []
        if severity in {"low", "medium", "high", "critical"}:
            clauses.append("a.severity = %s")
            params.append(severity)
        if status in {"open", "investigating", "resolved"}:
            clauses.append("a.status = %s")
            params.append(status)
        if threat_type:
            clauses.append("a.threat_type = %s")
            params.append(threat_type)
        if search:
            clauses.append("(a.ip_address LIKE %s OR a.request_details LIKE %s OR a.endpoint LIKE %s)")
            like = f"%{search}%"
            params.extend([like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        total_row = fetch_one(f"SELECT COUNT(*) AS cnt FROM threat_alerts a {where}", params) or {"cnt": 0}
        rows = fetch_all(
            f"""
            SELECT a.*, r.full_name AS resolved_by_name
            FROM threat_alerts a
            LEFT JOIN users r ON a.resolved_by = r.id
            {where}
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT %s OFFSET %s
            """,
            [*params, limit, offset],
        )
        return jsonify({"alerts": rows, "total": int(total_row["cnt"]), "page": page, "limit": limit}), 200

    @application.route("/api/alerts/<int:alert_id>", methods=["PUT"])
    @roles_required("admin", "analyst")
    def api_update_alert(alert_id: int) -> Any:
        existing = fetch_one("SELECT * FROM threat_alerts WHERE id = %s", (alert_id,))
        if not existing:
            return jsonify({"error": "Threat alert not found."}), 404

        data = request.get_json(silent=True) or {}
        new_status = sanitize_text(data.get("status"), 20).lower()
        if new_status not in {"open", "investigating", "resolved"}:
            return jsonify({"error": "Status must be 'open', 'investigating', or 'resolved'."}), 400

        resolved_by = g.current_user["id"] if new_status == "resolved" else None
        resolved_at = utc_str() if new_status == "resolved" else None
        execute(
            "UPDATE threat_alerts SET status = %s, resolved_by = %s, resolved_at = %s WHERE id = %s",
            (new_status, resolved_by, resolved_at, alert_id),
        )
        updated = fetch_one("SELECT * FROM threat_alerts WHERE id = %s", (alert_id,))
        return jsonify({"message": f"Alert marked as {new_status}.", "alert": updated}), 200

    @application.route("/api/alerts/<int:alert_id>", methods=["DELETE"])
    @roles_required("admin")
    def api_delete_alert(alert_id: int) -> Any:
        deleted = execute("DELETE FROM threat_alerts WHERE id = %s", (alert_id,))
        if not deleted:
            return jsonify({"error": "Threat alert not found."}), 404
        return jsonify({"message": "Threat alert deleted.", "id": alert_id}), 200

    @application.route("/api/alerts/simulate", methods=["POST"])
    @roles_required("admin")
    def api_simulate_alert() -> Any:
        """Admin-only simulation trigger to demonstrate detection, DB storage, and Gmail alerting."""
        data = request.get_json(silent=True) or {}
        threat_type = sanitize_text(data.get("threat_type") or "SUSPICIOUS_IP", 64).upper()
        ip_input = validate_ip_address(data.get("ip_address") or "203.0.113.200") or "203.0.113.200"
        severity = sanitize_text(data.get("severity") or "high", 20).lower()
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "high"

        allowed_types = {
            "BRUTE_FORCE_ATTACK",
            "FAILED_LOGIN_THRESHOLD",
            "UNAUTHORIZED_ACCESS",
            "SUSPICIOUS_IP",
            "RATE_LIMIT_EXCEEDED",
            "ABNORMAL_FREQUENCY",
            "API_ABUSE",
            "UNUSUAL_API_ACTIVITY",
        }
        if threat_type not in allowed_types:
            return jsonify({"error": f"Unsupported threat type '{threat_type}'."}), 400

        action = "Simulated threat logged for security pipeline verification."
        if threat_type == "BRUTE_FORCE_ATTACK":
            threat_engine.block_ip(
                ip_input,
                reason="Simulated brute-force attack verification.",
                threat_type=threat_type,
                blocked_by=g.current_user["id"],
                duration_minutes=15,
            )
            action = f"IP {ip_input} blocked for 15 minutes (simulation)."

        alert = threat_engine.create_alert(
            threat_type=threat_type,
            severity=severity,
            ip_address=ip_input,
            endpoint="/api/alerts/simulate",
            user_id=g.current_user["id"],
            request_details=f"Admin-triggered {threat_type} simulation test from dashboard.",
            action_taken=action,
            send_email=True,
        )
        return jsonify({"message": "Simulated threat alert generated.", "alert": alert}), 201

    # -----------------------------------------------------------------------
    # Blocked IPs Management
    # -----------------------------------------------------------------------
    @application.route("/api/blocked-ips", methods=["GET"])
    @roles_required("admin", "analyst")
    def api_get_blocked_ips() -> Any:
        rows = fetch_all(
            """
            SELECT b.*, u.full_name AS blocked_by_name
            FROM blocked_ips b
            LEFT JOIN users u ON b.blocked_by = u.id
            ORDER BY b.is_active DESC, b.created_at DESC
            """
        )
        return jsonify({"blocked_ips": rows}), 200

    @application.route("/api/blocked-ips", methods=["POST"])
    @roles_required("admin")
    def api_block_ip() -> Any:
        data = request.get_json(silent=True) or {}
        ip = validate_ip_address(data.get("ip_address", ""))
        reason = sanitize_text(data.get("reason") or "Manually blocked by administrator", 250)
        threat_type = sanitize_text(data.get("threat_type") or "MANUAL_BLOCK", 64).upper()
        duration_raw = data.get("duration_minutes")
        duration = None
        if duration_raw not in (None, ""):
            try:
                duration = int(duration_raw)
                if duration < 0 or duration > 525600:
                    return jsonify({"error": "Duration must be between 0 (permanent) and 525600 minutes."}), 400
            except ValueError:
                return jsonify({"error": "Duration must be a number of minutes."}), 400

        if not ip:
            return jsonify({"error": "Please provide a valid IPv4 or IPv6 address."}), 400
        if ip == g.client_ip:
            return jsonify({"error": "Safety guard: you cannot block your own active admin IP."}), 400

        record = threat_engine.block_ip(
            ip,
            reason=reason,
            threat_type=threat_type,
            blocked_by=g.current_user["id"],
            duration_minutes=duration,
        )
        return jsonify({"message": f"IP {ip} has been blocked.", "blocked_ip": record}), 201

    @application.route("/api/blocked-ips/<path:ip_address>", methods=["DELETE"])
    @roles_required("admin")
    def api_unblock_ip(ip_address: str) -> Any:
        ip = validate_ip_address(ip_address)
        if not ip:
            return jsonify({"error": "Invalid IP address."}), 400
        ok = threat_engine.unblock_ip(ip)
        if not ok:
            return jsonify({"error": f"IP {ip} is not currently blocked."}), 404
        return jsonify({"message": f"IP {ip} has been unblocked."}), 200

    # -----------------------------------------------------------------------
    # Login History
    # -----------------------------------------------------------------------
    @application.route("/api/login-history", methods=["GET"])
    @roles_required("admin", "analyst")
    def api_login_history() -> Any:
        status = sanitize_text(request.args.get("status"), 20).lower()
        search = sanitize_text(request.args.get("search"), 100)
        limit = min(200, max(5, int(request.args.get("limit", 50) or 50)))

        clauses: list[str] = []
        params: list[Any] = []
        if status in {"success", "failed", "blocked"}:
            clauses.append("h.status = %s")
            params.append(status)
        if search:
            clauses.append("(h.identifier LIKE %s OR h.ip_address LIKE %s OR h.failure_reason LIKE %s)")
            like = f"%{search}%"
            params.extend([like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = fetch_all(
            f"""
            SELECT h.*, u.full_name, u.role
            FROM login_history h
            LEFT JOIN users u ON h.user_id = u.id
            {where}
            ORDER BY h.created_at DESC, h.id DESC
            LIMIT %s
            """,
            [*params, limit],
        )
        return jsonify({"history": rows, "count": len(rows)}), 200

    # -----------------------------------------------------------------------
    # User & RBAC Management (Admin Only)
    # -----------------------------------------------------------------------
    @application.route("/api/users", methods=["GET"])
    @roles_required("admin")
    def api_get_users() -> Any:
        rows = fetch_all("SELECT * FROM users ORDER BY created_at DESC")
        return jsonify({"users": [serialize_user(r) for r in rows]}), 200

    @application.route("/api/users/<int:user_id>", methods=["PUT"])
    @roles_required("admin")
    def api_update_user(user_id: int) -> Any:
        target = fetch_one("SELECT * FROM users WHERE id = %s", (user_id,))
        if not target:
            return jsonify({"error": "User not found."}), 404

        data = request.get_json(silent=True) or {}
        role = sanitize_text(data.get("role") or target["role"], 20).lower()
        is_active = bool(data["is_active"]) if "is_active" in data else bool(target["is_active"])

        if role not in {"admin", "analyst", "user"}:
            return jsonify({"error": "Role must be 'admin', 'analyst', or 'user'."}), 400
        if target["id"] == g.current_user["id"] and (role != "admin" or not is_active):
            return jsonify({"error": "Safety guard: cannot demote or deactivate your own admin account."}), 400

        execute(
            "UPDATE users SET role = %s, is_active = %s, updated_at = %s WHERE id = %s",
            (role, 1 if is_active else 0, utc_str(), user_id),
        )
        updated = fetch_one("SELECT * FROM users WHERE id = %s", (user_id,))
        return jsonify({"message": "User updated successfully.", "user": serialize_user(updated)}), 200  # type: ignore[arg-type]

    # -----------------------------------------------------------------------
    # Gmail Email Notification Status & Test Trigger
    # -----------------------------------------------------------------------
    @application.route("/api/admin/email-status", methods=["GET"])
    @roles_required("admin", "analyst")
    def api_email_status() -> Any:
        counts = fetch_all(
            "SELECT email_status, COUNT(*) AS cnt FROM threat_alerts GROUP BY email_status"
        )
        stats = {r["email_status"]: int(r["cnt"]) for r in counts}
        recent = fetch_all(
            """
            SELECT id, threat_type, severity, ip_address, email_sent, email_status, email_error, created_at
            FROM threat_alerts
            ORDER BY created_at DESC
            LIMIT 15
            """
        )
        return jsonify(
            {
                "config": Config.safe_public_status(),
                "subject": email_service.SUBJECT,
                "monitored_events": sorted(Config.CRITICAL_EMAIL_EVENTS),
                "stats": stats,
                "recent_deliveries": recent,
            }
        ), 200

    @application.route("/api/admin/email-test", methods=["POST"])
    @roles_required("admin")
    def api_email_test() -> Any:
        result = email_service.send_test_email(admin_ip=g.client_ip)
        status_code = 200 if result["sent"] else (400 if result["status"] == "not_configured" else 502)
        return jsonify(
            {
                "message": (
                    f"Test security alert emailed to {Config.ADMIN_ALERT_EMAIL}."
                    if result["sent"]
                    else result["error"] or "Email could not be sent."
                ),
                "result": result,
            }
        ), status_code

    # -----------------------------------------------------------------------
    # CSV & PDF Security Reports (saved to reports/ & streamed to browser)
    # -----------------------------------------------------------------------
    @application.route("/api/reports/list", methods=["GET"])
    @roles_required("admin", "analyst")
    def api_list_reports() -> Any:
        files = []
        for path in sorted(Config.REPORTS_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if path.is_file() and path.suffix.lower() in {".pdf", ".csv"}:
                files.append(
                    {
                        "name": path.name,
                        "size_kb": round(path.stat().st_size / 1024, 1),
                        "modified_at": datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                    }
                )
        return jsonify({"reports": files}), 200

    @application.route("/api/reports/export/csv", methods=["GET"])
    @roles_required("admin", "analyst")
    def api_export_csv() -> Any:
        report_type = sanitize_text(request.args.get("type") or "alerts", 20).lower()
        stamp = utc_now().strftime("%Y%m%d_%H%M%S")

        if report_type == "logs":
            rows = fetch_all("SELECT id, ip_address, http_method, endpoint, status_code, response_time_ms, is_authenticated, threat_flag, created_at FROM api_logs ORDER BY created_at DESC LIMIT 500")
            headers = ["id", "ip_address", "http_method", "endpoint", "status_code", "response_time_ms", "is_authenticated", "threat_flag", "created_at"]
            filename = f"api_logs_{stamp}.csv"
        elif report_type == "logins":
            rows = fetch_all("SELECT id, identifier, ip_address, status, failure_reason, user_agent, created_at FROM login_history ORDER BY created_at DESC LIMIT 500")
            headers = ["id", "identifier", "ip_address", "status", "failure_reason", "user_agent", "created_at"]
            filename = f"login_history_{stamp}.csv"
        else:
            rows = fetch_all("SELECT id, threat_type, severity, ip_address, endpoint, action_taken, email_status, status, created_at FROM threat_alerts ORDER BY created_at DESC LIMIT 500")
            headers = ["id", "threat_type", "severity", "ip_address", "endpoint", "action_taken", "email_status", "status", "created_at"]
            filename = f"threat_alerts_{stamp}.csv"

        out_path = Config.REPORTS_DIR / filename
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            writer.writerow(r)

        out_path.write_text(buf.getvalue(), encoding="utf-8")
        return send_file(
            out_path,
            mimetype="text/csv",
            as_attachment=True,
            download_name=filename,
        )

    @application.route("/api/reports/export/pdf", methods=["GET"])
    @roles_required("admin", "analyst")
    def api_export_pdf() -> Any:
        stamp = utc_now().strftime("%Y%m%d_%H%M%S")
        filename = f"security_report_{stamp}.pdf"
        out_path = Config.REPORTS_DIR / filename

        _build_pdf_report(out_path)
        return send_file(
            out_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=filename,
        )

    return application


def _build_pdf_report(out_path: Path) -> None:
    """Generate a branded executive PDF security report using ReportLab."""
    purple = colors.HexColor("#351078")
    lavender = colors.HexColor("#F2ECFF")
    lime = colors.HexColor("#C6FF00")
    border_col = colors.HexColor("#D5C4F7")

    total_req = (fetch_one("SELECT COUNT(*) AS cnt FROM api_logs") or {"cnt": 0})["cnt"]
    succ_req = (fetch_one("SELECT COUNT(*) AS cnt FROM api_logs WHERE status_code < 400") or {"cnt": 0})["cnt"]
    fail_req = (fetch_one("SELECT COUNT(*) AS cnt FROM api_logs WHERE status_code >= 400") or {"cnt": 0})["cnt"]
    total_alerts = (fetch_one("SELECT COUNT(*) AS cnt FROM threat_alerts") or {"cnt": 0})["cnt"]
    blocked_ips = fetch_all("SELECT ip_address, threat_type, reason, expires_at FROM blocked_ips WHERE is_active = 1")
    alerts = fetch_all(
        "SELECT threat_type, severity, ip_address, status, email_status, created_at "
        "FROM threat_alerts ORDER BY created_at DESC LIMIT 18"
    )

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle", parent=styles["Heading1"], textColor=colors.white, fontSize=18, leading=22
    )
    sub_style = ParagraphStyle(
        "ReportSub", parent=styles["Normal"], textColor=lime, fontSize=9, leading=12
    )
    h2_style = ParagraphStyle(
        "SectionH2", parent=styles["Heading2"], textColor=purple, fontSize=12, spaceBefore=14, spaceAfter=6
    )

    story: list[Any] = []
    banner = Table(
        [[Paragraph("SECURE API ACCESS MONITORING &amp; THREAT DETECTION", sub_style)],
         [Paragraph("Executive Cybersecurity Summary Report", title_style)]],
        colWidths=[7.4 * inch],
    )
    banner.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), purple),
            ("LEFTPADDING", (0, 0), (-1, -1), 16),
            ("RIGHTPADDING", (0, 0), (-1, -1), 16),
            ("TOPPADDING", (0, 0), (0, 0), 14),
            ("BOTTOMPADDING", (0, 1), (0, 1), 16),
            ("LINEBELOW", (0, -1), (-1, -1), 3, lime),
        ])
    )
    story.append(banner)
    story.append(Spacer(1, 10))
    story.append(
        Paragraph(
            f"<b>Admin:</b> {Config.ADMIN_NAME} ({Config.ADMIN_EMAIL}) &nbsp;|&nbsp; "
            f"<b>Generated:</b> {utc_str()} UTC &nbsp;|&nbsp; "
            f"<b>Database:</b> {Config.DB_ENGINE.upper()}",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 12))

    kpi_table = Table(
        [
            ["Total Requests", "Successful", "Failed / Denied", "Threat Alerts", "Active Blocked IPs"],
            [str(total_req), str(succ_req), str(fail_req), str(total_alerts), str(len(blocked_ips))],
        ],
        colWidths=[1.48 * inch] * 5,
    )
    kpi_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), lavender),
            ("TEXTCOLOR", (0, 0), (-1, 0), purple),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 8.5),
            ("FONTSIZE", (0, 1), (-1, 1), 15),
            ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("GRID", (0, 0), (-1, -1), 0.75, border_col),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
        ])
    )
    story.append(kpi_table)

    story.append(Paragraph("Recent Threat Alerts", h2_style))
    alert_data = [["Threat Type", "Severity", "IP Address", "Status", "Email", "Timestamp (UTC)"]]
    for a in alerts:
        alert_data.append([
            str(a["threat_type"])[:24],
            str(a["severity"]).upper(),
            str(a["ip_address"]),
            str(a["status"]).upper(),
            str(a["email_status"]),
            str(a["created_at"])[:19],
        ])
    t_alerts = Table(alert_data, colWidths=[1.8 * inch, 0.75 * inch, 1.15 * inch, 0.9 * inch, 1.25 * inch, 1.55 * inch])
    t_alerts.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), purple),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7.8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, lavender]),
            ("GRID", (0, 0), (-1, -1), 0.4, border_col),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ])
    )
    story.append(t_alerts)

    story.append(Paragraph("Active Blocked IP Addresses", h2_style))
    if blocked_ips:
        blk_data = [["IP Address", "Threat Type", "Reason", "Expires At (UTC)"]]
        for b in blocked_ips:
            blk_data.append([
                str(b["ip_address"]),
                str(b["threat_type"]),
                str(b["reason"])[:44],
                str(b["expires_at"] or "Permanent")[:19],
            ])
        t_blk = Table(blk_data, colWidths=[1.25 * inch, 1.55 * inch, 3.05 * inch, 1.55 * inch])
        t_blk.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), purple),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, lavender]),
                ("GRID", (0, 0), (-1, -1), 0.4, border_col),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ])
        )
        story.append(t_blk)
    else:
        story.append(Paragraph("No IP addresses are currently blocked.", styles["Normal"]))

    doc.build(story)


app = create_app()


if __name__ == "__main__":
    logger.info(
        "Starting %s on http://%s:%s (DB_ENGINE=%s, SMTP_CONFIGURED=%s)",
        Config.APP_TITLE,
        Config.HOST,
        Config.PORT,
        Config.DB_ENGINE,
        Config.smtp_is_configured(),
    )
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
