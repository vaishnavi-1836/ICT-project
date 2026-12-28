"""Real-time threat detection, sliding-window rate limiting, and automated IP blocking engine."""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta
from typing import Any

from config import Config
from database import execute, fetch_one, utc_now, utc_str
from email_alert import email_service

logger = logging.getLogger(__name__)

# Compiled patterns for common API abuse probes (SQLi, XSS, path traversal, command injection)
API_ABUSE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "SQL Injection signature",
        re.compile(
            r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|--\s*$|;\s*drop\s+table\b|\binformation_schema\b|\bsleep\s*\(\d+\))",
            re.IGNORECASE,
        ),
    ),
    (
        "Cross-Site Scripting (XSS) signature",
        re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=|<iframe\b)", re.IGNORECASE),
    ),
    (
        "Path traversal signature",
        re.compile(r"(\.\./\.\./|\.\.\\\.\.\\|/etc/passwd|boot\.ini)", re.IGNORECASE),
    ),
    (
        "Command injection signature",
        re.compile(r"(;\s*(cat|ls|whoami|wget|curl)\b|\|\|\s*whoami|&&\s*cat\s+)", re.IGNORECASE),
    ),
]


class ThreatDetectionEngine:
    """Thread-safe analyzer for API traffic, login attacks, rate limits, and payload abuse."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._request_windows: dict[str, deque[float]] = defaultdict(deque)
        self._rate_violation_counts: dict[str, int] = defaultdict(int)
        self._unauth_windows: dict[str, deque[float]] = defaultdict(deque)

    def reset_runtime_windows(self) -> None:
        """Clear in-memory sliding windows (useful for automated tests)."""
        with self._lock:
            self._request_windows.clear()
            self._rate_violation_counts.clear()
            self._unauth_windows.clear()

    def is_ip_blocked(self, ip_address: str) -> dict[str, Any] | None:
        """Return active block record if IP is currently blocked; expire stale blocks automatically."""
        row = fetch_one(
            "SELECT * FROM blocked_ips WHERE ip_address = %s AND is_active = 1",
            (ip_address,),
        )
        if not row:
            return None

        expires_at = row.get("expires_at")
        if expires_at and expires_at <= utc_str():
            execute(
                "UPDATE blocked_ips SET is_active = 0, unblocked_at = %s WHERE id = %s",
                (utc_str(), row["id"]),
            )
            return None
        return row

    def block_ip(
        self,
        ip_address: str,
        reason: str,
        threat_type: str = "MANUAL_BLOCK",
        blocked_by: int | None = None,
        duration_minutes: int | None = None,
    ) -> dict[str, Any]:
        """Insert or reactivate an IP block record."""
        now = utc_now()
        expires = (
            utc_str(now + timedelta(minutes=duration_minutes))
            if duration_minutes and duration_minutes > 0
            else None
        )
        existing = fetch_one("SELECT id FROM blocked_ips WHERE ip_address = %s", (ip_address,))
        if existing:
            execute(
                """
                UPDATE blocked_ips
                SET reason = %s, threat_type = %s, blocked_by = %s,
                    is_active = 1, expires_at = %s, unblocked_at = NULL, created_at = %s
                WHERE ip_address = %s
                """,
                (reason[:250], threat_type, blocked_by, expires, utc_str(now), ip_address),
            )
        else:
            execute(
                """
                INSERT INTO blocked_ips
                    (ip_address, reason, threat_type, blocked_by, is_active, expires_at, created_at)
                VALUES (%s, %s, %s, %s, 1, %s, %s)
                """,
                (ip_address, reason[:250], threat_type, blocked_by, expires, utc_str(now)),
            )
        return fetch_one("SELECT * FROM blocked_ips WHERE ip_address = %s", (ip_address,)) or {}

    def unblock_ip(self, ip_address: str) -> bool:
        updated = execute(
            "UPDATE blocked_ips SET is_active = 0, unblocked_at = %s WHERE ip_address = %s AND is_active = 1",
            (utc_str(), ip_address),
        )
        with self._lock:
            self._rate_violation_counts.pop(ip_address, None)
        return updated > 0

    def create_alert(
        self,
        *,
        threat_type: str,
        severity: str,
        ip_address: str,
        request_details: str,
        action_taken: str,
        endpoint: str = "/",
        user_id: int | None = None,
        api_log_id: int | None = None,
        send_email: bool = True,
    ) -> dict[str, Any]:
        """Persist a threat alert in DB and optionally dispatch Gmail notification."""
        created_at = utc_str()
        if send_email:
            email_result = email_service.send_security_alert(
                threat_type=threat_type,
                ip_address=ip_address,
                request_details=request_details,
                action_taken=action_taken,
                timestamp=f"{created_at} UTC",
                severity=severity,
                endpoint=endpoint,
            )
        else:
            email_result = {"sent": False, "status": "not_required", "error": None}

        alert_id = execute(
            """
            INSERT INTO threat_alerts
                (user_id, api_log_id, threat_type, severity, ip_address, endpoint,
                 request_details, action_taken, email_sent, email_status, email_error,
                 status, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'open', %s)
            """,
            (
                user_id,
                api_log_id,
                threat_type,
                severity,
                ip_address,
                endpoint[:255],
                request_details,
                action_taken[:255],
                1 if email_result["sent"] else 0,
                email_result["status"],
                email_result["error"],
                created_at,
            ),
            return_lastrowid=True,
        )
        return fetch_one("SELECT * FROM threat_alerts WHERE id = %s", (alert_id,)) or {"id": alert_id}

    def check_rate_limit(self, ip_address: str, endpoint: str) -> dict[str, Any]:
        """Sliding-window rate limiter + abnormal request frequency detector."""
        now = time.monotonic()
        rate_window = max(1, Config.RATE_LIMIT_WINDOW_SECONDS)
        freq_window = max(1, Config.ABNORMAL_FREQ_WINDOW_SECONDS)
        max_window = max(rate_window, freq_window)

        with self._lock:
            dq = self._request_windows[ip_address]
            while dq and (now - dq[0]) > max_window:
                dq.popleft()
            dq.append(now)

            in_rate_window = sum(1 for ts in dq if (now - ts) <= rate_window)
            in_freq_window = sum(1 for ts in dq if (now - ts) <= freq_window)

            rate_exceeded = in_rate_window > Config.RATE_LIMIT_REQUESTS
            freq_abnormal = in_freq_window > Config.ABNORMAL_FREQ_REQUESTS

            violations = 0
            if rate_exceeded:
                self._rate_violation_counts[ip_address] += 1
                violations = self._rate_violation_counts[ip_address]

        result: dict[str, Any] = {
            "allowed": not rate_exceeded,
            "requests_in_window": in_rate_window,
            "limit": Config.RATE_LIMIT_REQUESTS,
            "window_seconds": rate_window,
            "remaining": max(0, Config.RATE_LIMIT_REQUESTS - in_rate_window),
            "abnormal_frequency": freq_abnormal,
            "auto_blocked": False,
        }

        if rate_exceeded:
            auto_block = violations >= 3
            action = (
                f"HTTP 429 returned; IP auto-blocked for {Config.AUTO_BLOCK_DURATION_MINUTES} minutes after repeated violations."
                if auto_block
                else "HTTP 429 Too Many Requests returned; IP throttled."
            )
            if auto_block:
                self.block_ip(
                    ip_address,
                    reason=f"Repeated API rate-limit violations ({in_rate_window} req/{rate_window}s).",
                    threat_type="RATE_LIMIT_EXCEEDED",
                    duration_minutes=Config.AUTO_BLOCK_DURATION_MINUTES,
                )
                result["auto_blocked"] = True
            self.create_alert(
                threat_type="RATE_LIMIT_EXCEEDED",
                severity="critical" if auto_block else "high",
                ip_address=ip_address,
                endpoint=endpoint,
                request_details=(
                    f"Client exceeded API rate limit: {in_rate_window} requests in {rate_window}s "
                    f"(limit: {Config.RATE_LIMIT_REQUESTS} req/{rate_window}s)."
                ),
                action_taken=action,
            )
        elif freq_abnormal and in_freq_window == Config.ABNORMAL_FREQ_REQUESTS + 1:
            # Trigger once per spike crossing to avoid flooding alerts
            self.create_alert(
                threat_type="ABNORMAL_FREQUENCY",
                severity="medium",
                ip_address=ip_address,
                endpoint=endpoint,
                request_details=(
                    f"Abnormal burst detected: {in_freq_window} requests received within "
                    f"{freq_window}s (threshold: {Config.ABNORMAL_FREQ_REQUESTS})."
                ),
                action_taken="Traffic anomaly logged and Admin notified.",
            )

        return result

    def inspect_suspicious_ip(self, ip_address: str, endpoint: str, api_log_id: int | None = None) -> bool:
        """Detect watchlist IPs or IPs repeatedly issuing unauthorized probes."""
        if ip_address in Config.SUSPICIOUS_IP_WATCHLIST:
            self.create_alert(
                threat_type="SUSPICIOUS_IP",
                severity="high",
                ip_address=ip_address,
                endpoint=endpoint,
                api_log_id=api_log_id,
                request_details=f"Request originated from watchlist-flagged suspicious IP {ip_address}.",
                action_taken="Request flagged for heightened monitoring and admin review.",
            )
            return True
        return False

    def inspect_payload_abuse(
        self,
        raw_input: str,
        ip_address: str,
        endpoint: str,
        user_id: int | None = None,
    ) -> str | None:
        """Scan query string, path, or JSON payload text for injection/XSS/traversal attacks."""
        if not raw_input:
            return None
        for label, pattern in API_ABUSE_PATTERNS:
            if pattern.search(raw_input):
                snippet = raw_input[:180].replace("\n", " ")
                self.create_alert(
                    threat_type="API_ABUSE",
                    severity="critical",
                    ip_address=ip_address,
                    endpoint=endpoint,
                    user_id=user_id,
                    request_details=f"{label} detected in request data. Sample: {snippet}",
                    action_taken="Malicious request blocked with HTTP 400 Bad Request.",
                )
                return label
        return None

    def record_unauthorized_access(
        self,
        ip_address: str,
        endpoint: str,
        reason: str,
        user_id: int | None = None,
        api_log_id: int | None = None,
    ) -> None:
        """Track unauthorized/forbidden access attempts and flag repeated probing."""
        now = time.monotonic()
        with self._lock:
            dq = self._unauth_windows[ip_address]
            while dq and (now - dq[0]) > 300:
                dq.popleft()
            dq.append(now)
            count = len(dq)

        self.create_alert(
            threat_type="UNAUTHORIZED_ACCESS",
            severity="high",
            ip_address=ip_address,
            endpoint=endpoint,
            user_id=user_id,
            api_log_id=api_log_id,
            request_details=f"Unauthorized API access attempt ({count} in last 5 min): {reason}",
            action_taken="Access denied (HTTP 401/403) and logged to audit trail.",
        )

        if count >= 6:
            self.block_ip(
                ip_address,
                reason=f"Repeated unauthorized API access probes ({count} attempts in 5 min).",
                threat_type="SUSPICIOUS_IP",
                duration_minutes=Config.AUTO_BLOCK_DURATION_MINUTES,
            )
            self.create_alert(
                threat_type="SUSPICIOUS_IP",
                severity="critical",
                ip_address=ip_address,
                endpoint=endpoint,
                user_id=user_id,
                api_log_id=api_log_id,
                request_details=f"IP {ip_address} generated {count} unauthorized API requests within 5 minutes.",
                action_taken=f"IP auto-blocked for {Config.AUTO_BLOCK_DURATION_MINUTES} minutes.",
            )

    def analyze_failed_login(
        self,
        ip_address: str,
        identifier: str,
        endpoint: str = "/api/auth/login",
    ) -> dict[str, Any]:
        """Count recent failed logins and trigger failed-login or brute-force alerts + auto-block."""
        window_start = utc_str(utc_now() - timedelta(minutes=Config.FAILED_LOGIN_WINDOW_MINUTES))
        row = fetch_one(
            """
            SELECT COUNT(*) AS cnt
            FROM login_history
            WHERE ip_address = %s AND status = 'failed' AND created_at >= %s
            """,
            (ip_address, window_start),
        )
        attempts = int(row["cnt"]) if row else 0

        if attempts >= Config.BRUTE_FORCE_THRESHOLD:
            self.block_ip(
                ip_address,
                reason=(
                    f"Brute-force attack detected: {attempts} failed logins within "
                    f"{Config.FAILED_LOGIN_WINDOW_MINUTES} minutes."
                ),
                threat_type="BRUTE_FORCE_ATTACK",
                duration_minutes=Config.AUTO_BLOCK_DURATION_MINUTES,
            )
            self.create_alert(
                threat_type="BRUTE_FORCE_ATTACK",
                severity="critical",
                ip_address=ip_address,
                endpoint=endpoint,
                request_details=(
                    f"Brute-force login attack detected targeting '{identifier}'. "
                    f"{attempts} failed attempts in the last {Config.FAILED_LOGIN_WINDOW_MINUTES} minutes."
                ),
                action_taken=(
                    f"IP {ip_address} auto-blocked for {Config.AUTO_BLOCK_DURATION_MINUTES} minutes "
                    f"and Admin alert triggered."
                ),
            )
            return {"attempts": attempts, "threat": "BRUTE_FORCE_ATTACK", "blocked": True}

        if attempts >= Config.FAILED_LOGIN_ALERT_THRESHOLD:
            self.create_alert(
                threat_type="FAILED_LOGIN_THRESHOLD",
                severity="high" if attempts == Config.BRUTE_FORCE_THRESHOLD - 1 else "medium",
                ip_address=ip_address,
                endpoint=endpoint,
                request_details=(
                    f"{attempts} failed login attempts recorded for identifier '{identifier}' "
                    f"within {Config.FAILED_LOGIN_WINDOW_MINUTES} minutes."
                ),
                action_taken="Security warning logged and email notification queued for Admin.",
            )
            return {"attempts": attempts, "threat": "FAILED_LOGIN_THRESHOLD", "blocked": False}

        return {"attempts": attempts, "threat": None, "blocked": False}


threat_engine = ThreatDetectionEngine()
