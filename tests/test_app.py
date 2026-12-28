"""Automated end-to-end tests for Secure API Access Monitoring & Threat Detection."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Configure isolated SQLite test DB before importing application modules
_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["DB_ENGINE"] = "sqlite"
os.environ["SQLITE_PATH"] = str(Path(_TMP_DIR.name) / "test_security.db")
os.environ["SEED_SAMPLE_DATA"] = "true"
os.environ["TRUST_PROXY_HEADERS"] = "true"
os.environ["ADMIN_INITIAL_PASSWORD"] = "TestAdmin@2026!"
os.environ["RATE_LIMIT_REQUESTS"] = "6"
os.environ["RATE_LIMIT_WINDOW_SECONDS"] = "60"
os.environ["ABNORMAL_FREQ_REQUESTS"] = "4"
os.environ["ABNORMAL_FREQ_WINDOW_SECONDS"] = "10"
os.environ["FAILED_LOGIN_ALERT_THRESHOLD"] = "3"
os.environ["BRUTE_FORCE_THRESHOLD"] = "5"
os.environ["SMTP_APP_PASSWORD"] = ""

from app import create_app  # noqa: E402
from config import Config  # noqa: E402
from database import fetch_one  # noqa: E402
from email_alert import email_service  # noqa: E402
from threat_detection import threat_engine  # noqa: E402


class SecurityMonitoringAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def setUp(self) -> None:
        threat_engine.reset_runtime_windows()
        email_service._last_sent.clear()

    def _login_admin(self, ip: str = "10.1.0.10") -> str:
        res = self.client.post(
            "/api/auth/login",
            json={"identifier": Config.ADMIN_EMAIL, "password": "TestAdmin@2026!"},
            headers={"X-Forwarded-For": ip},
        )
        self.assertEqual(res.status_code, 200, res.get_json())
        return res.get_json()["access_token"]

    def test_01_pages_and_health(self) -> None:
        self.assertEqual(self.client.get("/login").status_code, 200)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertTrue(health.get_json()["database"]["connected"])

    def test_02_register_rbac_and_jwt_logout(self) -> None:
        # Self-register cannot escalate to admin
        reg = self.client.post(
            "/api/auth/register",
            json={
                "full_name": "Test User",
                "email": "test.user@example.com",
                "username": "test_user_01",
                "password": "Password123",
                "role": "admin",
            },
            headers={"X-Forwarded-For": "10.1.0.11"},
        )
        self.assertEqual(reg.status_code, 201, reg.get_json())
        body = reg.get_json()
        self.assertEqual(body["user"]["role"], "user")
        user_token = body["access_token"]

        # Verify password is stored as bcrypt hash
        row = fetch_one("SELECT password_hash FROM users WHERE email = %s", ("test.user@example.com",))
        self.assertIsNotNone(row)
        self.assertTrue(row["password_hash"].startswith("$2"))

        # Standard user forbidden from admin endpoint
        forb = self.client.get(
            "/api/dashboard/overview",
            headers={"Authorization": f"Bearer {user_token}", "X-Forwarded-For": "10.1.0.12"},
        )
        self.assertEqual(forb.status_code, 403)

        # Logout revokes JWT immediately
        out = self.client.post(
            "/api/auth/logout",
            headers={"Authorization": f"Bearer {user_token}", "X-Forwarded-For": "10.1.0.12"},
        )
        self.assertEqual(out.status_code, 200)

        after_logout = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {user_token}", "X-Forwarded-For": "10.1.0.12"},
        )
        self.assertEqual(after_logout.status_code, 401)

    def test_03_protected_crud_and_unauthorized_alert(self) -> None:
        # Missing JWT -> 401 + alert
        unauth = self.client.get("/api/protected/items", headers={"X-Forwarded-For": "10.1.0.20"})
        self.assertEqual(unauth.status_code, 401)

        token = self._login_admin(ip="10.1.0.21")
        headers = {"Authorization": f"Bearer {token}", "X-Forwarded-For": "10.1.0.21"}

        # POST
        created = self.client.post(
            "/api/protected/items",
            json={"name": "Orders API", "category": "Commerce", "sensitivity": "high"},
            headers=headers,
        )
        self.assertEqual(created.status_code, 201)
        item_id = created.get_json()["item"]["id"]

        # GET
        listed = self.client.get("/api/protected/items", headers=headers)
        self.assertEqual(listed.status_code, 200)

        # PUT
        updated = self.client.put(
            f"/api/protected/items/{item_id}",
            json={"status": "monitoring"},
            headers=headers,
        )
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.get_json()["item"]["status"], "monitoring")

        # DELETE
        deleted = self.client.delete(f"/api/protected/items/{item_id}", headers=headers)
        self.assertEqual(deleted.status_code, 200)

        # Confirm UNAUTHORIZED_ACCESS alert was recorded
        alert = fetch_one(
            "SELECT * FROM threat_alerts WHERE threat_type = 'UNAUTHORIZED_ACCESS' AND ip_address = %s",
            ("10.1.0.20",),
        )
        self.assertIsNotNone(alert)

    def test_04_failed_login_and_bruteforce_autoblock(self) -> None:
        attacker_ip = "203.0.113.55"
        for i in range(1, 6):
            res = self.client.post(
                "/api/auth/login",
                json={"identifier": Config.ADMIN_EMAIL, "password": f"WrongPass{i}!"},
                headers={"X-Forwarded-For": attacker_ip},
            )
            self.assertEqual(res.status_code, 401)
            data = res.get_json()
            if i == 3:
                self.assertEqual(data["threat_detected"], "FAILED_LOGIN_THRESHOLD")
            if i == 5:
                self.assertEqual(data["threat_detected"], "BRUTE_FORCE_ATTACK")
                self.assertTrue(data["ip_blocked"])

        # 6th request must be blocked with HTTP 403
        blocked_res = self.client.post(
            "/api/auth/login",
            json={"identifier": Config.ADMIN_EMAIL, "password": "TestAdmin@2026!"},
            headers={"X-Forwarded-For": attacker_ip},
        )
        self.assertEqual(blocked_res.status_code, 403)

    def test_05_rate_limiting_and_sqli_abuse_detection(self) -> None:
        # SQLi abuse detection
        sqli = self.client.get(
            "/api/protected/items?q=' OR 1=1--",
            headers={"X-Forwarded-For": "10.1.0.40"},
        )
        self.assertEqual(sqli.status_code, 400)
        self.assertEqual(sqli.get_json()["threat_type"], "API_ABUSE")

        # Authenticated rate limit violation (configured to 6 req / 60s for tests)
        rl_ip = "10.1.0.50"
        token = self._login_admin(ip=rl_ip)
        headers = {"Authorization": f"Bearer {token}", "X-Forwarded-For": rl_ip}
        statuses = []
        for _ in range(8):
            r = self.client.get("/api/protected/items", headers=headers)
            statuses.append(r.status_code)
        self.assertIn(429, statuses)

    def test_06_email_alert_format_and_cooldown_dedup(self) -> None:
        mock_smtp = MagicMock()
        mock_smtp.__enter__.return_value = mock_smtp

        with patch.object(Config, "SMTP_APP_PASSWORD", "abcd1234efgh5678"), patch(
            "email_alert.smtplib.SMTP", return_value=mock_smtp
        ):
            first = email_service.send_security_alert(
                threat_type="BRUTE_FORCE_ATTACK",
                ip_address="198.51.100.99",
                endpoint="/api/auth/login",
                severity="critical",
                request_details="5 failed attempts detected",
                action_taken="IP auto-blocked for 30 minutes",
            )
            self.assertTrue(first["sent"])
            self.assertEqual(first["status"], "sent")
            sent_msg = mock_smtp.send_message.call_args[0][0]
            self.assertEqual(sent_msg["Subject"], "Security Alert – Suspicious Activity Detected")
            self.assertEqual(sent_msg["To"], "vaishnavi127716@gmail.com")
            self.assertIn("Vaishnavi", sent_msg.get_body(preferencelist=("plain",)).get_content())

            # Second identical alert inside cooldown must be suppressed
            second = email_service.send_security_alert(
                threat_type="BRUTE_FORCE_ATTACK",
                ip_address="198.51.100.99",
                endpoint="/api/auth/login",
                severity="critical",
                request_details="6 failed attempts detected",
                action_taken="IP remains blocked",
            )
            self.assertFalse(second["sent"])
            self.assertEqual(second["status"], "skipped_duplicate")

    def test_07_admin_overview_block_unblock_and_exports(self) -> None:
        token = self._login_admin(ip="10.1.0.90")
        headers = {"Authorization": f"Bearer {token}", "X-Forwarded-For": "10.1.0.90"}

        overview = self.client.get("/api/dashboard/overview", headers=headers)
        self.assertEqual(overview.status_code, 200)
        self.assertGreater(overview.get_json()["kpis"]["total_requests"], 0)

        # Manual block & unblock
        blk = self.client.post(
            "/api/blocked-ips",
            json={"ip_address": "192.0.2.155", "reason": "Manual test block", "duration_minutes": 15},
            headers=headers,
        )
        self.assertEqual(blk.status_code, 201)
        unblk = self.client.delete("/api/blocked-ips/192.0.2.155", headers=headers)
        self.assertEqual(unblk.status_code, 200)

        # Exports (CSV & PDF)
        with self.client.get("/api/reports/export/csv?type=alerts", headers=headers) as csv_res:
            self.assertEqual(csv_res.status_code, 200)
            self.assertIn("text/csv", csv_res.content_type)
            self.assertIn(b"threat_type", csv_res.data)

        with self.client.get("/api/reports/export/pdf", headers=headers) as pdf_res:
            self.assertEqual(pdf_res.status_code, 200)
            self.assertIn("application/pdf", pdf_res.content_type)
            self.assertTrue(pdf_res.data.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
