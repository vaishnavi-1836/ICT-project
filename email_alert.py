"""Gmail SMTP Security Alert Module with cooldown deduplication and rich HTML templates."""

from __future__ import annotations

import logging
import smtplib
import threading
import time
from email.message import EmailMessage
from html import escape
from typing import Any

from config import Config
from database import utc_str

logger = logging.getLogger(__name__)


class EmailAlertService:
    """Dispatches critical cybersecurity alerts to the configured Admin Gmail via SMTP."""

    SUBJECT = "Security Alert – Suspicious Activity Detected"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Maps (threat_type, ip_address) -> last sent monotonic timestamp
        self._last_sent: dict[tuple[str, str], float] = {}

    def _is_duplicate_within_cooldown(self, threat_type: str, ip_address: str) -> bool:
        cooldown = max(0, int(Config.ALERT_EMAIL_COOLDOWN_SECONDS))
        if cooldown == 0:
            return False
        key = (threat_type, ip_address)
        now = time.monotonic()
        with self._lock:
            prev = self._last_sent.get(key)
            if prev is not None and (now - prev) < cooldown:
                return True
        return False

    def _mark_sent(self, threat_type: str, ip_address: str) -> None:
        with self._lock:
            self._last_sent[(threat_type, ip_address)] = time.monotonic()

    def build_message(
        self,
        *,
        threat_type: str,
        ip_address: str,
        request_details: str,
        action_taken: str,
        timestamp: str | None = None,
        severity: str = "high",
        endpoint: str = "N/A",
        subject_override: str | None = None,
    ) -> EmailMessage:
        """Construct a multipart plain-text + HTML email matching the project requirements."""
        ts = timestamp or f"{utc_str()} UTC"
        admin_name = Config.ADMIN_NAME
        recipient = Config.ADMIN_ALERT_EMAIL
        sender = Config.SMTP_EMAIL

        msg = EmailMessage()
        msg["Subject"] = subject_override or self.SUBJECT
        msg["From"] = f"API Threat Monitor <{sender}>"
        msg["To"] = recipient

        plain_body = (
            f"Dear {admin_name},\n\n"
            f"A critical security event has been detected by Secure API Access Monitoring & Threat Detection.\n\n"
            f"Admin Name        : {admin_name}\n"
            f"Threat Type       : {threat_type}\n"
            f"Severity          : {severity.upper()}\n"
            f"Suspicious IP     : {ip_address}\n"
            f"Date & Time       : {ts}\n"
            f"Endpoint          : {endpoint}\n"
            f"Request Details   : {request_details}\n"
            f"Security Action   : {action_taken}\n\n"
            f"Please review the Threat Alerts and Blocked IPs panels in your admin dashboard immediately.\n\n"
            f"Regards,\n"
            f"Secure API Access Monitoring & Threat Detection System"
        )
        msg.set_content(plain_body)

        sev_color = {
            "critical": "#D92D20",
            "high": "#EA580C",
            "medium": "#CA8A04",
            "low": "#2563EB",
        }.get(severity.lower(), "#351078")

        html_body = f"""\
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>{escape(self.SUBJECT)}</title></head>
<body style="margin:0;padding:24px;background:#F2ECFF;font-family:'Segoe UI',Arial,sans-serif;color:#1B0A3C;">
  <table width="100%" cellpadding="0" cellspacing="0" style="max-width:620px;margin:0 auto;background:#FFFFFF;border-radius:16px;overflow:hidden;border:1px solid #DDD0FF;">
    <tr>
      <td style="background:#351078;padding:22px 28px;border-bottom:4px solid #C6FF00;">
        <p style="margin:0;font-size:11px;letter-spacing:1.4px;text-transform:uppercase;color:#C6FF00;font-weight:700;">
          Secure API Access Monitoring &amp; Threat Detection
        </p>
        <h1 style="margin:6px 0 0;font-size:20px;color:#FFFFFF;">
          Security Alert – Suspicious Activity Detected
        </h1>
      </td>
    </tr>
    <tr>
      <td style="padding:26px 28px;">
        <p style="margin:0 0 14px;font-size:15px;">Hello <strong>{escape(admin_name)}</strong>,</p>
        <p style="margin:0 0 18px;font-size:14px;color:#4C3B6E;line-height:1.6;">
          Automated threat monitoring flagged suspicious API activity requiring your attention.
        </p>
        <table width="100%" cellpadding="10" cellspacing="0" style="border-collapse:collapse;font-size:13px;border:1px solid #E8DFFF;border-radius:10px;overflow:hidden;">
          <tr style="background:#F8F5FF;">
            <td style="width:36%;font-weight:700;color:#351078;border-bottom:1px solid #E8DFFF;">Admin Name</td>
            <td style="border-bottom:1px solid #E8DFFF;">{escape(admin_name)}</td>
          </tr>
          <tr>
            <td style="font-weight:700;color:#351078;border-bottom:1px solid #E8DFFF;">Threat Type</td>
            <td style="border-bottom:1px solid #E8DFFF;"><strong>{escape(threat_type)}</strong></td>
          </tr>
          <tr style="background:#F8F5FF;">
            <td style="font-weight:700;color:#351078;border-bottom:1px solid #E8DFFF;">Severity</td>
            <td style="border-bottom:1px solid #E8DFFF;">
              <span style="display:inline-block;padding:3px 10px;border-radius:999px;background:{sev_color};color:#FFFFFF;font-weight:700;font-size:11px;">
                {escape(severity.upper())}
              </span>
            </td>
          </tr>
          <tr>
            <td style="font-weight:700;color:#351078;border-bottom:1px solid #E8DFFF;">Suspicious IP Address</td>
            <td style="border-bottom:1px solid #E8DFFF;font-family:Consolas,monospace;">{escape(ip_address)}</td>
          </tr>
          <tr style="background:#F8F5FF;">
            <td style="font-weight:700;color:#351078;border-bottom:1px solid #E8DFFF;">Date and Time</td>
            <td style="border-bottom:1px solid #E8DFFF;">{escape(ts)}</td>
          </tr>
          <tr>
            <td style="font-weight:700;color:#351078;border-bottom:1px solid #E8DFFF;">Endpoint</td>
            <td style="border-bottom:1px solid #E8DFFF;font-family:Consolas,monospace;">{escape(endpoint)}</td>
          </tr>
          <tr style="background:#F8F5FF;">
            <td style="font-weight:700;color:#351078;border-bottom:1px solid #E8DFFF;">Request Details</td>
            <td style="border-bottom:1px solid #E8DFFF;line-height:1.5;">{escape(request_details)}</td>
          </tr>
          <tr>
            <td style="font-weight:700;color:#351078;">Security Action Taken</td>
            <td style="font-weight:600;color:#14532D;">{escape(action_taken)}</td>
          </tr>
        </table>
        <p style="margin:20px 0 0;font-size:12px;color:#6B5B8E;">
          This automated alert was sent to {escape(recipient)}. Duplicate alerts for the same IP and threat type are suppressed for {Config.ALERT_EMAIL_COOLDOWN_SECONDS}s.
        </p>
      </td>
    </tr>
  </table>
</body>
</html>
"""
        msg.add_alternative(html_body, subtype="html")
        return msg

    def send_security_alert(
        self,
        *,
        threat_type: str,
        ip_address: str,
        request_details: str,
        action_taken: str,
        timestamp: str | None = None,
        severity: str = "high",
        endpoint: str = "N/A",
        force: bool = False,
    ) -> dict[str, Any]:
        """Attempt to send an alert email and return structured delivery status."""
        if not force and threat_type not in Config.CRITICAL_EMAIL_EVENTS:
            return {"sent": False, "status": "not_required", "error": None}

        if not force and self._is_duplicate_within_cooldown(threat_type, ip_address):
            logger.info("Suppressed duplicate alert email for %s (%s)", threat_type, ip_address)
            return {
                "sent": False,
                "status": "skipped_duplicate",
                "error": f"Duplicate suppressed within {Config.ALERT_EMAIL_COOLDOWN_SECONDS}s cooldown",
            }

        if not Config.smtp_is_configured():
            return {
                "sent": False,
                "status": "not_configured",
                "error": "SMTP_APP_PASSWORD is not set in .env (Gmail App Password required)",
            }

        msg = self.build_message(
            threat_type=threat_type,
            ip_address=ip_address,
            request_details=request_details,
            action_taken=action_taken,
            timestamp=timestamp,
            severity=severity,
            endpoint=endpoint,
        )

        try:
            with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=12) as server:
                server.ehlo()
                if Config.SMTP_USE_TLS:
                    server.starttls()
                    server.ehlo()
                server.login(Config.SMTP_EMAIL, Config.SMTP_APP_PASSWORD)
                server.send_message(msg)
            self._mark_sent(threat_type, ip_address)
            logger.info("Security alert email sent to %s for %s (%s)", Config.ADMIN_ALERT_EMAIL, threat_type, ip_address)
            return {"sent": True, "status": "sent", "error": None}
        except Exception as exc:
            logger.warning("Failed to send security alert email: %s", exc)
            return {"sent": False, "status": "failed", "error": str(exc)[:240]}

    def send_test_email(self, admin_ip: str = "127.0.0.1") -> dict[str, Any]:
        """Manually triggered Gmail SMTP connectivity check from the admin dashboard."""
        return self.send_security_alert(
            threat_type="UNUSUAL_API_ACTIVITY",
            ip_address=admin_ip,
            endpoint="/api/admin/email-test",
            severity="low",
            request_details="Manual SMTP verification test triggered by Admin from dashboard.",
            action_taken="No blocking applied — diagnostic email delivery check.",
            force=True,
        )


email_service = EmailAlertService()
