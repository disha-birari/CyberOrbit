import ipaddress
import json
import os
import subprocess
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from backend.response.firewall import FirewallAdapter


class NftablesFirewallAdapter(FirewallAdapter):
    """
    Linux nftables Firewall Adapter.
    Validates IP addresses strictly via ipaddress to prevent command injection,
    and executes OS commands ONLY when ENABLE_ACTIVE_CONTAINMENT=true.
    """

    def __init__(
        self,
        table_name: str = "inet filter",
        set_name: str = "cyberorbit_blocklist",
        active: Optional[bool] = None,
    ):
        self.table_name = table_name
        self.set_name = set_name
        self.active = (
            active
            if active is not None
            else os.getenv("ENABLE_ACTIVE_CONTAINMENT", "false").lower() == "true"
        )

    @property
    def adapter_name(self) -> str:
        return "NftablesFirewallAdapter"

    @staticmethod
    def _validate_ip(ip_str: str) -> str:
        parsed = ipaddress.ip_address(str(ip_str).strip())
        return str(parsed)

    def _run_or_dry_run(self, action: str, target: str, cmd_args: list[str], details: str) -> Dict[str, Any]:
        timestamp = datetime.now(timezone.utc).isoformat()
        cmd_str = " ".join(cmd_args)

        if not self.active:
            return {
                "action": action,
                "target": target,
                "status": "DRY_RUN",
                "command_executed": f"[DRY-RUN] {cmd_str}",
                "timestamp": timestamp,
                "details": f"{details} (Set ENABLE_ACTIVE_CONTAINMENT=true to apply on Linux nftables.)",
                "adapter": self.adapter_name,
            }

        subprocess.run(cmd_args, check=True, capture_output=True, text=True, timeout=5)
        return {
            "action": action,
            "target": target,
            "status": "EXECUTED",
            "command_executed": cmd_str,
            "timestamp": timestamp,
            "details": details,
            "adapter": self.adapter_name,
        }

    def block_ip(self, ip_address: str, duration_minutes: int = 60) -> Dict[str, Any]:
        valid_ip = self._validate_ip(ip_address)
        family, table = self.table_name.split(" ", 1)
        cmd = [
            "nft",
            "add",
            "element",
            family,
            table,
            self.set_name,
            f"{{ {valid_ip} timeout {max(1, int(duration_minutes))}m }}",
        ]
        return self._run_or_dry_run(
            "BLOCK_IP",
            valid_ip,
            cmd,
            f"Blocked {valid_ip} in nftables set {self.set_name} for {duration_minutes}m.",
        )

    def unblock_ip(self, ip_address: str) -> Dict[str, Any]:
        valid_ip = self._validate_ip(ip_address)
        family, table = self.table_name.split(" ", 1)
        cmd = ["nft", "delete", "element", family, table, self.set_name, f"{{ {valid_ip} }}"]
        return self._run_or_dry_run(
            "UNBLOCK_IP",
            valid_ip,
            cmd,
            f"Removed {valid_ip} from nftables set {self.set_name}.",
        )

    def isolate_host(self, host_identifier: str) -> Dict[str, Any]:
        valid_ip = self._validate_ip(host_identifier)
        return self.block_ip(valid_ip, duration_minutes=1440)

    def monitor_host(self, host_identifier: str) -> Dict[str, Any]:
        valid_ip = self._validate_ip(host_identifier)
        return {
            "action": "MONITOR_HOST",
            "target": valid_ip,
            "status": "DRY_RUN" if not self.active else "EXECUTED",
            "command_executed": f"tcpdump -i any host {valid_ip} -c 500",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "details": f"Packet capture monitor prepared for {valid_ip}.",
            "adapter": self.adapter_name,
        }


class WebhookNotifierAdapter:
    """
    Sends structured SOC escalation / containment notifications to Slack, Discord,
    Microsoft Teams, PagerDuty, or Email (SMTP) when configured.
    """

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        pagerduty_routing_key: Optional[str] = None,
        timeout_sec: int = 5,
    ):
        self.webhook_url = (
            webhook_url if webhook_url is not None else os.getenv("SOAR_WEBHOOK_URL", "")
        ).strip()
        self.pagerduty_routing_key = (
            pagerduty_routing_key
            if pagerduty_routing_key is not None
            else os.getenv("PAGERDUTY_ROUTING_KEY", "")
        ).strip()
        self.timeout_sec = timeout_sec

    def _format_webhook_payload(self, title: str, severity: str, details: Dict[str, Any]) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        lower_url = self.webhook_url.lower()
        if "discord.com" in lower_url or "discordapp.com" in lower_url:
            return {
                "content": f"**[CyberOrbit {severity}]** {title}",
                "embeds": [{"title": title, "description": json.dumps(details, indent=2)[:1800], "timestamp": ts}],
            }
        if "office.com" in lower_url or "webhook.office" in lower_url:
            return {
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "summary": f"[CyberOrbit {severity}] {title}",
                "themeColor": "D94B4B" if severity == "CRITICAL" else "D49B28",
                "title": f"[CyberOrbit {severity}] {title}",
                "text": json.dumps(details),
            }
        return {
            "text": f"[CyberOrbit {severity}] {title}",
            "severity": severity,
            "details": details,
            "timestamp": ts,
        }

    def notify(self, title: str, severity: str, details: Dict[str, Any]) -> Dict[str, Any]:
        payload = self._format_webhook_payload(title, severity, details)
        sent_channels = []

        if self.webhook_url:
            req = urllib.request.Request(
                self.webhook_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                sent_channels.append(f"webhook:{resp.status}")

        if self.pagerduty_routing_key:
            pd_payload = {
                "routing_key": self.pagerduty_routing_key,
                "event_action": "trigger",
                "payload": {
                    "summary": f"[CyberOrbit {severity}] {title}",
                    "source": "cyberorbit-soc",
                    "severity": "critical" if severity == "CRITICAL" else "error" if severity == "HIGH" else "warning",
                    "custom_details": details,
                },
            }
            req = urllib.request.Request(
                "https://events.pagerduty.com/v2/enqueue",
                data=json.dumps(pd_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                sent_channels.append(f"pagerduty:{resp.status}")

        smtp_host = os.getenv("SMTP_HOST", "").strip()
        email_to = os.getenv("ALERT_EMAIL_TO", "").strip()
        if smtp_host and email_to:
            import smtplib
            from email.message import EmailMessage

            msg = EmailMessage()
            msg["Subject"] = f"[CyberOrbit {severity}] {title}"
            msg["From"] = os.getenv("SMTP_FROM", "cyberorbit-soc@localhost")
            msg["To"] = email_to
            msg.set_content(json.dumps({"title": title, "severity": severity, "details": details}, indent=2))
            port = int(os.getenv("SMTP_PORT", "587"))
            with smtplib.SMTP(smtp_host, port, timeout=self.timeout_sec) as server:
                if os.getenv("SMTP_USER") and os.getenv("SMTP_PASS"):
                    server.starttls()
                    server.login(os.getenv("SMTP_USER", ""), os.getenv("SMTP_PASS", ""))
                server.send_message(msg)
            sent_channels.append("smtp")

        if not sent_channels:
            return {"sent": False, "mode": "dry_run", "payload": payload}
        return {"sent": True, "channels": sent_channels, "payload": payload}
