from __future__ import annotations

import json
import smtplib
import time
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from typing import Dict, Tuple

import requests
from rich.console import Console

from .config import AlertConfig

console = Console()


class AlertManager:
    def __init__(self, config: AlertConfig):
        self.config = config
        # Slack and email can take seconds. One worker thread sends them, so packets are not missed.
        self._outbox = ThreadPoolExecutor(max_workers=1)
        self._last_sent: Dict[Tuple[str, str], float] = {}
        self._held_back: Dict[Tuple[str, str], int] = {}

    def send(self, title: str, payload: Dict[str, object]) -> None:
        self._log_to_console(title, payload)
        email = self.config.email_from and self.config.email_to
        if not (self.config.slack_webhook or email) or not self._may_notify(payload):
            return
        if self.config.slack_webhook:
            self._outbox.submit(self._send_slack, title, payload)
        if email:
            self._outbox.submit(self._send_email, title, payload)

    def close(self) -> None:
        """Wait until the last messages are sent."""
        self._outbox.shutdown(wait=True)

    def _may_notify(self, payload: Dict[str, object]) -> bool:
        """At most one message per sender and detector every `notify_every_s`: a flood has thousands of flows."""
        key = (str(payload.get("detector", "")), str(payload.get("flow", {}).get("src_ip", "")))
        now = time.monotonic()
        last = self._last_sent.get(key)
        if last is not None and now - last < self.config.notify_every_s:
            self._held_back[key] = self._held_back.get(key, 0) + 1
            return False
        self._last_sent[key] = now
        payload["alerts_not_sent_since_last_message"] = self._held_back.pop(key, 0)
        return True

    def _log_to_console(self, title: str, payload: Dict[str, object]) -> None:
        console.log(f"[bold red]{title}[/bold red] {json.dumps(payload, default=str)}")

    def _send_slack(self, title: str, payload: Dict[str, object]) -> None:
        try:
            requests.post(
                self.config.slack_webhook,
                json={
                    "text": f"*{title}*\n```{json.dumps(payload, indent=2, default=str)}```"
                },
                timeout=5,
            )
        except requests.RequestException as exc:
            console.log(f"[yellow]Slack alert failed:[/] {exc}")

    def _send_email(self, title: str, payload: Dict[str, object]) -> None:
        if not (self.config.smtp_server and self.config.smtp_port):
            console.log("[yellow]Skipping email alert; SMTP not configured[/]")
            return
        msg = EmailMessage()
        msg["Subject"] = title
        msg["From"] = self.config.email_from
        msg["To"] = self.config.email_to
        msg.set_content(json.dumps(payload, indent=2, default=str))
        try:
            with smtplib.SMTP(self.config.smtp_server, self.config.smtp_port, timeout=10) as smtp:
                if self.config.smtp_username and self.config.smtp_password:
                    smtp.starttls()
                    smtp.login(self.config.smtp_username, self.config.smtp_password)
                smtp.send_message(msg)
        except OSError as exc:  # server not reachable, or any SMTP error
            console.log(f"[yellow]Email alert failed:[/] {exc}")

