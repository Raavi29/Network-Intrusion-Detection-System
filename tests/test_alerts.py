import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from src.alerts import AlertManager
from src.config import AlertConfig


def event(src="203.0.113.9", detector="port scan"):
    return {"label": "malicious", "detector": detector, "flow": {"src_ip": src}}


def test_slack_gets_one_message_per_sender_and_detector():
    received = []

    class FakeSlack(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["text"])
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), FakeSlack)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    alerts = AlertManager(AlertConfig(slack_webhook=f"http://127.0.0.1:{server.server_port}/hook", email_from=None, email_to=None))
    for _ in range(500):  # a flood
        alerts.send("IDS Alert", event())
    alerts.send("IDS Alert", event(src="198.51.100.4"))
    alerts.send("IDS Alert", event(detector="model"))
    alerts.close()
    server.shutdown()
    assert len(received) == 3
    assert "203.0.113.9" in received[0] and "198.51.100.4" in received[1]


def test_the_next_message_says_how_many_were_held_back(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr("src.alerts.time.monotonic", lambda: clock[0])
    alerts = AlertManager(AlertConfig(slack_webhook="http://unused", notify_every_s=300))
    assert alerts._may_notify(event())
    assert not alerts._may_notify(event())
    assert not alerts._may_notify(event())
    clock[0] = 301
    later = event()
    assert alerts._may_notify(later)
    assert later["alerts_not_sent_since_last_message"] == 2


def test_an_unreachable_mail_server_does_not_stop_the_detector():
    # Regression: "connection refused" is not an SMTPException, so it used to end the program.
    config = AlertConfig(slack_webhook=None, email_from="ids@example.com", email_to="me@example.com",
                         smtp_server="127.0.0.1", smtp_port=1)
    AlertManager(config)._send_email("IDS Alert", event())


def test_email_is_sent(monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            self.log = [("connect", host, port)]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            sent.append(self.log)

        def starttls(self):
            self.log.append("starttls")

        def login(self, user, password):
            self.log.append(("login", user))

        def send_message(self, msg):
            self.log.append((msg["To"], msg["Subject"], "port scan" in msg.get_content()))

    monkeypatch.setattr("src.alerts.smtplib.SMTP", FakeSMTP)
    config = AlertConfig(slack_webhook=None, email_from="ids@example.com", email_to="me@example.com",
                         smtp_server="mail.example.com", smtp_port=587, smtp_username="ids", smtp_password="x")
    alerts = AlertManager(config)
    alerts.send("IDS Alert", event())
    alerts.close()
    assert sent == [[("connect", "mail.example.com", 587), "starttls", ("login", "ids"), ("me@example.com", "IDS Alert", True)]]
