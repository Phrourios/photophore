"""Per-channel request builders and senders for alerts.

Each channel type is a small adapter: it builds the exact request (method,
host, path, headers, body) or the SMTP message, and a test checks that
request. Secrets are read from their *_file paths at send time, never from
the TOML. Every HTTP send goes through app/egress.py, which ledgers the call
with a url that holds no token or path. Email uses smtplib with implicit TLS
or STARTTLS, verifies the certificate, and writes its own ledger row through
egress.ledger().
"""
from __future__ import annotations

import contextlib
import hmac
import json
import smtplib
import ssl
import time
import uuid
from dataclasses import dataclass
from email.message import EmailMessage
from urllib.parse import quote, urlencode

from .. import config
from .channels import Channel, ChannelConfigError, Notice, parse_url
from .render import MAX_TEXT, MAX_TITLE, ascii_header, clean, render_template, slack_escape, teams_escape
from .secretfile import SecretFileError, read_secret_file


@dataclass
class Outbound:
    method: str
    host: str
    path: str
    headers: dict
    body: bytes
    scheme: str = "https"
    ledger_url: str = ""
    purpose: str = "alert channel"
    timeout: float = 8.0


def alert_notice(alert: dict) -> Notice:
    severity = clean(alert.get("severity", ""), 20)
    title = clean(alert.get("title", ""), MAX_TITLE)
    target = clean(alert.get("target", ""), MAX_TITLE)
    kind = clean(alert.get("kind", ""), 40)
    text = clean(f"[{severity}] {title} | {target}", MAX_TEXT)
    return Notice(text=text, title=title, severity=severity, target=target, kind=kind)


def digest_notice(total: int, high: int, medium: int) -> Notice:
    text = f"{total} more alerts: {high} high, {medium} medium; open the console"
    return Notice(text=clean(text, MAX_TEXT), title="Photophore alert digest",
                  severity="medium", target="", kind="digest")


def test_notice() -> Notice:
    return Notice(text="Photophore alert channel test", title="Photophore test alert",
                  severity="medium", target="", kind="test")


def _json(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _base_headers(extra: dict | None = None) -> dict:
    headers = {"User-Agent": "Photophore/1.0 (self-hosted)"}
    if extra:
        headers.update(extra)
    return headers


def _secret(path: str, field: str) -> str:
    return read_secret_file(path, field, 8192)


def _json_headers() -> dict:
    return _base_headers({"Content-Type": "application/json"})


def build_http(channel: Channel, notice: Notice) -> Outbound:
    """Build the exact outbound request for one HTTP channel."""
    ctype = channel.type
    opts = channel.options
    if ctype == "legacy":
        url = opts["url"]
        host, path = config.webhook_parts(url)
        name = (host or "").lower()
        if name == "ntfy.sh" or name.startswith("ntfy."):
            headers = _base_headers({
                "Content-Type": "text/plain; charset=utf-8",
                "Title": ascii_header(notice.title, 120),
                "Tags": notice.severity[:40],
            })
            return Outbound("POST", host, path, headers, notice.text.encode("utf-8"),
                            ledger_url=f"https://{host}/...", purpose="alert webhook")
        body = _json({"text": notice.text, "severity": notice.severity,
                      "title": notice.title, "target": notice.target})
        return Outbound("POST", host, path, _json_headers(), body,
                        ledger_url=f"https://{host}/...", purpose="alert webhook")

    if ctype in ("slack", "msteams"):
        url = _secret(opts["url_file"], f"channel {channel.name}: url_file")
        parts = config.webhook_parts(url)
        if not parts:
            raise ChannelConfigError(f"channel {channel.name}: url_file is not an https webhook URL")
        host, path = parts
        if ctype == "slack":
            body = _json({"text": slack_escape(notice.text)})
        else:
            card = {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": [{"type": "TextBlock", "text": teams_escape(notice.text), "wrap": True}],
            }
            body = _json({"type": "message", "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": card,
            }]})
        return Outbound("POST", host, path, _json_headers(), body,
                        ledger_url=f"https://{host}/...", purpose=f"alert {ctype}")

    if ctype == "telegram":
        token = _secret(opts["token_file"], f"channel {channel.name}: token_file")
        body = _json({"chat_id": opts["chat_id"], "text": notice.text,
                      "disable_web_page_preview": True})
        return Outbound("POST", "api.telegram.org", f"/bot{token}/sendMessage",
                        _json_headers(), body, ledger_url="https://api.telegram.org/...",
                        purpose="alert telegram")

    if ctype == "ntfy":
        parsed = parse_url(opts["server"])
        if parsed is None:
            raise ChannelConfigError(f"channel {channel.name}: server is invalid")
        scheme, host, base = parsed
        headers = _base_headers({
            "Content-Type": "text/plain; charset=utf-8",
            "Title": ascii_header(notice.title, 120),
            "Tags": notice.severity[:40],
        })
        if opts.get("token_file"):
            token = _secret(opts["token_file"], f"channel {channel.name}: token_file")
            headers["Authorization"] = f"Bearer {token}"
        path = f"{base}/{opts['topic']}" if base else f"/{opts['topic']}"
        return Outbound("POST", host, path, headers, notice.text.encode("utf-8"),
                        scheme=scheme, ledger_url=f"{scheme}://{host}/...",
                        purpose="alert ntfy")

    if ctype == "gotify":
        parsed = parse_url(opts["server"])
        if parsed is None:
            raise ChannelConfigError(f"channel {channel.name}: server is invalid")
        scheme, host, base = parsed
        token = _secret(opts["app_token_file"], f"channel {channel.name}: app_token_file")
        headers = _json_headers()
        headers["X-Gotify-Key"] = token
        priority = 8 if notice.severity == "high" else 5
        body = _json({"title": notice.title, "message": notice.text, "priority": priority})
        path = f"{base}/message" if base else "/message"
        return Outbound("POST", host, path, headers, body, scheme=scheme,
                        ledger_url=f"{scheme}://{host}/...", purpose="alert gotify")

    if ctype == "pushover":
        user_key = _secret(opts["user_key_file"], f"channel {channel.name}: user_key_file")
        app_token = _secret(opts["app_token_file"], f"channel {channel.name}: app_token_file")
        body = urlencode({"token": app_token, "user": user_key,
                          "title": notice.title, "message": notice.text}).encode("ascii")
        headers = _base_headers({"Content-Type": "application/x-www-form-urlencoded"})
        return Outbound("POST", "api.pushover.net", "/1/messages.json", headers, body,
                        ledger_url="https://api.pushover.net/...", purpose="alert pushover")

    if ctype == "matrix":
        parsed = parse_url(opts["homeserver"])
        if parsed is None:
            raise ChannelConfigError(f"channel {channel.name}: homeserver is invalid")
        scheme, host, base = parsed
        token = _secret(opts["access_token_file"],
                        f"channel {channel.name}: access_token_file")
        room = quote(opts["room_id"], safe="")
        txn = uuid.uuid4().hex
        headers = _json_headers()
        headers["Authorization"] = f"Bearer {token}"
        body = _json({"msgtype": "m.text", "body": notice.text})
        path = f"{base}/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"
        return Outbound("PUT", host, path, headers, body, scheme=scheme,
                        ledger_url=f"{scheme}://{host}/...", purpose="alert matrix")

    if ctype == "signal":
        parsed = parse_url(opts["api_url"], allow_local_http=True)
        if parsed is None:
            raise ChannelConfigError(f"channel {channel.name}: api_url is invalid")
        scheme, host, base = parsed
        payload = {"message": notice.text, "recipients": list(opts["recipients"])}
        if opts.get("number"):
            payload["number"] = opts["number"]
        path = f"{base}/v2/send" if base else "/v2/send"
        return Outbound("POST", host, path, _json_headers(), _json(payload), scheme=scheme,
                        ledger_url=f"{scheme}://{host}/...", purpose="alert signal")

    if ctype == "webhook":
        url = _secret(opts["url_file"], f"channel {channel.name}: url_file") if opts.get("url_file") else opts["url"]
        parts = config.webhook_parts(url)
        if not parts:
            raise ChannelConfigError(f"channel {channel.name}: webhook URL is not https without userinfo")
        host, path = parts
        fmt = opts.get("format", "json")
        if fmt == "text":
            headers = _base_headers({"Content-Type": "text/plain; charset=utf-8"})
            body = notice.text.encode("utf-8")
        elif fmt == "template":
            headers = _json_headers()
            body = render_template(opts["body"], {
                "text": notice.text, "title": notice.title, "severity": notice.severity,
                "target": notice.target, "kind": notice.kind,
            })
        else:
            headers = _json_headers()
            body = _json({"text": notice.text, "title": notice.title,
                          "severity": notice.severity, "target": notice.target})
        if opts.get("secret_file"):
            secret = _secret(opts["secret_file"], f"channel {channel.name}: secret_file")
            timestamp = str(int(time.time()))
            mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode("ascii") + body,
                           "sha256").hexdigest()
            headers["X-Photophore-Signature"] = f"t={timestamp},v1={mac}"
        return Outbound("POST", host, path, headers, body, scheme="https",
                        ledger_url=f"https://{host}/...", purpose="alert webhook")

    raise ChannelConfigError(f"channel {channel.name}: type {ctype} is not an HTTP channel")


def _default_smtp(host: str, port: int, ctx: ssl.SSLContext, timeout: float = 10.0):
    if port == 465:
        return smtplib.SMTP_SSL(host, port, context=ctx, timeout=timeout)
    server = smtplib.SMTP(host, port, timeout=timeout)
    server.ehlo()
    server.starttls(context=ctx)
    server.ehlo()
    return server


def _email_message(channel: Channel, notice: Notice) -> EmailMessage:
    opts = channel.options
    msg = EmailMessage()
    msg["Subject"] = clean(f"[{notice.severity}] {notice.title}", MAX_TITLE)
    msg["From"] = opts["sender"]
    msg["To"] = ", ".join(opts["to"])
    msg.set_content(notice.text)
    return msg


def send_email(conn, user_id, channel: Channel, notice: Notice,
               smtp_factory=None) -> tuple[bool, str]:
    """Send one plain-text email. Only port 465 (TLS) or 587 (STARTTLS)."""
    from .. import egress

    opts = channel.options
    host = opts["host"]
    port = opts["port"]
    ledger_url = f"smtp://{host}:{port}"
    if host not in config.EGRESS_ALLOWLIST:
        egress.ledger(conn, user_id, host, "alert email", method="SMTP", url=ledger_url,
                      status="refused", note=f"host not on allowlist: {host}")
        return False, "refused"
    if port not in (465, 587):
        return False, "config"
    try:
        msg = _email_message(channel, notice)
        password = ""
        if opts.get("username"):
            password = _secret(opts["password_file"],
                               f"channel {channel.name}: password_file")
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        factory = smtp_factory or _default_smtp
        server = factory(host, port, ctx)
        try:
            if opts.get("username"):
                server.login(opts["username"], password)
            server.send_message(msg)
        finally:
            with contextlib.suppress(Exception):
                server.quit()
    except Exception as exc:
        egress.ledger(conn, user_id, host, "alert email", method="SMTP", url=ledger_url,
                      status="error", note=type(exc).__name__, bytes_out=len(notice.text))
        return False, type(exc).__name__
    egress.ledger(conn, user_id, host, "alert email", method="SMTP", url=ledger_url,
                  status="ok", note=f"smtp {port}", bytes_out=len(notice.text))
    return True, f"smtp {port}"


def send_channel(conn, user_id, channel: Channel, notice: Notice,
                 client_factory=None, smtp_factory=None) -> tuple[bool, str]:
    """Send one notice through one channel. Returns (ok, note without secrets)."""
    if channel.type == "email":
        return send_email(conn, user_id, channel, notice, smtp_factory=smtp_factory)
    from .. import egress

    try:
        out = build_http(channel, notice)
    except (ChannelConfigError, SecretFileError) as exc:
        return False, f"config {type(exc).__name__}"
    try:
        resp = egress.fetch(
            conn, user_id, out.host, out.purpose, method=out.method, path=out.path,
            headers=out.headers, content=out.body, timeout=out.timeout,
            client_factory=client_factory, ledger_url=out.ledger_url,
            redact_error_note=True, scheme=out.scheme,
        )
    except Exception as exc:
        return False, type(exc).__name__
    if 200 <= resp.status_code < 300:
        return True, f"http {resp.status_code}"
    return False, f"http {resp.status_code}"
