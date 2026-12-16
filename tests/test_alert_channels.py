"""Alert channels: config checks, exact requests, escaping, routing, rate limits,
digest, secrets never in notes or the ledger, CLI and admin page.
"""
import hashlib
import hmac
import importlib.util
import json
import ssl
from pathlib import Path

import pytest

from app import alert_channels, alerts, config, db as dbmod, findings
from app import platform_store as store
from tests.conftest import csrf_of
from tests.test_platform_admin import add, make_sensor

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "SUPERSECRETTOKEN987654"


def _secret(tmp_path, name, value, mode=0o600):
    p = tmp_path / name
    p.write_text(value)
    p.chmod(mode)
    return str(p)


def _config(tmp_path, text, mode=0o640, name="alerts.toml"):
    p = tmp_path / name
    p.write_text(text)
    p.chmod(mode)
    return str(p)


@pytest.fixture()
def allow(monkeypatch):
    monkeypatch.setattr(config, "EGRESS_ALLOWLIST", dict(config.EGRESS_ALLOWLIST))
    monkeypatch.setattr(config, "ALERT_WEBHOOK", "")
    monkeypatch.setattr(config, "ALERT_CHANNELS", "")


def _found(conn, severity="high", target="192.168.1.10:9090", title="llama-swap found, auth none",
           kind="ai.exposure", ts=None):
    sensor = store.active_sensor(conn, "scanner-1") or make_sensor(conn)
    return add(conn, sensor, kind, severity, target, title,
               {"service": "llama-swap", "auth": "none", "finding": "no-auth"}, ts=ts)


class _Response:
    status_code = 204
    content = b""


class _Client:
    calls: list = []
    status = 204

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, url, **kwargs):
        _Client.calls.append((method, url, kwargs))
        resp = _Response()
        resp.status_code = _Client.status
        return resp


class _BoomClient(_Client):
    def request(self, method, url, **kwargs):
        _Client.calls.append((method, url, kwargs))
        raise RuntimeError(f"connect failed for {url}")


def _admin_id(conn):
    return conn.execute("SELECT id FROM users WHERE is_admin=1").fetchone()[0]


def _send(admin_client, monkeypatch, tmp_path, toml, client=None, smtp_factory=None):
    conn = dbmod.get_conn()
    path = _config(tmp_path, toml)
    monkeypatch.setattr(config, "ALERT_CHANNELS", path)
    _found(conn)
    findings.derive(conn)
    _Client.calls.clear()
    result = alerts.deliver_pending(conn, _admin_id(conn),
                                    client_factory=client or _Client,
                                    smtp_factory=smtp_factory)
    return conn, result


def _single_notice(channel, notice=None):
    out = alert_channels.build_http(channel, notice or alert_channels.test_notice())
    return out


# --- config file and secret file checks -------------------------------------

def test_config_file_mode_rules(allow, tmp_path):
    body = 'channels = []\n'
    ok = _config(tmp_path, body, mode=0o640)
    assert alert_channels.load_channels(ok) == []
    ok600 = _config(tmp_path, body, mode=0o600, name="a600.toml")
    assert alert_channels.load_channels(ok600) == []
    for mode in (0o644, 0o660, 0o604, 0o664, 0o666):
        p = _config(tmp_path, body, mode=mode, name=f"bad{mode:o}.toml")
        with pytest.raises(alert_channels.ChannelConfigError, match="0640 or stricter"):
            alert_channels.load_channels(p)
    link = tmp_path / "link.toml"
    link.symlink_to(ok)
    with pytest.raises(alert_channels.ChannelConfigError, match="symlink"):
        alert_channels.load_channels(str(link))


def test_unknown_key_with_inline_secret_is_refused(allow, tmp_path):
    p = _config(tmp_path, '[[channels]]\nname="x"\ntype="slack"\nurl="https://hooks.slack.com/x"\n')
    with pytest.raises(alert_channels.ChannelConfigError, match="unknown keys url"):
        alert_channels.load_channels(p)


def test_url_secret_file_mode_is_checked(allow, tmp_path):
    secret = _secret(tmp_path, "slack.url", "https://hooks.slack.com/services/1/tok", mode=0o640)
    p = _config(tmp_path, f'[[channels]]\nname="ops"\ntype="slack"\nurl_file="{secret}"\n')
    with pytest.raises(alert_channels.SecretFileError, match="0600 or stricter"):
        alert_channels.load_channels(p)


def test_http_is_refused_except_for_a_local_signal_url(allow, tmp_path):
    public = '[[channels]]\nname="sig"\ntype="signal"\napi_url="http://192.0.2.10:8080"\nrecipients=["+15550001"]\n'
    with pytest.raises(alert_channels.ChannelConfigError, match="loopback or private"):
        alert_channels.load_channels(_config(tmp_path, public, name="pub.toml"))
    local = '[[channels]]\nname="sig"\ntype="signal"\napi_url="http://127.0.0.1:8080"\nrecipients=["+15550001"]\n'
    channels = alert_channels.load_channels(_config(tmp_path, local, name="loc.toml"))
    assert channels[0].hosts == ("127.0.0.1:8080",)
    assert config.EGRESS_ALLOWLIST["127.0.0.1:8080"].startswith("alert channel sig")
    out = _single_notice(channels[0])
    assert out.scheme == "http" and out.ledger_url.startswith("http://127.0.0.1:8080/...")


def test_egress_refuses_http_to_a_non_local_host(allow, client):
    from app import egress
    from tests.helpers import make_user

    conn = dbmod.get_conn()
    user = make_user(conn, "probe-http")
    config.EGRESS_ALLOWLIST["198.51.100.5"] = "test"
    with pytest.raises(egress.EgressRefused, match="loopback or a private address"):
        egress.fetch(conn, user["id"], "198.51.100.5", "test", scheme="http")
    row = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert row["status"] == "refused"


# --- exact requests per channel type ----------------------------------------

def test_webhook_default_json_body_and_sanitized_text(allow, tmp_path):
    url = f"https://hooks.example.test/alert?token={TOKEN}"
    secret = _secret(tmp_path, "w.url", url)
    toml = f'[[channels]]\nname="ops"\ntype="webhook"\nurl_file="{secret}"\n'
    config.EGRESS_ALLOWLIST["hooks.example.test"] = "test"
    ch = alert_channels.load_channels(_config(tmp_path, toml))[0]
    note = alert_channels.alert_notice({
        "severity": "high", "title": "@everyone <script>\nnext\x07", "target": "192.168.1.10",
        "kind": "ai.exposure"})
    out = alert_channels.build_http(ch, note)
    assert out.method == "POST" and out.host == "hooks.example.test"
    assert out.path == f"/alert?token={TOKEN}"
    assert out.ledger_url == "https://hooks.example.test/..."
    assert out.headers["Content-Type"] == "application/json"
    assert "X-Photophore-Signature" not in out.headers
    body = json.loads(out.body)
    assert set(body) == {"text", "title", "severity", "target"}
    assert "\n" not in body["text"] and "\x07" not in body["text"]
    assert "<script>" in body["text"]


def test_webhook_text_format_and_inline_url(allow, tmp_path):
    toml = ('[[channels]]\nname="plain"\ntype="webhook"\n'
            'url="https://hooks.example.test/plain"\nformat="text"\n')
    config.EGRESS_ALLOWLIST["hooks.example.test"] = "test"
    ch = alert_channels.load_channels(_config(tmp_path, toml))[0]
    note = alert_channels.test_notice()
    out = alert_channels.build_http(ch, note)
    assert out.headers["Content-Type"] == "text/plain; charset=utf-8"
    assert out.body == note.text.encode("utf-8")
    assert out.path == "/plain"


def test_webhook_template_format_escapes_values(allow, tmp_path):
    body = ('{"content": "[{{severity}}] {{title}} | {{target}}", '
            '"extra": {"kind": "{{kind}}", "text": "{{text}}"}}')
    toml = ('[[channels]]\nname="tpl"\ntype="webhook"\n'
            'url="https://hooks.example.test/event"\nformat="template"\n'
            f'body = {json.dumps(body)}\n')
    config.EGRESS_ALLOWLIST["hooks.example.test"] = "test"
    ch = alert_channels.load_channels(_config(tmp_path, toml))[0]
    note = alert_channels.alert_notice({
        "severity": "high", "title": 'quote " and \\ slash', "target": "host", "kind": "k"})
    out = alert_channels.build_http(ch, note)
    payload = json.loads(out.body)
    assert payload["content"] == f"[high] {note.title} | host"
    assert payload["extra"]["kind"] == "k"
    assert payload["extra"]["text"] == note.text


def test_webhook_template_config_refuses_bad_placeholders_and_body(allow, tmp_path):
    base = ('[[channels]]\nname="tpl"\ntype="webhook"\n'
            'url="https://hooks.example.test/event"\n')
    cases = [
        ('format="template"\nbody = \'{"text": "{{unknown}}"}\'\n', "unknown placeholder"),
        ('format="template"\nbody = \'{"text": "{{text}}"\'\n', "not valid JSON"),
        ('format="template"\nbody = \'{"text": {{text}}}\'\n', "not valid JSON"),
        ('format="json"\nbody = \'{"text": "x"}\'\n', "needs format template"),
        ('format="template"\n', "needs body"),
        ('format="xml"\n', "format must be one of"),
    ]
    for i, (extra, message) in enumerate(cases):
        with pytest.raises(alert_channels.ChannelConfigError, match=message):
            alert_channels.load_channels(_config(tmp_path, base + extra, name=f"bad{i}.toml"))


def test_webhook_url_rules_refuse_http_userinfo_and_duplicate_url(allow, tmp_path):
    cases = [
        ('url="http://hooks.example.test/x"\n', "https URL"),
        ('url="https://user:pass@hooks.example.test/x"\n', "without userinfo"),
        ('url="https://hooks.example.test/x"\nurl_file="/tmp/other"\n', "exactly one"),
        ('format="text"\n', "exactly one"),
    ]
    for i, (extra, message) in enumerate(cases):
        toml = f'[[channels]]\nname="w"\ntype="webhook"\n{extra}'
        with pytest.raises(alert_channels.ChannelConfigError, match=message):
            alert_channels.load_channels(_config(tmp_path, toml, name=f"wbad{i}.toml"))


def test_unknown_channel_type_is_refused(allow, tmp_path):
    secret = _secret(tmp_path, "old.url", "https://example.test/hook")
    toml = f'[[channels]]\nname="old"\ntype="sms"\nurl_file="{secret}"\n'
    with pytest.raises(alert_channels.ChannelConfigError, match="unknown type"):
        alert_channels.load_channels(_config(tmp_path, toml))


def test_slack_request_escapes_mentions(allow, tmp_path):
    secret = _secret(tmp_path, "s.url", f"https://hooks.slack.com/services/T/B/{TOKEN}")
    toml = f'[[channels]]\nname="ops"\ntype="slack"\nurl_file="{secret}"\n'
    config.EGRESS_ALLOWLIST["hooks.slack.com"] = "test"
    ch = alert_channels.load_channels(_config(tmp_path, toml))[0]
    note = alert_channels.alert_notice({
        "severity": "high", "title": "<!channel> & <b>", "target": "x", "kind": "k"})
    out = alert_channels.build_http(ch, note)
    body = json.loads(out.body)
    assert "<!" not in body["text"]
    assert "&lt;!channel&gt; &amp; &lt;b&gt;" in body["text"]
    assert out.ledger_url == "https://hooks.slack.com/..."


def test_msteams_adaptive_card_escapes(allow, tmp_path):
    secret = _secret(tmp_path, "t.url", f"https://example.logic.azure.com/workflows/{TOKEN}")
    toml = f'[[channels]]\nname="ops"\ntype="msteams"\nurl_file="{secret}"\n'
    config.EGRESS_ALLOWLIST["example.logic.azure.com"] = "test"
    ch = alert_channels.load_channels(_config(tmp_path, toml))[0]
    note = alert_channels.alert_notice({
        "severity": "high", "title": "<b>[link](http://x)</b>", "target": "x", "kind": "k"})
    out = alert_channels.build_http(ch, note)
    body = json.loads(out.body)
    assert body["type"] == "message"
    att = body["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    text = att["content"]["body"][0]["text"]
    assert "<b>" not in text
    assert "\\[link\\]" in text


def test_telegram_token_only_in_path_never_in_ledger(admin_client, monkeypatch, tmp_path, allow):
    secret = _secret(tmp_path, "tg.token", TOKEN)
    toml = (f'[[channels]]\nname="tg"\ntype="telegram"\ntoken_file="{secret}"\n'
            'chat_id="-100123"\n')
    config.EGRESS_ALLOWLIST["api.telegram.org"] = "test"
    conn, result = _send(admin_client, monkeypatch, tmp_path, toml)
    assert result == {"pending": 1, "sent": 1, "failed": 0}
    method, url, kwargs = _Client.calls[0]
    assert method == "POST" and url == f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    body = json.loads(kwargs["content"])
    assert body["chat_id"] == "-100123" and "parse_mode" not in body
    ledger = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert ledger["status"] == "ok" and ledger["host"] == "api.telegram.org"
    assert TOKEN not in (ledger["url"] or "") and TOKEN not in (ledger["note"] or "")
    assert ledger["url"] == "https://api.telegram.org/..."
    row = conn.execute("SELECT delivery_note FROM alerts").fetchone()
    assert TOKEN not in (row[0] or "")


def test_ntfy_bearer_token_and_headers(allow, tmp_path):
    secret = _secret(tmp_path, "ntfy.token", TOKEN)
    toml = (f'[[channels]]\nname="n"\ntype="ntfy"\nserver="https://ntfy.sh"\n'
            f'topic="my-topic"\ntoken_file="{secret}"\n')
    config.EGRESS_ALLOWLIST["ntfy.sh"] = "test"
    ch = alert_channels.load_channels(_config(tmp_path, toml))[0]
    out = alert_channels.build_http(ch, alert_channels.test_notice())
    assert out.path == "/my-topic"
    assert out.headers["Authorization"] == f"Bearer {TOKEN}"
    assert out.headers["Tags"] == "medium"
    assert out.ledger_url == "https://ntfy.sh/..."


def test_gotify_header_and_body(allow, tmp_path):
    secret = _secret(tmp_path, "gotify.token", TOKEN)
    toml = (f'[[channels]]\nname="g"\ntype="gotify"\nserver="https://gotify.example.test"\n'
            f'app_token_file="{secret}"\n')
    config.EGRESS_ALLOWLIST["gotify.example.test"] = "test"
    ch = alert_channels.load_channels(_config(tmp_path, toml))[0]
    out = alert_channels.build_http(ch, alert_channels.test_notice())
    assert out.path == "/message"
    assert out.headers["X-Gotify-Key"] == TOKEN
    assert json.loads(out.body)["message"] == "Photophore alert channel test"
    assert out.ledger_url == "https://gotify.example.test/..."


def test_pushover_form_body_and_redacted_ledger(admin_client, monkeypatch, tmp_path, allow):
    user_key = _secret(tmp_path, "po.user", "USERKEY111")
    app_token = _secret(tmp_path, "po.app", TOKEN)
    toml = (f'[[channels]]\nname="po"\ntype="pushover"\nuser_key_file="{user_key}"\n'
            f'app_token_file="{app_token}"\n')
    config.EGRESS_ALLOWLIST["api.pushover.net"] = "test"
    conn, result = _send(admin_client, monkeypatch, tmp_path, toml, client=_BoomClient)
    assert result["failed"] == 1
    body = _Client.calls[0][2]["content"].decode()
    assert "token=" + TOKEN in body and "user=USERKEY111" in body
    ledger = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert ledger["status"] == "error" and ledger["note"] == "RuntimeError"
    assert ledger["url"] == "https://api.pushover.net/..."
    assert TOKEN not in (ledger["url"] + (ledger["note"] or ""))
    note = conn.execute("SELECT delivery_note FROM alerts").fetchone()[0]
    assert TOKEN not in (note or "")


def test_matrix_put_path_and_body(allow, tmp_path):
    secret = _secret(tmp_path, "mx.token", TOKEN)
    toml = (f'[[channels]]\nname="mx"\ntype="matrix"\nhomeserver="https://matrix.example.test"\n'
            f'access_token_file="{secret}"\nroom_id="!room:example.test"\n')
    config.EGRESS_ALLOWLIST["matrix.example.test"] = "test"
    ch = alert_channels.load_channels(_config(tmp_path, toml))[0]
    note = alert_channels.alert_notice({
        "severity": "medium", "title": "**bold** <script>", "target": "t", "kind": "k"})
    out = alert_channels.build_http(ch, note)
    assert out.method == "PUT"
    assert out.path.startswith("/_matrix/client/v3/rooms/%21room%3Aexample.test/send/m.room.message/")
    assert out.headers["Authorization"] == f"Bearer {TOKEN}"
    assert json.loads(out.body) == {"msgtype": "m.text", "body": note.text}
    assert out.ledger_url == "https://matrix.example.test/..."


def test_signal_local_bridge_request(admin_client, monkeypatch, tmp_path, allow):
    toml = ('[[channels]]\nname="sig"\ntype="signal"\napi_url="http://127.0.0.1:8080"\n'
            'number="+15550000"\nrecipients=["+15550001","+15550002"]\n')
    config.EGRESS_ALLOWLIST["127.0.0.1:8080"] = "test"
    conn, result = _send(admin_client, monkeypatch, tmp_path, toml)
    assert result["sent"] == 1
    method, url, kwargs = _Client.calls[0]
    assert method == "POST" and url == "http://127.0.0.1:8080/v2/send"
    body = json.loads(kwargs["content"])
    assert body["recipients"] == ["+15550001", "+15550002"] and body["number"] == "+15550000"
    ledger = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert ledger["host"] == "127.0.0.1:8080" and ledger["status"] == "ok"


def test_webhook_hmac_signature_and_verification(admin_client, monkeypatch, tmp_path, allow):
    secret_value = "hmac-secret-value"
    secret = _secret(tmp_path, "wh.secret", secret_value)
    toml = (f'[[channels]]\nname="wh"\ntype="webhook"\nurl="https://hooks.example.test/alert"\n'
            f'secret_file="{secret}"\n')
    connection, result = _send(admin_client, monkeypatch, tmp_path, toml)
    assert result["sent"] == 1
    method, url, kwargs = _Client.calls[0]
    assert method == "POST" and url == "https://hooks.example.test/alert"
    body = kwargs["content"]
    header = kwargs["headers"]["X-Photophore-Signature"]
    parts = dict(p.split("=", 1) for p in header.split(","))
    t, v1 = parts["t"], parts["v1"]
    expected = hmac.new(secret_value.encode(), f"{t}.".encode("ascii") + body,
                        hashlib.sha256).hexdigest()
    assert hmac.compare_digest(v1, expected)
    # Receiver snippet with the replay window: reject a stale timestamp.
    now = __import__("time").time()
    assert abs(now - int(t)) < 300
    stale = str(int(now) - 301)
    stale_v1 = hmac.new(secret_value.encode(), f"{stale}.".encode("ascii") + body,
                        hashlib.sha256).hexdigest()
    assert not (abs(now - int(stale)) <= 300 and stale_v1 == v1)
    ledger = connection.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert ledger["url"] == "https://hooks.example.test/..." and secret_value not in ledger["url"]


def test_email_implicit_tls_verifies_and_ledgers(admin_client, monkeypatch, tmp_path, allow):
    pw = _secret(tmp_path, "mail.pw", TOKEN)
    toml = (f'[[channels]]\nname="mail"\ntype="email"\nhost="smtp.example.test"\nport=465\n'
            f'from="alerts@example.test"\nto=["ops@example.test"]\nusername="alerts@example.test"\n'
            f'password_file="{pw}"\n')
    seen = {}

    class FakeSMTP:
        def __init__(self, host, port, ctx):
            seen.update(host=host, port=port, ctx=ctx)

        def login(self, user, password):
            seen["login"] = (user, password)

        def send_message(self, msg):
            seen["subject"] = msg["Subject"]
            seen["body"] = msg.get_content()

        def quit(self):
            seen["quit"] = True

    def factory(host, port, ctx):
        return FakeSMTP(host, port, ctx)

    conn, result = _send(admin_client, monkeypatch, tmp_path, toml, smtp_factory=factory)
    assert result == {"pending": 1, "sent": 1, "failed": 0}
    assert seen["host"] == "smtp.example.test" and seen["port"] == 465
    assert isinstance(seen["ctx"], ssl.SSLContext)
    assert seen["ctx"].verify_mode == ssl.CERT_REQUIRED and seen["ctx"].check_hostname
    assert seen["login"] == ("alerts@example.test", TOKEN)
    assert "llama-swap found" in seen["body"]
    assert "llama-swap found" in seen["subject"]
    ledger = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert ledger["purpose"] == "alert email" and ledger["method"] == "SMTP"
    assert ledger["status"] == "ok" and ledger["host"] == "smtp.example.test"
    assert ledger["url"] == "smtp://smtp.example.test:465"
    assert TOKEN not in (ledger["note"] or "") and TOKEN not in json.dumps(dict(ledger))


def test_email_starttls_587_and_error_hides_password(admin_client, monkeypatch, tmp_path, allow):
    pw = _secret(tmp_path, "mail2.pw", TOKEN)
    toml = (f'[[channels]]\nname="mail"\ntype="email"\nhost="smtp.example.test"\nport=587\n'
            f'from="alerts@example.test"\nto="ops@example.test"\nusername="u"\n'
            f'password_file="{pw}"\n')
    seen = {}

    class FakeSMTP:
        def __init__(self, host, port, ctx):
            seen["ctx"] = ctx

        def login(self, user, password):
            raise RuntimeError(f"auth failed for {user} {password}")

        def send_message(self, msg):
            raise AssertionError("must not send")

        def quit(self):
            pass

    conn, result = _send(admin_client, monkeypatch, tmp_path, toml,
                         smtp_factory=lambda h, p, c: FakeSMTP(h, p, c))
    assert result["failed"] == 1
    ledger = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert ledger["status"] == "error" and ledger["note"] == "RuntimeError"
    note = conn.execute("SELECT delivery_note FROM alerts").fetchone()[0]
    assert note == "RuntimeError" and TOKEN not in (note or "")
    assert TOKEN not in json.dumps(dict(ledger))


def test_email_refuses_other_ports_at_config(allow, tmp_path):
    pw = _secret(tmp_path, "mail3.pw", "x")
    toml = (f'[[channels]]\nname="mail"\ntype="email"\nhost="smtp.example.test"\nport=25\n'
            f'from="a@example.test"\nto="b@example.test"\npassword_file="{pw}"\n')
    with pytest.raises(alert_channels.ChannelConfigError, match="465"):
        alert_channels.load_channels(_config(tmp_path, toml))


# --- routing, rate limit and digest -----------------------------------------

def test_min_severity_and_kinds_filter(admin_client, monkeypatch, tmp_path, allow):
    toml = ('[[channels]]\nname="only-high"\ntype="webhook"\n'
            'url="https://hooks.example.test/alert"\nmin_severity="high"\n')
    config.EGRESS_ALLOWLIST["hooks.example.test"] = "test"
    monkeypatch.setattr(config, "ALERT_CHANNELS", _config(tmp_path, toml))
    conn = dbmod.get_conn()
    _found(conn, severity="medium")
    findings.derive(conn)
    _Client.calls.clear()
    alerts.deliver_pending(conn, _admin_id(conn), client_factory=_Client)
    assert _Client.calls == []
    row = conn.execute("SELECT delivery FROM alerts").fetchone()
    assert row["delivery"] == "local"
    assert conn.execute("SELECT COUNT(*) FROM alert_deliveries").fetchone()[0] == 0

    toml2 = ('[[channels]]\nname="only-kind"\ntype="webhook"\n'
             'url="https://hooks.example.test/alert"\nkinds=["other.kind"]\n')
    monkeypatch.setattr(config, "ALERT_CHANNELS", _config(tmp_path, toml2, name="k.toml"))
    _found(conn, severity="high", kind="ai.exposure", ts="2031-01-01T00:00:00Z")
    findings.derive(conn)
    alerts.deliver_pending(conn, _admin_id(conn), client_factory=_Client)
    assert _Client.calls == []


def test_rate_limit_holds_and_digest_at_window_end(admin_client, monkeypatch, tmp_path, allow):
    toml = ('[[channels]]\nname="ops"\ntype="webhook"\n'
            'url="https://hooks.example.test/alert"\nrate_limit=2\nrate_window=600\n')
    config.EGRESS_ALLOWLIST["hooks.example.test"] = "test"
    monkeypatch.setattr(config, "ALERT_CHANNELS", _config(tmp_path, toml))
    conn = dbmod.get_conn()
    admin_id = _admin_id(conn)
    for i in range(3):
        _found(conn, target=f"192.168.1.{10 + i}", ts=f"203{i}-01-01T00:00:00Z")
    findings.derive(conn)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 3
    _Client.calls.clear()
    result = alerts.deliver_pending(conn, admin_id, client_factory=_Client)
    assert result["sent"] == 2 and result["failed"] == 0
    assert len(_Client.calls) == 2
    states = [r["state"] for r in conn.execute(
        "SELECT state FROM alert_deliveries ORDER BY id").fetchall()]
    assert states.count("sent") == 2 and states.count("held") == 1
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE delivery='pending'").fetchone()[0] == 1

    # Window has not ended: no digest yet.
    _Client.calls.clear()
    alerts.deliver_pending(conn, admin_id, client_factory=_Client)
    assert _Client.calls == []

    # Move the sent rows beyond the window.
    conn.execute("UPDATE alert_deliveries SET sent_at='2020-01-01T00:00:00+00:00' "
                 "WHERE state='sent'")
    conn.commit()
    _Client.calls.clear()
    result = alerts.deliver_pending(conn, admin_id, client_factory=_Client)
    assert len(_Client.calls) == 1
    body = json.loads(_Client.calls[0][2]["content"])
    assert body["text"] == "1 more alerts: 1 high, 0 medium; open the console"
    assert result["sent"] == 1
    states = [r["state"] for r in conn.execute(
        "SELECT state FROM alert_deliveries ORDER BY id").fetchall()]
    assert states.count("digested") == 1
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE delivery='pending'").fetchone()[0] == 0


def test_digest_counts_high_and_medium(admin_client, monkeypatch, tmp_path, allow):
    toml = ('[[channels]]\nname="ops"\ntype="webhook"\n'
            'url="https://hooks.example.test/alert"\nrate_limit=1\nrate_window=600\n')
    config.EGRESS_ALLOWLIST["hooks.example.test"] = "test"
    monkeypatch.setattr(config, "ALERT_CHANNELS", _config(tmp_path, toml))
    conn = dbmod.get_conn()
    _found(conn, severity="high", target="192.168.1.20")
    _found(conn, severity="medium", target="192.168.1.21")
    _found(conn, severity="high", target="192.168.1.22")
    findings.derive(conn)
    _Client.calls.clear()
    alerts.deliver_pending(conn, _admin_id(conn), client_factory=_Client)
    assert len(_Client.calls) == 1
    conn.execute("UPDATE alert_deliveries SET sent_at='2020-01-01T00:00:00+00:00' WHERE state='sent'")
    conn.commit()
    _Client.calls.clear()
    alerts.deliver_pending(conn, _admin_id(conn), client_factory=_Client)
    assert len(_Client.calls) == 1
    body = json.loads(_Client.calls[0][2]["content"])
    assert body["text"] == "2 more alerts: 1 high, 1 medium; open the console"


# --- admin page, CLI ---------------------------------------------------------

def test_admin_page_lists_channels_masked_and_send_test_needs_csrf(
        admin_client, monkeypatch, tmp_path, allow):
    secret = _secret(tmp_path, "d6.url", f"https://hooks.example.test/alert/{TOKEN}")
    toml = (f'[[channels]]\nname="ops"\ntype="webhook"\nurl_file="{secret}"\n'
            'min_severity="high"\n')
    config.EGRESS_ALLOWLIST["hooks.example.test"] = "test"
    monkeypatch.setattr(config, "ALERT_CHANNELS", _config(tmp_path, toml))
    page = admin_client.get("/alerts").text
    assert "ops" in page and "https://hooks.example.test/..." in page
    assert TOKEN not in page and secret not in page
    assert "Send test" in page

    r = admin_client.post("/alerts/channels/test", data={"channel": "ops"})
    assert r.status_code == 403

    conn = dbmod.get_conn()
    monkeypatch.setattr(alerts, "send_test", lambda c, uid, name: {"channel": name, "ok": True, "note": "http 204"})
    csrf = csrf_of(admin_client)
    r = admin_client.post("/alerts/channels/test", data={"csrf": csrf, "channel": "ops"},
                          follow_redirects=False)
    assert r.status_code == 303


def test_channel_status_masks_and_shows_last(admin_client, monkeypatch, tmp_path, allow):
    secret = _secret(tmp_path, "d7.url", f"https://hooks.example.test/alert/{TOKEN}")
    toml = f'[[channels]]\nname="ops"\ntype="webhook"\nurl_file="{secret}"\n'
    config.EGRESS_ALLOWLIST["hooks.example.test"] = "test"
    monkeypatch.setattr(config, "ALERT_CHANNELS", _config(tmp_path, toml))
    conn = dbmod.get_conn()
    status = alerts.channel_status(conn)
    assert status["errors"] == [] and status["channels"][0]["target"] == "https://hooks.example.test/..."
    result = alerts.send_test(conn, _admin_id(conn), "ops", client_factory=_Client)
    assert result["ok"] is True
    status = alerts.channel_status(conn)
    assert TOKEN not in json.dumps(status)


def test_cli_list_masks_secrets_and_test_sends(admin_client, monkeypatch, tmp_path, allow, capsys):
    secret = _secret(tmp_path, "d8.url", f"https://hooks.example.test/alert/{TOKEN}")
    toml = f'[[channels]]\nname="ops"\ntype="webhook"\nurl_file="{secret}"\n'
    config.EGRESS_ALLOWLIST["hooks.example.test"] = "test"
    path = _config(tmp_path, toml)
    monkeypatch.setattr(config, "ALERT_CHANNELS", path)

    spec = importlib.util.spec_from_file_location("run_alerts_mod", ROOT / "scripts" / "run_alerts.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "ops" in out and "https://hooks.example.test/..." in out
    assert TOKEN not in out

    monkeypatch.setattr(alert_channels, "send_channel", lambda *a, **k: (True, "http 204"))
    assert mod.main(["--test", "ops"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["ok"] is True and TOKEN not in out


def test_load_all_channels_skips_only_the_bad_entry(allow, tmp_path):
    url = _secret(tmp_path, "good.url", "https://hooks.example.test/alert")
    toml = (
        f'[[channels]]\nname="good"\ntype="webhook"\nurl_file="{url}"\n'
        '[[channels]]\nname="bad"\ntype="ntfy"\nserver="http://ntfy.example.com"\ntopic="ops"\n'
    )
    channels, errors = alert_channels.load_all_channels(_config(tmp_path, toml))
    assert [c.name for c in channels] == ["good"]
    assert len(errors) == 1 and "channel bad" in errors[0]
