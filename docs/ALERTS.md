# Alert channels

An alert is a local row in the hub first. The console keeps it whether or
not a channel exists. Channels are optional outbound copies of each alert.
The operator configures them in one TOML file; the web UI only lists them
and can send a test message.

## Security rules

- The channel file is named by `PHOTOPHORE_ALERT_CHANNELS`. It must be mode
  0640 or stricter: a symlink is refused, group or other write is refused,
  and any permission bit for other users is refused.
- Secrets never live in the TOML. Each secret is a separate file named by a
  `*_file` key. The hub reads it with the sensor secret-file checks: mode
  0600 or stricter, regular file, no symlink, UTF-8 text, size cap.
- The TOML parser refuses unknown keys. A webhook accepts `url` inline or
  `url_file`; put any webhook URL that holds a token in `url_file`. Other
  channel types keep tokens in `*_file` files and never inline.
- Every channel host joins the egress allowlist from the channel file only.
  The UI cannot add a host. Each send is ledgered through `app/egress.py`
  with a url that holds no token and no path.
- Requests use https and verified certificates. The only http case is the
  local signal-cli bridge, and http is accepted only to `localhost` or a
  loopback, private or link-local IP address. `app/egress.py` enforces that
  rule itself.
- Email uses SMTP with implicit TLS on port 465 or STARTTLS on port 587
  only, with a verified certificate (`ssl.create_default_context`). It is
  not HTTP, so the email adapter writes its own ledger row through
  `egress.ledger()`.
- Error notes store an exception class name or an http status only. A token,
  a password or a signed URL never reaches `delivery_note`, the ledger or a
  log line.
- Finding titles and targets can carry attacker text. Every channel gets
  plain text with control characters removed and a 500-character cap. Slack
  escapes `&`, `<` and `>`, Teams escapes HTML and markdown, Telegram sends
  no `parse_mode`, Matrix sends a plain `m.text` body, and ntfy and email
  send plain text. Webhook bodies are JSON or text; template placeholders
  are JSON-escaped inside their string values.

## Channel file

Default path in the appliance: `/etc/photophore/alerts.toml`, mode 0640.
Point `PHOTOPHORE_ALERT_CHANNELS` at it and restart the services.

```toml
[[channels]]
name = "ops-webhook"
type = "webhook"
url_file = "/etc/photophore/secrets/webhook.url"
min_severity = "medium"   # info, low, medium, high or critical (default medium)
kinds = []                # empty or omitted sends every kind
rate_limit = 10           # messages per rate_window (default 10)
rate_window = 600         # seconds (default 600)
```

`name` matches `[a-z0-9][a-z0-9_.-]{0,47}` and must be unique. A channel
with `min_severity = "high"` skips medium alerts. A channel with
`kinds = ["ai.exposure"]` sends only that event kind.

The legacy `PHOTOPHORE_ALERT_WEBHOOK` variable still works as one channel
named `webhook` with the default filters and rate limit. A channel in the
TOML cannot use the name `webhook`. An ntfy host in the legacy variable gets
plain text with a title header; any other host gets generic JSON.

## Channel types

### Generic webhook

Set the receiver URL with `url` or with `url_file`. Use `url_file` when the
URL holds a token or other secret. The hub sends http POST over https to any
modern webhook receiver. Choose a body format with `format`:

- `json` is the default. The body is a JSON object with `text`, `title`,
  `severity` and `target`. `Content-Type` is `application/json`.
- `text` sends the plain sanitized alert text. `Content-Type` is
  `text/plain; charset=utf-8`.
- `template` sends a JSON body you define with `body`. It must be valid
  JSON after placeholders are filled.

```toml
[[channels]]
name = "ops-webhook"
type = "webhook"
url_file = "/etc/photophore/secrets/webhook.url"
format = "template"
body = '{"content": "[{{severity}}] {{title}} | {{target}}", "kind": "{{kind}}"}'
secret_file = "/etc/photophore/secrets/webhook.secret"
```

A template placeholder is `{{text}}`, `{{title}}`, `{{severity}}`,
`{{target}}` or `{{kind}}`. Placeholders go inside JSON string values. The
hub fills each value with JSON escaping, so a quote or backslash cannot
break the body. Config load rejects unknown placeholders and a body that is
not valid JSON after dummy values are filled. Without `secret_file`, the
request is unsigned.

With `secret_file`, the hub adds the header
`X-Photophore-Signature: t=<unix>,v1=<hex>`. The signature is
HMAC-SHA256 over the ASCII bytes of `<t>.<body>` with the secret. The
signature covers the exact bytes sent for any format.

How a receiver verifies a request:

```python
import hashlib
import hmac
import time

REPLAY_WINDOW_S = 300

def verify(secret: bytes, header: str, body: bytes, now: float | None = None) -> bool:
    parts = dict(item.split("=", 1) for item in header.split(",") if "=" in item)
    timestamp, signature = parts.get("t", ""), parts.get("v1", "")
    if not timestamp.isdigit() or not signature:
        return False
    now = time.time() if now is None else now
    if abs(now - int(timestamp)) > REPLAY_WINDOW_S:
        return False
    expected = hmac.new(secret, f"{timestamp}.".encode("ascii") + body,
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)
```

Reject a timestamp older or newer than 300 seconds, then compare with
`hmac.compare_digest`.

### Slack incoming webhook

Create an app with an incoming webhook in the Slack API console, pick the
channel, and save the webhook URL to a mode 0600 file.

```toml
[[channels]]
name = "ops-slack"
type = "slack"
url_file = "/etc/photophore/secrets/slack.url"
```

### Microsoft Teams Workflows webhook

In Teams, open Workflows and create a "When a webhook request is received"
flow for the channel. Copy the flow URL into a mode 0600 file. The hub sends
one Adaptive Card message with a plain text block.

```toml
[[channels]]
name = "ops-teams"
type = "msteams"
url_file = "/etc/photophore/secrets/teams.url"
```

### Telegram

Create a bot with BotFather and save the bot token to a mode 0600 file. Find
the chat id (a private chat, a group or `@channel`), then set it here.

```toml
[[channels]]
name = "ops-telegram"
type = "telegram"
token_file = "/etc/photophore/secrets/telegram.token"
chat_id = "-1001234567890"
```

The hub calls `POST https://api.telegram.org/bot<token>/sendMessage` with no
`parse_mode`, so the text renders as plain text. The ledger stores
`https://api.telegram.org/...` and never the token.

### ntfy

Pick a long random topic on your ntfy server. For a protected topic, create
an access token in ntfy and save it to a mode 0600 file. Without a token the
`token_file` line is omitted.

```toml
[[channels]]
name = "ops-ntfy"
type = "ntfy"
server = "https://ntfy.sh"
topic = "change-me-to-a-random-topic"
token_file = "/etc/photophore/secrets/ntfy.token"
```

### Gotify

Create an application token in the Gotify web UI and save it to a mode 0600
file. The hub sends the token in the `X-Gotify-Key` header.

```toml
[[channels]]
name = "ops-gotify"
type = "gotify"
server = "https://gotify.example.test"
app_token_file = "/etc/photophore/secrets/gotify.token"
```

### Pushover

Create an application in Pushover to get an application token, and copy the
user key from the Pushover dashboard. Save each to its own mode 0600 file.

```toml
[[channels]]
name = "ops-pushover"
type = "pushover"
user_key_file = "/etc/photophore/secrets/pushover.user"
app_token_file = "/etc/photophore/secrets/pushover.token"
```

### Matrix

Create an access token for a bot or user account (`/_matrix/client/v3/login`
or an application service token). Save the token to a mode 0600 file and
name the room id, which starts with `!`.

```toml
[[channels]]
name = "ops-matrix"
type = "matrix"
homeserver = "https://matrix.example.test"
access_token_file = "/etc/photophore/secrets/matrix.token"
room_id = "!roomid:example.test"
```

The hub sends `PUT /_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}`
with a plain `m.text` body.

### Signal through signal-cli REST API

Run `signal-cli-rest-api` on the same host or a private LAN address. Set the
registered number and the recipients. The API URL may use http only for
`localhost`, a loopback address or a private address; the hub refuses any
other http URL.

```toml
[[channels]]
name = "ops-signal"
type = "signal"
api_url = "http://127.0.0.1:8080"
number = "+15550000"
recipients = ["+15550001", "+15550002"]
```

### Email over SMTP

Use port 465 for implicit TLS or port 587 for STARTTLS. Other ports are
refused at config load. The certificate is always verified. When `username`
is set, `password_file` is required (for example an app password); both are
omitted for an unauthenticated relay.

```toml
[[channels]]
name = "ops-email"
type = "email"
host = "smtp.example.test"
port = 465
from = "alerts@example.test"
to = ["ops@example.test"]
username = "alerts@example.test"
password_file = "/etc/photophore/secrets/smtp.password"
```

## Routing, rate limit and digest

Each alert is checked against every channel's `min_severity` and `kinds`.
The hub stores one `alert_deliveries` row per alert and channel.

A channel sends at most `rate_limit` messages (default 10) in `rate_window`
seconds (default 600). Alerts over the limit are held with state `held`.
When the window ends, the hub sends one digest message for the held alerts:
`N more alerts: X high, Y medium; open the console`. The held rows become
`digested`. The local alert row stays in the inbox in every case.

The `alerts` row keeps the combined delivery state for the inbox: `pending`
(queued or held), `sent`, `failed` or `local` when no channel matches.

## CLI and admin page

```sh
python scripts/run_alerts.py            # drain queued alerts (timer)
python scripts/run_alerts.py --list     # channels with secrets masked
python scripts/run_alerts.py --test ops-webhook
```

`--list` prints each channel name, type, filters, masked target and last
send state. `--test` sends one test message through that channel and records
the result. The Alerts page shows the same channel list with last send
status and a "Send test" button that needs a CSRF token.

## Secrets in files

Every secret file must be owned by the hub user and mode 0600 (or stricter):

```sh
install -m 0600 /dev/null /etc/photophore/secrets/webhook.url
printf '%s\n' 'https://hooks.example.test/photophore/TOKEN' > /etc/photophore/secrets/webhook.url
chmod 0640 /etc/photophore/alerts.toml
```

Do not paste a real secret into the TOML, the chat, a commit or an issue.
Create each token in the provider's own console as named above and write it
straight to its file.
