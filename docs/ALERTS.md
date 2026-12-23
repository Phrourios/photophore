# Alert channels

The hub keeps each alert in its own inbox. Set up a channel when you also want a
copy in chat, email or on your phone. Channels are optional, and an operator
configures them in one file on the hub.

## Set up a channel

These steps send medium and high alerts to a private ntfy topic on an appliance
install. Each [channel type](#channel-types) uses the same steps.

1. Create `/etc/photophore/alerts.toml`:

        [[channels]]
        name = "ops-ntfy"
        type = "ntfy"
        server = "https://ntfy.sh"
        topic = "change-me-to-a-random-topic"

2. Let the hub user read the file, and nobody else:

        chown root:photophore /etc/photophore/alerts.toml
        chmod 0640 /etc/photophore/alerts.toml

3. Add this line to `/etc/photophore/photophore.env`:

        PHOTOPHORE_ALERT_CHANNELS=/etc/photophore/alerts.toml

4. Restart the hub and the ingest app:

        systemctl restart photophore photophore-ingest

5. Open the Alerts page and press **Send test**.

The Alerts page lists the channels and their last send. You cannot add or change
a channel there.

## Channel settings

Each `[[channels]]` block takes these settings, plus the ones for its type.

| Setting | Default | Meaning |
|---|---|---|
| `name` | Required | Unique name of 1 to 48 characters: `a-z`, `0-9`, `_`, `.` and `-`, with a letter or digit first |
| `type` | Required | A type from [Channel types](#channel-types) |
| `min_severity` | `medium` | `info`, `low`, `medium`, `high` or `critical`. The hub raises `medium` and `high` alerts, so `critical` sends nothing |
| `kinds` | All | Event kinds to send, for example `["ai.exposure"]` |
| `rate_limit` | 10 | Messages per window |
| `rate_window` | 600 | Window in seconds |

The hub refuses a file with an unknown setting.

If you need one webhook with the default settings, you can set
`PHOTOPHORE_ALERT_WEBHOOK` to its URL in place of a channel file. The hub shows it
as a channel named `webhook`, so do not use that name in the file. An ntfy host
gets plain text with a title; any other host gets JSON.

## Secret files

Put each token, password or secret URL in its own file and name that file with a
`*_file` setting. The hub accepts only a regular file with mode 0600 or stricter
that its own user can read. A symlink fails.

```sh
install -d -m 0750 -o root -g photophore /etc/photophore/secrets
install -m 0600 -o photophore -g photophore /dev/null /etc/photophore/secrets/webhook.url
```

Then open the file in an editor and paste the value. Do not put a secret in the
channel file, a chat, a commit or an issue.

## Channel types

### Generic webhook

The hub sends an `https` POST to your URL. Use `url_file` when the URL holds a
token, or `url` when it does not. Choose the body with `format`:

| `format` | Body | `Content-Type` |
|---|---|---|
| `json` (default) | A JSON object with `text`, `title`, `severity` and `target` | `application/json` |
| `text` | The alert as plain text | `text/plain; charset=utf-8` |
| `template` | Your own JSON from `body` | `application/json` |

```toml
[[channels]]
name = "ops-webhook"
type = "webhook"
url_file = "/etc/photophore/secrets/webhook.url"
format = "template"
body = '{"content": "[{{severity}}] {{title}} | {{target}}", "kind": "{{kind}}"}'
secret_file = "/etc/photophore/secrets/webhook.secret"
```

A template can use `{{text}}`, `{{title}}`, `{{severity}}`, `{{target}}` and
`{{kind}}` inside JSON string values. The hub escapes each value. It refuses a
template with an unknown placeholder or invalid JSON when it loads the file.

#### Verify the signature

If you set `secret_file`, the hub signs each request with the header
`X-Photophore-Signature: t=<unix>,v1=<hex>`. The signature is HMAC-SHA256 over
`<t>.<body>` with your secret. Without `secret_file`, the hub does not sign.

This receiver code checks the signature and refuses a timestamp more than 300
seconds from now:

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
flow for the channel. Save the flow URL to a mode 0600 file. The hub sends one
Adaptive Card with a plain text block.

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

### ntfy

Pick a long random topic on your ntfy server. For a protected topic, create an
access token in ntfy and save it to a mode 0600 file. For an open topic, leave out
`token_file`.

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
file.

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

### Signal through signal-cli REST API

Run `signal-cli-rest-api` on the same host or a private LAN address. Set the
registered number and the recipients. This is the one channel that can use plain
`http`, and only to `localhost` or a loopback, private or link-local address.

```toml
[[channels]]
name = "ops-signal"
type = "signal"
api_url = "http://127.0.0.1:8080"
number = "+15550000"
recipients = ["+15550001", "+15550002"]
```

### Email over SMTP

Use port 465 for implicit TLS or port 587 for STARTTLS. The hub refuses other
ports and checks the server certificate. If you set `username`, you must also set
`password_file`, for example with an app password. Leave out both for a relay
with no login.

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

## Rate limit and digest

When a channel reaches its rate limit, the hub holds the next alerts. At the end
of the window it sends one digest:
`N more alerts: X high, Y medium; open the console`.

The inbox shows the delivery state of each alert: `pending` (queued or held),
`sent`, `failed`, or `local` when no channel matches. The hub does not retry a
failed send in a loop. Fix the channel, then press the retry button on the Alerts
page.

## Command line

List the channels, with secrets masked:

```sh
python scripts/run_alerts.py --list
```

Send a test message:

```sh
python scripts/run_alerts.py --test ops-webhook
```

Send the queued alerts:

```sh
python scripts/run_alerts.py
```

The appliance runs the last command every two minutes from
`photophore-alerts.timer`. On other installs, run it from your own timer.

## What leaves the hub

- The hub sends the title, target, severity and kind of an alert. It removes
  control characters, cuts the text at 500 characters and escapes it for the
  receiving service, because a finding title can hold text from an attacker.
- It connects only to the hosts in your channel file, over `https` or SMTP with
  TLS.
- It writes each send to the network ledger without the token or the URL path. A
  failed send records an error class or an HTTP status.

## Next steps

- [Learning mode](LEARNING.md), which holds back most alerts for the first 14 days
- [Cases](CASES.md)
