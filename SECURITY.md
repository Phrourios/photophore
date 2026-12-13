# Security policy

Photophore holds private data (drops, watch lists, API keys) and reads
input from the network on purpose (the ingest app, and later the honeypot).
A flaw in Photophore can expose a household. Please report problems
privately.

## Supported versions

Photophore has no release yet. Until 0.1.0, only the `main` branch gets
fixes. After 0.1.0, the latest minor release gets fixes.

| Version | Supported |
|---|---|
| `main` | Yes |
| Older commits | No |

## Report a vulnerability

Use GitHub private vulnerability reporting: open the repository's Security
tab and choose "Report a vulnerability". Do not open a public issue, pull
request or discussion.

If you cannot use GitHub, email
[security@phrourios.com](mailto:security@phrourios.com) with "Photophore
security" in the subject. Phrourios Security, the project's steward,
handles these reports.

Include:

- The affected component (hub, ingest app, scanner, a privacy module) and
  the commit or version.
- Steps to reproduce, or a proof of concept that uses harmless data.
- The impact you expect (for example account takeover, data read across
  users, a forged sensor event, a scanner that probes outside its scope).

## What happens next

| Step | Target |
|---|---|
| Acknowledge the report | 3 business days |
| First assessment and severity | 10 business days |
| Fix or mitigation plan | 90 days, shorter for critical issues |
| Public advisory | After a fix ships, or at 90 days by agreement |

Reporters are credited in the advisory unless they ask not to be.

## Scope

In scope:

- All code in this repository: the hub, the ingest app, the sensors, the
  browser code under `static/`, `Containerfile` and `compose.yaml`.
- Breaks of the rules in `docs/DESIGN.md` and `docs/PLATFORM.md`, for
  example an outbound call that skips the egress ledger, a user who reads
  another user's rows, a hub that binds a public address, or a sensor that
  acts on a target outside its scope file.

Out of scope:

- An instance that the operator exposed to the internet against the
  deploy docs.
- Attacks that need control of the host that runs Photophore.
- Findings in third-party services the instance calls (Have I Been Pwned,
  DNS resolvers). Report those to the service.

## Transport encryption

TLS is off by default. When the operator sets `PHOTOPHORE_TLS_CERT` and
`PHOTOPHORE_TLS_KEY`, the ingest app and the hub serve TLS 1.3 only and a
TLS 1.2 client is refused.

- The certificate comes from `scripts/photophore_ca.py`: a local ECDSA P-384
  CA and P-384 server certificates with hostname and IP SANs, 397 days at
  most. Keys are mode 0600.
- Sensors with an `https://` hub URL verify the certificate chain and the
  hostname against `sensor.ca_file`. A wrong CA or a wrong hostname fails the
  push.
- A sensor refuses `http://` to a non-loopback hub unless
  `sensor.allow_plaintext = true` is set, and logs a warning when it does.
- The per-batch HMAC is unchanged and stays the authentication layer. TLS is
  encryption and server authentication under it.

Post-quantum status, as measured on 2026-12-12 on Python 3.14.8 with OpenSSL
3.6.5: `openssl s_client` negotiated the hybrid group `X25519MLKEM768`.
The certificate signature is classical ECDSA P-384. Python 3.14 does not
expose the negotiated group to the server, so the server logs the protocol
and cipher, not the group.

Not covered: mutual TLS, client certificates, certificate revocation, and a
rekey or expiry alarm. The HMAC key is still stored by the hub. No
independent review or benchmark of this path exists yet.

## Safe harbor

Good-faith research that follows this policy, avoids privacy violations and
data destruction, and does not touch systems you do not own or have
permission to test, is welcome. The project will not pursue action against
it.
