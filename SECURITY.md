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

## Safe harbor

Good-faith research that follows this policy, avoids privacy violations and
data destruction, and does not touch systems you do not own or have
permission to test, is welcome. The project will not pursue action against
it.
