# MalCap to Photophore tie-in

Status: contract draft, 2026-12-12. MalCap is a separate repository and
domain. This note does not authorise a MalCap code change.

## Current state

MalCap is a Phase 1 endpoint scanner. It has hash, PE and Capsule providers,
on-demand scans, quarantine and a detection corpus. It does not have
real-time protection or a central event stream yet. Do not describe the
combined product as a working EDR/MDR until MalCap produces those events.

## First bridge: findings, not a new event kind

The smallest useful bridge uses the existing `ext` sensor contract:

- MalCap runs a connector as its own process under its own user.
- The connector registers an `ext` sensor named `malcap-<host>`.
- A positive on-demand scan becomes `ext.finding` with a stable code, the
  scanned path as the target, the MalCap title as the summary and a plain fix.
- A later clean scan for the same code and target sends `ext.clear`.
- The Photophore hub shows the finding in the same list as network and AI
  findings. No hub code runs MalCap code.

This works today with SDK 0.2.0 and adds no event kind. It is a reporting
bridge, not real-time EDR.

## Later bridge: endpoint events

When MalCap has an event stream, add an additive `endpoint` sensor kind and
these kinds:

- `endpoint.detection` for a detection with rule id, severity and evidence.
- `endpoint.scan` for a completed scan.
- `endpoint.quarantine` for a quarantine or release action.
- `endpoint.health` for agent health.

The event data carries a detection id, a rule or Capsule version, a target
hash and a confidence. It never carries a full file, a credential or a
private document. Raw attacker-controlled text goes in capped `raw_*` fields.

The hub correlates endpoint detections with gateway and AI telemetry. The
endpoint stays the authority for quarantine, because the hub cannot reach a
device that is offline.

## Contract rules

- MalCap holds its own key. The hub holds no endpoint credential.
- The bridge is opt-in per device and per site.
- No code is copied between MalCap and Photophore.
- A missing MalCap is reported as unavailable; it never stops the hub.
- The hub records the MalCap version, Capsule set version and confidence.
- A quarantine is an action, not a conclusion. It needs a local audit event.
- No background upload. Any shared evidence is explicit, scoped and
  removable.

## Work order

1. MalCap owner writes the event contract and a dated amendment in its own
   `AGENTS.md`.
2. Photophore adds a sample `ext` connector and a fixture. No hub code.
3. MalCap produces scan verdicts in a test fixture; the connector sends them
   to a scratch hub.
4. Only after that, design the endpoint kind and the quarantine action.

## Open questions for the MalCap owner

1. What is the stable rule or detection id?
2. Does MalCap have a machine-readable verdict today, or only CLI text?
3. Who owns the encryption and retention of scan evidence?
4. Which operating systems produce the first event stream?
5. What is the support boundary for a quarantine action reported to a hub?
