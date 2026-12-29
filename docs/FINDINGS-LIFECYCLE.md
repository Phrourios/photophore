# How a finding closes

A finding is one problem on one target. Photophore closes it when a sensor
proves that the problem is over, and it keeps the event that proves it. Each
finding page says "Closes when" and shows the last check.

## The rule for "not checked"

A check that did not run never closes a finding. These cases close nothing:

- a timeout, a stalled answer, or a busy server (HTTP 429, 500, 502, 503 or 504)
- a host that did not answer the scan, or that nmap gave up on
- a host that looks up while every port is silent, as with a sleep proxy
- a port that the run did not look at, because the settings changed or it is in `no_probe`
- a sensor too old to say what it checked
- another scanner that sits on a different network. While the scanner that
  reported a finding is active, only that scanner closes it.

## Three ways to close

| Closes by | Meaning |
|---|---|
| `state` | A complete check of the same thing no longer reports it |
| `event` | A named event says that it is over |
| `decision` | No sensor can prove it. A person closes it |

A person can close any finding by hand. If the sensor reports the problem again,
the finding opens again, and the reason and time of the old close are cleared.

## The rules

This table comes from `app/recheck.py`. A test compares the two.

<!-- rules:start -->
| Kind | Code | Closes by | Closes when | Checked by |
|---|---|---|---|---|
| `ai.exposure` | `flag:features.auth` | state | The service answers every AI check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `ai.exposure` | `flag:features.enable_signup` | state | The service answers every AI check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `ai.exposure` | `flag:running` | state | The service answers every AI check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `ai.exposure` | `mcp-no-auth` | state | The service answers every AI check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `ai.exposure` | `no-auth` | state | The service answers every AI check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `ai.model_event` | `swap-during-active` | decision | It happened once and there is nothing to check again. A person reviews it and closes it. | no sensor |
| `ai.model_event` | `unattributed-load` | decision | It happened once and there is nothing to check again. A person reviews it and closes it. | no sensor |
| `ai.request` | `origin-new` | decision | A person says whether the caller is known and closes it. | no sensor |
| `automation.review` | `review-due` | state | A review date today or later is set on the row, or the row has no owner or is gone from the Automations page. | the hub |
| `ext` | any | event | The connector that reported it sends a clear event for it. | the connector that reported it |
| `git.exposure` | `ai-automation` | state | The git server sync reads the workflow or repository again and it is gone, the schedule is removed or it shows no model use, or a person claims the repository. | the git server sync |
| `git.exposure` | `bot-account` | decision | A person confirms the bot or machine account is expected and closes it. | no sensor |
| `host.exposure` | `agent-config-changed` | event | The file has the hash again that it had before the first change. If you made the change, close it yourself. | the host sensor, on each pass |
| `host.exposure` | `agent-config-removed` | event | The sensor reports that the file is there again. | the host sensor, on each pass |
| `host.exposure` | `agent-file-too-large` | state | The sensor walks all watched agent files and this one is under the size limit or gone. | the host sensor, on each pass |
| `host.exposure` | `agent-folder-changed` | decision | A person reads the changed files and closes it. | no sensor |
| `host.exposure` | `agent-folder-removed` | event | The sensor reports that the folder is there again. | the host sensor, on each pass |
| `host.exposure` | `agent-link-not-followed` | state | The sensor walks all watched agent files and this link is gone or leads to a file it may read. | the host sensor, on each pass |
| `host.exposure` | `agent-project-new` | decision | A person reads the agent files of the project and closes it. | no sensor |
| `host.exposure` | `agent-unit-changed` | event | The unit has the hash again that it had before the first change. If you made the change, close it yourself. | the host sensor, on each pass |
| `host.exposure` | `agent-unit-removed` | event | The sensor reports that the unit is there again. | the host sensor, on each pass |
| `host.exposure` | `agent-watch-capped` | state | The sensor walks all watched agent files and stays under its file cap. | the host sensor, on each pass |
| `host.exposure` | `ai-automation` | state | The sensor reads all services, timers, cron jobs and running containers, and this one is off, gone or shows no use of a model. | the host sensor, on each pass |
| `host.exposure` | `docker-wildcard-publish` | state | The sensor reads Docker's port list on this host and this port is not published on every interface. | the host sensor, on each pass |
| `host.exposure` | `ufw-ai-allow` | state | The sensor reads the UFW rules of this host and this one is gone. | the host sensor, on each pass |
| `host.exposure` | `wildcard-bind` | state | The sensor reads the listeners of this host and this one is gone. | the host sensor, on each pass |
| `hub.findings` | `rules-stale` | event | An admin rebuilds the findings, which removes this one. | the hub |
| `hub.tls` | `ca-expired` | event | The hub reads its certificate files again and the problem is gone. | the hub |
| `hub.tls` | `ca-expiring` | event | The hub reads its certificate files again and the problem is gone. | the hub |
| `hub.tls` | `hub-cert-expired` | event | The hub reads its certificate files again and the problem is gone. | the hub |
| `hub.tls` | `hub-cert-expiring` | event | The hub reads its certificate files again and the problem is gone. | the hub |
| `hub.tls` | `hub-cert-unreadable` | event | The hub reads its certificate files again and the problem is gone. | the hub |
| `hub.tls` | `ingest-ca-missing` | event | The hub reads its certificate files again and the problem is gone. | the hub |
| `hv.posture` | `backup-stale` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `firewall-disabled` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `gc-failed` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `guest-on-management-bridge` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `nic-firewall-off` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `node-cert-expiring` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `pending-security-updates` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `privileged-container` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `prune-failed` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `token-no-expiry` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `token-privsep-off` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `user-no-tfa` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `hv.posture` | `verify-failed` | event | The hypervisor sync reads the setting again and reports it as cleared. | the hypervisor sync |
| `model.artifact` | `model.adapter-unapproved` | state | The artifact matches its current approved baseline again, or a new approval is saved for the current hashes. | the hub |
| `model.artifact` | `model.changed` | state | The artifact matches its current approved baseline again, or a new approval is saved for the current hashes. | the hub |
| `model.artifact` | `model.config-changed` | state | The artifact matches its current approved baseline again, or a new approval is saved for the current hashes. | the hub |
| `model.artifact` | `model.quant-changed` | state | The artifact matches its current approved baseline again, or a new approval is saved for the current hashes. | the hub |
| `model.artifact` | `model.template-changed` | state | The artifact matches its current approved baseline again, or a new approval is saved for the current hashes. | the hub |
| `pot.hit` | `pot-hit` | decision | A person reviews the captured request and closes it. The decoy has nothing to fix. | no sensor |
| `scan.diff` | `ai-version` | decision | The scanner reports this for the record. A person closes it if it became a finding. | no sensor |
| `scan.diff` | `auth-lost` | state | The service asks for authentication again, or its port is closed on a host that answered. | the network scanner, on each run |
| `scan.diff` | `host-gone` | decision | The scanner reports this for the record. A person closes it if it became a finding. | no sensor |
| `scan.diff` | `host-new` | decision | A person says whether the device is known. A device that goes away is not an answer. | no sensor |
| `scan.diff` | `mcp-rugpull` | state | A complete scan reads the same tools that the approved pin holds. Approving the new tools also does this. | the network scanner, on each run |
| `scan.diff` | `mcp-tools-changed` | decision | A person reviews the new tools and closes it. The change is news, and no later scan can undo it. | no sensor |
| `scan.diff` | `mcp-tools-empty` | state | The MCP server lists tools again, or its port is closed on a host that answered. | the network scanner, on each run |
| `scan.diff` | `model-digest-changed` | decision | A person compares the model with its source and closes it. A later scan sees only the new digest. | no sensor |
| `scan.diff` | `models-added` | decision | A person reviews the new models and closes it. | no sensor |
| `scan.diff` | `models-removed` | decision | The scanner reports this for the record. A person closes it if it became a finding. | no sensor |
| `scan.diff` | `no-auth` | state | The service answers every AI check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `scan.diff` | `port-open` | state | The host answers a scan that looked at this port, and the port is not open. | the network scanner, on each run |
| `scan.diff` | `service-changed` | decision | The scanner reports this for the record. A person closes it if it became a finding. | no sensor |
| `vuln.match` | any | state | A scan reads another version on the port, the port is closed on a host that answered, or ExploitGraph reports that the advisory no longer matches. | the network scanner and the ExploitGraph sync |
| `vuln.validated` | any | decision | A person fixes the issue, runs the external test again and closes it. The hub never runs the test. | no sensor |
| `web.exposure` | `actuator-exposed` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `admin-no-auth` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `api-spec` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `backup-exposed` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `cors-credentials` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `directory-listing` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `django-debug` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `env-exposed` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `git-exposed` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `missing-frame-csp` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `missing-hsts` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `phpinfo-exposed` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `tls-expired` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `tls-self-signed` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
| `web.exposure` | `werkzeug-debugger` | state | The service answers every web check and no longer shows this, or its port is closed on a host that answered. | the network scanner, on each run |
<!-- rules:end -->

A code that is not in the table, for example from your own check file, follows
the rule of its kind for `ai.exposure`, `web.exposure`, `hv.posture` and
`hub.tls`. Any other unknown code needs a person.

## What each finding keeps

| Column | Content |
|---|---|
| `last_checked_at` | When a complete check last looked at it. It moves when the finding stays open too. It is empty for a `decision` finding |
| `resolved_at` | When it closed |
| `resolved_event_id` | The event that proves it. Empty when a person closed it |
| `resolved_reason` | One sentence for the page |

Some checks write no event when nothing changed. The hypervisor sync repeats an
unchanged setting once a day, so its last check can look up to a day old.

## What the scanner reports

- `scan.run` with `check: discovery` carries `checked_ports`, the ports of the run.
- `scan.host` carries `complete`. When it is true, a scanned port that is not in
  `ports` is not open. `skipped_ports` lists ports the run left alone.
- `scan.run` with `check: ai-state` carries `ai_state`: each service that answered
  every AI check, with the codes that stay open. `mcp_pin_ok` lists the MCP
  servers whose tools equal the approved pin.
- `scan.run` with `check: web-exposure` carries `web_state`, the same for web checks.
- `scan.diff` with `change: ai-gone` carries `proof`. The hub ignores one without
  proof, unless the same run shows the host with other open ports.

A port that gives no answer while the host answers on another port counts as not
open. A firewall that drops the traffic looks like this, and it is a valid fix.
nmap sends up to three probes. The native engine tries twice.

## Limits

- The native engine finds a host only through an open port. When the last open
  port of a host closes, the host looks absent and its findings stay open.
- An agent file closes only with the hash it had before its first change. After
  you accept a change by hand, a return to the accepted version does not close a
  later one.
- `python3 scripts/rebuild_findings.py` replays the event log. It gives the same
  result as the live hub, except that events past the retention window are gone.
  A finding you closed by hand stays closed, unless a newer event reports it or
  the new rules rate it higher.
