# Hypervisor integrations

Photophore reads four hypervisors through read-only integrations: Proxmox VE,
Proxmox Backup Server (PBS), libvirt (KVM/QEMU) and Incus. They feed network
safety: guest and host inventory, posture findings, change events when logs
are enabled, and node versions for ExploitGraph. Photophore is never a pentest
platform and never writes to a hypervisor.

Tiers: Proxmox VE, PBS and libvirt are intermediate. Incus is advanced. The
Integrations page has a basic view with a count per hypervisor and the top
findings, and an advanced view with the full table and raw events.

## Rules

- Read only, always. HTTP adapters send GET requests only. libvirt runs
  `virsh` with the read-only flag (`-r`) and fixed argument lists, without a
  shell. No adapter has a POST, PUT, PATCH or DELETE method.
- Tokens only, never a password, a ticket or a PAM login. Proxmox VE uses
  `Authorization: PVEAPIToken=USER@REALM!ID=SECRET`. PBS uses
  `Authorization: PBSAPIToken=USER@REALM!ID:SECRET`.
- Secrets live in files only. The TOML file names each secret with a
  `token_file` key. The file must be a regular file, not a symlink, with mode
  0600 or stricter. The TOML file must be mode 0640 or stricter and refuses
  unknown keys, so an inline `token` fails at load. `client_key_file` gets the
  same file type and mode check at config load.
- All HTTP traffic goes through `app/egress.py` and writes an egress ledger
  row with the host and path only. The token is never in the ledger, an
  event, a log line or a page. For libvirt, one ledger row records the sync
  and the URI host.
- LAN or loopback only. Every endpoint host must be `localhost`, a loopback
  address or a private LAN address. A public address is refused at config
  load, before any connection. A host joins the egress allowlist from the
  hypervisor config file only.
- Caps: response size 4 MiB, timeout 20 seconds, at most 1 request per second
  per HTTP endpoint, 500 syslog lines per node per sync, 200 log lines
  processed per node, 200 failed tasks, 500 guests per Proxmox endpoint.
- A failure is visible and never fatal. Status is `not configured`, `ok`,
  `auth failed`, `tls mismatch`, `unreachable` or `error`. A call that needs
  a privilege the role lacks is skipped, and the run summary lists it under
  `not_checked`.

## Config file

Set `PHOTOPHORE_HYPERVISORS` to a TOML file, mode 0640 or stricter. One
`[[hypervisor]]` block per endpoint.

```toml
[[hypervisor]]
kind = "proxmox"          # proxmox, pbs, libvirt or incus
name = "pve1"             # sensor row integ-proxmox-pve1
url = "https://192.168.1.10:8006"
token_file = "/etc/photophore/secrets/pve1.token"
ca_file = "/etc/photophore/pve1-ca.pem"
# or pin the certificate sha256:
# tls_fingerprint = "ab:cd:..."
interval_s = 300          # 60 to 86400, default 300
syslog = true             # read syslog and failed tasks (Proxmox VE, PBS)
```

Proxmox VE and PBS need `token_file` and one of `ca_file` or
`tls_fingerprint`. Proxmox uses its own CA by default, so export the node
certificate to `ca_file` or pin its sha256 in `tls_fingerprint`. Incus over
HTTPS needs `ca_file` or `tls_fingerprint`, and may also name
`client_cert_file` and `client_key_file` for a client certificate. libvirt
local `qemu:///system` needs no token or TLS file. A `qemu+tls://HOST/system`
URI needs `ca_file` or `tls_fingerprint`.

Token file contents are the full Authorization value on one line:

```text
PVEAPIToken=photophore@pve!hub=THE-SECRET
```

```text
PBSAPIToken=photophore@pbs!hub:THE-SECRET
```

```sh
install -o photophore -g photophore -m 0600 /dev/null /etc/photophore/secrets/pve1.token
```

Write the value into that file with an editor running as the Photophore user.

## Scheduling and sync actor

The appliance timer `photophore-integrations.timer` runs
`scripts/run_integrations.py` every hour. With no arguments the script runs
every registered integration and every hypervisor endpoint whose `interval_s`
has elapsed since its last run. Pass `hypervisors` to run only the due
hypervisor endpoints. An admin who presses "Sync now" runs one endpoint at
once, without waiting for the interval.

Ledger rows need a real user id. The timer acts as the reserved user
`@system`, which the hub creates on first use. It cannot sign in: its name
fails the username pattern and it has no password hash. Timer rows in the
egress ledger therefore show `@system`, never a person. The "Sync now" route
uses the signed-in admin.

## Proxmox VE

Privileges were checked against the Proxmox VE API viewer on 2026-12-15 and
`pveum(1)` (`https://pve.proxmox.com/pve-docs/pveum.1.html`) the same day.

The built-in `PVEAuditor` role has Datastore.Audit, Mapping.Audit, Pool.Audit,
SDN.Audit, Sys.Audit, VM.Audit and VM.GuestAgent.Audit. It does not include
Sys.Syslog, which `/nodes/{node}/syslog` requires. The built-in role with
Sys.Syslog is `PVESysAdmin`, which also has Sys.Console (a node shell), so
never use it. Create a custom role instead:

```sh
pveum role add PhotophoreAudit --privs "Datastore.Audit,Mapping.Audit,Pool.Audit,SDN.Audit,Sys.Audit,VM.Audit,VM.GuestAgent.Audit,Sys.Syslog"
pveum user add photophore@pve --comment "Photophore read-only"
pveum acl modify / --users photophore@pve --roles PhotophoreAudit
pveum user token add photophore@pve hub --privsep 1 --expire <epoch>
pveum acl modify / --tokens 'photophore@pve!hub' --roles PhotophoreAudit
```

Use a future Unix epoch for `--expire`. Save the token value in the token
file with mode 0600. The token has privilege separation (`--privsep 1`), so
the token needs its own ACL as well as the user.

Endpoints and the privilege each needs (API viewer, 2026-12-15):

| Endpoint | Privilege |
|---|---|
| `GET /nodes`, `/nodes/{node}/version`, `/cluster/resources` | login |
| `GET /nodes/{node}/status`, `/nodes/{node}/firewall/options`, `/nodes/{node}/apt/update`, `/nodes/{node}/tasks`, `/cluster/firewall/options`, `/cluster/options` | Sys.Audit |
| `GET /nodes/{node}/network` | Sys.Audit (for the node config) |
| `GET /nodes/{node}/qemu/{vmid}/config`, `GET /nodes/{node}/lxc/{vmid}/config`, `GET /nodes/{node}/lxc/{vmid}/interfaces` | VM.Audit |
| `GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces` | VM.GuestAgent.Audit |
| `GET /nodes/{node}/syslog` | Sys.Syslog |
| `GET /cluster/log` | Sys.Syslog for all entries (role has it) |
| `GET /nodes/{node}/certificates/info` | login (readable) |
| `GET /access/users?full=1` | Sys.Audit on `/access/groups` (inherited from `/`) |
| `GET /access/users/{userid}/tfa` | Sys.Audit on `/access/groups` (inherited from `/`) |

All other needed endpoints are covered by VM.Audit on `/vms/{vmid}`.
`/nodes/{node}/apt/update` is a GET; Photophore never calls `POST
/nodes/{node}/apt/update` (which would refresh the package list).

What Photophore reads: nodes, guest list, guest config (onboot, tags, net0,
net1 and later), guest-agent IPv4 addresses, LXC interfaces, bridge and
address layout, datacenter and node firewall enable flags, pending update
list, node certificate expiry, users, API tokens and TFA state, and syslog
and failed tasks when `syslog = true`.

What Photophore never reads or does: passwords, tickets, VNC or shell
consoles, guest file reads through the guest agent (`VM.GuestAgent.FileRead`
and related), disk images, or any write endpoint. It never calls
`POST /nodes/{node}/apt/update`.

Posture findings: guest NIC with `firewall=0` on a bridge that is not
internal-only, datacenter or node firewall disabled, guest NIC on a bridge
that carries a node address (management bridge), pending security updates,
node certificate expiry under 21 days, API token without expiry, API token
with `privsep=0` on `root@pam`, and users without TFA. Each finding carries
a fix text. If `/access/users/{userid}/tfa` or another call returns 403, the
check is skipped and listed as `not checked`.

## Proxmox Backup Server

Role and command names were checked in the PBS 4.2 documentation on
2026-12-15 (`user-management.html` and `command-syntax.html` in
`https://pbs.proxmox.com/docs/`). PBS has no custom roles.

```sh
proxmox-backup-manager user create photophore@pbs --comment "Photophore read-only"
proxmox-backup-manager user generate-token photophore@pbs hub --expire <epoch>
proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id photophore@pbs
proxmox-backup-manager acl update /system Audit --auth-id photophore@pbs
proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id 'photophore@pbs!hub'
proxmox-backup-manager acl update /system Audit --auth-id 'photophore@pbs!hub'
```

The token gets its own ACLs because token permissions are limited to the
user's permissions and need explicit grants. `DatastoreAudit` on `/datastore`
allows datastore and snapshot listing. `Audit` on `/system` allows the system
log and task list (Sys.Audit). Save the token in the token file as
`PBSAPIToken=photophore@pbs!hub:THE-SECRET`.

What Photophore reads: `/version`, `/admin/datastore`,
`/admin/datastore/{store}/snapshots`, `/admin/verify`, `/admin/prune`,
`/admin/gc`, and with `syslog = true`, `/nodes/localhost/syslog` and
`/nodes/localhost/tasks`. Posture findings: a guest whose newest backup is
older than 7 days, a failed verify job, a failed prune job and a failed
garbage collection job. Node certificate expiry is not checked on PBS
because `/nodes/{node}/certificates/info` needs Sys.Modify on
`/system/certificates`.

What Photophore never reads: backup chunk data, catalogs, encryption keys,
tape contents, remote passwords or any write endpoint.

## libvirt (KVM/QEMU)

`virsh -r` (`--readonly`) was checked in the virsh manual on 2026-12-15
(`https://libvirt.org/manpages/virsh.html`). Install the client and give the
Photophore user access to the system libvirt socket:

```sh
apt install libvirt-clients
usermod -aG libvirt photophore
```

Use `url = "qemu:///system"` for a local connection. For a LAN host use
`url = "qemu+tls://192.168.1.20/system"` with `ca_file` or
`tls_fingerprint`. The URI host must be loopback or private LAN. `qemu+ssh`
and `qemu+tcp` are refused in v1. No token file is read for libvirt.

Commands run, all with `-r`: `version`, `list --all --name`, `dominfo`,
`domiflist`, `domifaddr --source agent` (running guests), `net-list --all
--name`, `net-info`, `nwfilter-list`. Photophore never runs a command that
starts, stops, defines, undefines or changes a domain or network. If no
libvirt client certificate is configured on the hub host, `qemu+tls` cannot
connect; v1 does not read a client key.

Posture findings for libvirt in v1: none beyond inventory and changes. The
adapter records domains, states, NICs, networks and nwfilter names.

## Incus

Use the local unix socket `url = "unix:///var/lib/incus/unix.socket"` when
Photophore runs on the Incus host, or HTTPS with a client certificate
restricted to one project. The restricted certificate command was checked in
the Incus documentation (`incus config trust add-certificate`) on 2026-12-15:

```sh
incus config trust add-certificate photophore.crt --restricted --projects <project>
```

If your Incus version requires a project to exist first, create it and pass
its name. Put the certificate and key paths in `client_cert_file` and
`client_key_file` (key mode 0600). A restricted certificate is limited to the
named projects and cannot change server settings or trust entries. Confirm
the read access on your Incus version before you rely on it.

What Photophore reads: `GET /1.0`, `GET /1.0/instances?recursion=1`,
`GET /1.0/instances/{name}/state` for running instances,
`GET /1.0/networks?recursion=1` and `GET /1.0/profiles?recursion=1`. It reads
instance config, devices, profiles, network config and `security.*` flags.
A privileged container (`security.privileged=true`) is a high finding. Incus
syslog is not read in v1 even when `syslog = true`.

What Photophore never does: create, start, stop, delete or update an
instance, project, profile or network, or read instance file contents.

## What it feeds

Inventory from every platform upserts `assets` rows so scanner hosts and
guests join by MAC or IP to one asset id. NIC data holds MAC, bridge or
network, VLAN tag and firewall flag. Guest-agent IPs are added when the guest
is running.

Events go under keyless sensor rows named `integ-<kind>-<name>` (for example
`integ-proxmox-pve1`):

- `hv.inventory`: counts, networks and profiles.
- `hv.version`: product (`pve-manager`, `proxmox-backup-server`, `libvirt`,
  `incus`) and version. ExploitGraph reads these as observed products.
- Posture is written when it is new or changed, and once a day while it stays
  true. A condition that a finished check no longer reports is written as
  `hv.posture` with `clear: true`, and its finding closes. A check that could
  not run (see `not_checked` in the run summary) closes nothing.
- Guests with the same problem on one bridge are one finding with one member
  per guest NIC, for `guest-on-management-bridge` and `nic-firewall-off`.
- `hv.posture`: one event per posture problem, derived into a finding with a
  fix text.
- `hv.change`: `guest-created`, `guest-removed`, `nic-changed`,
  `token-added`, `user-added`, `node-joined`. The first sync sets a baseline
  and raises no changes.
- `hv.auth`: failed authentication and successful `root@pam` logins from a
  new address (Proxmox VE and PBS syslog).
- `hv.task`: failed tasks.

Log lines are stripped of control characters and capped at 500 characters.
Log cursors are kept in the `settings` table per endpoint, so each sync reads
only entries after the last cursor. No schema migration is needed.

## Plan for other hypervisors

No code in v1. Each one follows the same rules: GET or read-only calls only,
a scoped token or certificate in a `*_file`, TLS verification, local or LAN
hosts only, egress ledger rows, and visible status.

- XCP-ng / Xen Orchestra: use a Xen Orchestra user token with read-only
  permission on the pool, or the XAPI read-only session user. Read hosts,
  VMs, networks and host patches. XAPI needs a scoped readonly account and
  should connect only to a private XAPI host.
- VMware ESXi / vCenter: create a read-only or auditor role user, or a
  restricted API session. Read hosts, VMs, networks, port groups and
  firewall rules. vCenter certificates need a CA file or pin. No write
  permission and no console ticket.
- Hyper-V: read through a local read-only PowerShell session or Windows
  remote management with a least-privilege account. Read VMs, switches and
  firewall state. Credentials stay in an operator-only file and the host
  must be on the LAN.

Each future adapter needs the same tests: GET-only, token never in output,
public address refused, response cap, cursor, MAC asset join and fixtures
from the API docs.

## Tests

`tests/test_hypervisors.py` uses hand-made JSON fixtures under
`tests/fixtures/hypervisors/` and never calls a real hypervisor or a real
network address. It covers the read-only assertion, token never in output,
public address refusal, response cap, log cursor, MAC asset join, posture
findings and the basic and advanced page views.
