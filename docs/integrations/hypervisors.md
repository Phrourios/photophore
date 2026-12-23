# Hypervisor integrations

Photophore reads your guests, hosts and security settings from Proxmox VE,
Proxmox Backup Server (PBS), libvirt (KVM/QEMU) and Incus. Use this to find
guests without a firewall, stale backups, tokens that never expire and changes
you did not make. The integration is read only and connects only to loopback or
private LAN addresses.

| Hypervisor | Inventory and changes | Posture findings | Logs and failed tasks |
|---|---|---|---|
| Proxmox VE | Yes | Yes | With `syslog = true` |
| PBS | Yes | Yes | With `syslog = true` |
| Incus | Yes | Privileged containers | No |
| libvirt | Yes | No | No |

## Set up

1. Create a read-only account on the hypervisor. Each section below has the
   commands.
2. Create an empty token file, then write the token into it with an editor that
   runs as the Photophore user. The file holds the full `Authorization` value on
   one line.

    ```sh
    install -o photophore -g photophore -m 0600 /dev/null /etc/photophore/secrets/pve1.token
    ```

3. Create a TOML file, mode 0640 or stricter, with one `[[hypervisor]]` block per
   endpoint.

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

4. Set `PHOTOPHORE_HYPERVISORS` to the path of that file and restart the hub.
5. Open **Connectors**, choose the **Advanced** view and press **Sync now** for
   the endpoint.

## Settings

| Key | Use |
|---|---|
| `kind` | `proxmox`, `pbs`, `libvirt` or `incus` |
| `name` | Your name for the endpoint |
| `url` | Address of the endpoint |
| `token_file` | Required for Proxmox VE and PBS. Mode 0600 or stricter, not a symlink |
| `ca_file` or `tls_fingerprint` | One of them is required for Proxmox VE, PBS, Incus over HTTPS and `qemu+tls` |
| `client_cert_file`, `client_key_file` | Client certificate for Incus. The key file needs mode 0600 or stricter |
| `interval_s` | Shortest time between scheduled syncs, 60 to 86400 seconds, default 300 |
| `syslog` | Read logs and failed tasks. Default `false` |

The hub refuses a file with an unknown key, so it rejects a token written in the
TOML file. Proxmox uses its own CA by default: export the node certificate to
`ca_file`, or pin its sha256.

## Schedule

On the appliance, `photophore-integrations.timer` runs
`scripts/run_integrations.py` once an hour. The script syncs each endpoint whose
`interval_s` has passed, so an interval below one hour needs a faster timer. Pass
`hypervisors` to run only the hypervisor endpoints:

```sh
python3 scripts/run_integrations.py hypervisors
```

Timer runs show in the egress ledger as `@system`, a reserved user that cannot
sign in. A run from **Sync now** shows the admin who pressed it.

## Proxmox VE

Create a custom role, a user and a token. Use a future Unix epoch for
`--expire`.

```sh
pveum role add PhotophoreAudit --privs "Datastore.Audit,Mapping.Audit,Pool.Audit,SDN.Audit,Sys.Audit,VM.Audit,VM.GuestAgent.Audit,Sys.Syslog"
pveum user add photophore@pve --comment "Photophore read-only"
pveum acl modify / --users photophore@pve --roles PhotophoreAudit
pveum user token add photophore@pve hub --privsep 1 --expire <epoch>
pveum acl modify / --tokens 'photophore@pve!hub' --roles PhotophoreAudit
```

With `--privsep 1`, the token needs its own ACL as well as the user. Token file
contents:

```text
PVEAPIToken=photophore@pve!hub=THE-SECRET
```

!!! warning

    Do not use the built-in `PVESysAdmin` role. It has `Sys.Syslog`, but also
    `Sys.Console`, which gives a node shell. The built-in `PVEAuditor` role has
    no `Sys.Syslog`, so Photophore cannot read the system log with it.

Photophore reads these endpoints:

| Endpoint | Privilege |
|---|---|
| `GET /nodes`, `/nodes/{node}/version`, `/cluster/resources` | login |
| `GET /nodes/{node}/status`, `/nodes/{node}/firewall/options`, `/nodes/{node}/apt/update`, `/nodes/{node}/tasks`, `/cluster/firewall/options`, `/cluster/options` | Sys.Audit |
| `GET /nodes/{node}/network` | Sys.Audit (for the node config) |
| `GET /nodes/{node}/qemu/{vmid}/config`, `/nodes/{node}/lxc/{vmid}/config`, `/nodes/{node}/lxc/{vmid}/interfaces` | VM.Audit |
| `GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces` | VM.GuestAgent.Audit |
| `GET /nodes/{node}/syslog`, `/cluster/log` | Sys.Syslog |
| `GET /nodes/{node}/certificates/info` | login |
| `GET /access/users?full=1`, `/access/users/{userid}/tfa` | Sys.Audit on `/access/groups` (inherited from `/`) |

Posture findings:

- Guest NIC with `firewall=0` on a bridge that is not internal-only
- Guest NIC on a bridge that carries a node address (management bridge)
- Datacenter or node firewall disabled
- Pending security updates
- Node certificate that expires in under 21 days
- API token without an expiry date
- API token with `privsep=0` on `root@pam`
- User without two-factor authentication

## Proxmox Backup Server

PBS has no custom roles. Give the user and the token the same two built-in
roles:

```sh
proxmox-backup-manager user create photophore@pbs --comment "Photophore read-only"
proxmox-backup-manager user generate-token photophore@pbs hub --expire <epoch>
proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id photophore@pbs
proxmox-backup-manager acl update /system Audit --auth-id photophore@pbs
proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id 'photophore@pbs!hub'
proxmox-backup-manager acl update /system Audit --auth-id 'photophore@pbs!hub'
```

`DatastoreAudit` lists datastores and snapshots. `Audit` on `/system` reads the
system log and task list. Token file contents:

```text
PBSAPIToken=photophore@pbs!hub:THE-SECRET
```

Photophore reads `/version`, `/admin/datastore`,
`/admin/datastore/{store}/snapshots`, `/admin/verify`, `/admin/prune` and
`/admin/gc`. With `syslog = true` it also reads `/nodes/localhost/syslog` and
`/nodes/localhost/tasks`.

Posture findings:

- Guest whose newest backup is older than 7 days
- Failed verify, prune or garbage collection job

Photophore does not check the PBS certificate expiry, because that call needs
Sys.Modify on `/system/certificates`.

## libvirt (KVM/QEMU)

Install the client and give the Photophore user access to the libvirt socket:

```sh
apt install libvirt-clients
usermod -aG libvirt photophore
```

| Connection | `url` |
|---|---|
| Same machine | `qemu:///system` |
| LAN host | `qemu+tls://192.168.1.20/system`, with `ca_file` or `tls_fingerprint` |

Photophore refuses `qemu+ssh` and `qemu+tcp`. For `qemu+tls`, set up the CA and
client certificate in the hub machine's own libvirt configuration. Photophore
does not pass `ca_file`, `tls_fingerprint` or a client key to `virsh`.

Photophore runs these commands, all with `virsh -r` (read only): `version`,
`list --all --name`, `dominfo`, `domiflist`, `domifaddr --source agent` for
running guests, `net-list --all --name`, `net-info` and `nwfilter-list`.

## Incus

On the Incus host itself, use `url = "unix:///var/lib/incus/unix.socket"`. From
another machine, use HTTPS and a client certificate that is limited to one
project:

```sh
incus config trust add-certificate photophore.crt --restricted --projects <project>
```

Put the certificate and key paths in `client_cert_file` and `client_key_file`. A
restricted certificate cannot change server settings or trust entries. Confirm
the read access on your Incus version before you rely on it.

Photophore reads `GET /1.0`, `GET /1.0/instances?recursion=1`,
`GET /1.0/instances/{name}/state` for running instances,
`GET /1.0/networks?recursion=1` and `GET /1.0/profiles?recursion=1`. A privileged
container (`security.privileged=true`) is a high finding.

## Events

Events go under the sensor `integ-<kind>-<name>`, such as `integ-proxmox-pve1`.

| Kind | Content |
|---|---|
| `hv.inventory` | Counts, networks and profiles |
| `hv.version` | Product (`pve-manager`, `proxmox-backup-server`, `libvirt`, `incus`) and version. [ExploitGraph](exploitgraph.md) reads these |
| `hv.posture` | One posture problem, with a fix. Sent when new or changed, then once a day |
| `hv.change` | `guest-created`, `guest-removed`, `nic-changed`, `token-added`, `user-added`, `node-joined` |
| `hv.auth` | Failed logins, and `root@pam` logins from a new address (Proxmox VE and PBS) |
| `hv.task` | Failed tasks |

- The first sync sets a baseline and reports no changes.
- A finding closes when a finished check no longer reports the problem. A check
  that could not run closes nothing.
- Guests with the same NIC problem on one bridge share one finding.
- Photophore joins guests to scanned hosts by MAC or IP address.

## Security

- HTTP adapters send GET requests only. No adapter can write to a hypervisor.
- Photophore uses API tokens and client certificates. It accepts no password,
  ticket or PAM login.
- It does not open consoles, read files in a guest or read disk images, backup
  contents or encryption keys.
- Each HTTP call goes in the egress ledger with the host and path. The token
  never appears in the ledger, an event, a log line or a page. A libvirt sync
  writes one ledger row.
- The hub refuses a public address when it loads the config.

## Limits

| Limit | Value |
|---|---|
| Response size | 4 MiB |
| Timeout | 20 seconds |
| Request rate | 1 per second per HTTP endpoint |
| Syslog | 500 lines read and 200 processed per node per sync |
| Log line length | 500 characters |
| Failed tasks | 200 |
| Guests per Proxmox endpoint | 500 |

An endpoint shows `not configured`, `ok`, `auth failed`, `tls mismatch`,
`unreachable` or `error`. If the role lacks a privilege, Photophore skips that
check and lists it as `not checked`.

There is no integration for XCP-ng, VMware ESXi, vCenter or Hyper-V.

## Next steps

- [ExploitGraph integration](exploitgraph.md)
- [Alert channels](../ALERTS.md)
