# Photophore scanner sensor

Finds what is on your network, what changed since the last run, and which
AI services answer without authentication. Sends signed events to the
Photophore ingest app. Python standard library plus the `nmap` binary.

## What a run does

1. Discovery: host discovery and a SYN scan of the top 1000 TCP ports plus
   the AI ports in `extra_ports`, over `scope.include`, minus `scope.deny`.
   A SYN scan never completes a connection.
2. Service detection: `nmap -sV --version-light` on each host's open ports,
   minus its `no_probe` ports.
3. AI service checks: read-only GETs from `checks/*.toml` on HTTP-like and
   AI ports, minus `no_probe` ports. No credentials, no redirects, a 4 s
   timeout and a 512 KB body cap.
4. Diff against the last run (the first run is the baseline) and queue the
   events in a local outbox.
5. Push the outbox to the hub in signed batches. Events that do not get
   through wait for the next run.

Each phase also sends a `scan.run` event, so the hub's scan ledger shows
what was probed, when, and how many results came back.

## Events

| Kind | When |
|---|---|
| `scan.run` | Each phase of each run (feeds the scan ledger) |
| `scan.host` | First run: one per host |
| `scan.diff` | Host new or gone, port opened or closed, service changed, auth lost, models added or removed, AI version changed, finding resolved |
| `ai.exposure` | AI service found, and each finding (no auth, open signup, info leak) |
| `sensor.health` | End of each run |

Text a remote host controls (banners, versions, model names) goes only in
`data` fields named `raw_*`, never in `summary` or `target`.

## Install (Debian 13 LXC)

```sh
apt-get install --no-install-recommends nmap python3 ca-certificates
useradd --system --home /var/lib/photophore-scanner --shell /usr/sbin/nologin photophore
mkdir -p /opt/photophore-scanner /etc/photophore-scanner /var/lib/photophore-scanner
# copy photophore_scanner/, checks/ and deploy/ to /opt/photophore-scanner
install -m 600 -o photophore -g photophore key /etc/photophore-scanner/key
install -m 640 -o root -g photophore scanner.toml /etc/photophore-scanner/scanner.toml
chown photophore:photophore /var/lib/photophore-scanner
cp /opt/photophore-scanner/deploy/photophore-scanner.{service,timer} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now photophore-scanner.timer
```

The key comes from the hub's Sensors page, which shows it once. Register
the sensor with the CT's address as its only source.

The service runs as `photophore` with `CAP_NET_RAW` and `CAP_NET_ADMIN`
only, at nice 10, idle IO class, `CPUQuota=50%` and `MemoryMax=256M`.

## Commands

```sh
cd /opt/photophore-scanner
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml scope-check 192.168.1.5
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml push
systemctl start photophore-scanner     # one run now
journalctl -u photophore-scanner
```

## Adding a check

Add a `[[check]]` block to a file in `checks/`. Use read-only GET paths
only; a test fails on paths that look like they generate, pull, load or
free anything. Put a specific check before a generic one: the first
`identify` that matches wins.
