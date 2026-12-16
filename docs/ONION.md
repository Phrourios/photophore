# Tor onion service (optional, operator decision)

Putting Photophore on the Tor onion network makes it reachable without the
tailnet, by anyone who learns the .onion address. That crosses the
"tailnet-only" line the rest of this deployment lives on. It is allowed, but
it is the operator's call, made in writing, not a default.

## Steps

If the operator decides yes:

1. Install tor (`pacman -S tor` on Arch, `apt install tor` on Debian).
2. In `/etc/tor/torrc`:

   ```
   HiddenServiceDir /var/lib/tor/photophore/
   HiddenServiceVersion 3
   HiddenServicePort 8420 127.0.0.1:8420
   ```

3. `systemctl restart tor` and read the hostname:
   `cat /var/lib/tor/photophore/hostname`.
4. The app binds loopback already; no app change needed. The installer
   now serves TLS 1.3 on the hub. A HiddenServicePort forwards raw TCP, so
   a client must trust the local CA and the certificate must name the
   `.onion` host. Reissue it with `photophore_ca.py issue --name hub
   --dns <onion-host> --force`, or use the Docker image with plain HTTP
   behind Tor and leave `PHOTOPHORE_HTTPS` unset.

## Notes

- The .onion address is stable as long as the HiddenServiceDir key exists.
  Back it up with the rest of `data/` custody.
- Access logs: tor sees connections; the instance sees only tor. The network
  ledger is unaffected: outbound calls still go through `app/egress.py`.
- Do not enable this without the operator's written yes in the project
  notes. Record the date and the decision there.