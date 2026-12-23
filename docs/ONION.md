# Tor onion service

An onion service lets you reach the hub over Tor without a VPN. Use it only if
[Tailscale](DEPLOY.md#tailnet-access) or an SSH tunnel does not work for you.
Photophore does not turn it on; you set it up in Tor.

!!! warning "This exposes the login page"
    Anyone who learns the `.onion` address can reach the hub's login page. Turn
    on two-factor sign-in on `/security` first, and keep the address private.

## 1. Install Tor

Use `apt install tor` on Debian and Ubuntu, or `pacman -S tor` on Arch Linux.

## 2. Add the service

Add these lines to `/etc/tor/torrc`:

```text
HiddenServiceDir /var/lib/tor/photophore/
HiddenServiceVersion 3
HiddenServicePort 8420 127.0.0.1:8420
```

## 3. Restart Tor and read the address

```sh
sudo systemctl restart tor
sudo cat /var/lib/tor/photophore/hostname
```

## 4. Match the certificate

The installers serve the hub over TLS 1.3, and Tor forwards raw TCP, so the
certificate must name the `.onion` host. Reissue it, then restart the hub:

```sh
.venv/bin/python scripts/photophore_ca.py --dir <data>/tls issue --name hub \
    --dns <onion-host> --dns localhost --ip 127.0.0.1 --force
```

The new certificate replaces the old one, so list every other name and address
that your clients and sensors use. Trust the local CA in the browser that opens
the `.onion` address.

The Docker image serves plain HTTP. Skip this step for Docker and leave
`PHOTOPHORE_HTTPS` unset; Tor encrypts the connection.

## Limits

- The hub sees each visitor as a local connection from Tor, so its logs hold no
  client address.
- The address depends on the keys in `/var/lib/tor/photophore/`. Back up that
  folder with your other secrets, or you get a new address after a rebuild.
- The onion service covers incoming connections only. The hub's outbound calls
  do not use Tor. You can still see them in the network ledger.
