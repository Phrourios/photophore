# Install the hub as an app

You can install the hub from your browser and open the console in its own
window on a phone or a desktop. You need no app store, account or build step.

## Install it

1. Open the hub at an address from the table below that allows an install.
2. Use your browser's install option, such as **Install app** or **Add to Home
   Screen**.

| How you reach the hub | Install |
|---|---|
| Tailscale Serve hostname over `https` | Yes |
| SSH tunnel to `https://127.0.0.1:8420` (installer, local CA trusted) | Yes |
| SSH tunnel to `http://127.0.0.1:8420` (Docker image) | Yes |
| Plain `http://` address on the LAN | No. Browsers run a service worker only on `https` or loopback |

## Offline behavior

If the browser cannot reach the hub, the app shows an offline notice. It does not
show an old copy of a page, because the console must not present stale data as
current.

The service worker caches static files under `/static/`: CSS, scripts and icons.
It does not cache a page, an API response or session data. It asks the network
first, so you get new files on the next load after a hub update.

## Files

| File | Use |
|---|---|
| `static/manifest.webmanifest` | Install metadata, served at `/manifest.webmanifest` |
| `static/icons/` | Favicon, touch icon and the 192, 512 and maskable PNGs |
| `static/sw.js` | Service worker, served at `/sw.js` |
| `static/offline.html` | The offline notice |
| `static/js/pwa.js` | Registers the worker |

Run `scripts/build_icons.sh` to rebuild the icons from `docs/brand/favicon.svg`.

## Next steps

- [Reach the hub over Tailscale](DEPLOY.md#tailnet-access)
- [Send alerts to your phone](ALERTS.md)
