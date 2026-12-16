# Install the hub as an app

The hub ships a web app manifest, icons and a service worker, so a browser can
install it as a standalone app window. No store, no account and no build step
are needed.

## Requirements

A service worker runs only in a secure context. The hub must be reached over
`https` or from `http://localhost` or `http://127.0.0.1`.

- Tailscale Serve gives `https`, so install works on the tailnet hostname.
- An SSH tunnel to `https://127.0.0.1:8420` (installer, with the local CA
  trusted) or `http://127.0.0.1:8420` (Docker image) is a secure context too.
- A plain `http://` address on the LAN is not, and the browser will not
  register the worker there. The page still works; only the offline fallback
  and the install prompt are absent.

## What the worker does

The worker (`/sw.js`, served from the site root) caches only static assets
under `/static/`: CSS, the registration script and icons. It never caches an
HTML page, an API response or anything that carries a session.

Static files also go to the network first; the cache holds an offline copy.
A hub update changes CSS and JS under the same paths, so the browser picks
them up on the next load. The hub serves `/sw.js` with `Cache-Control:
no-cache`, so a new worker reaches the browser too.

Navigations go to the network first. If the hub is unreachable, the browser
shows a static notice that says the hub cannot be reached. Cached pages are
not shown on purpose, because the console must not serve stale data.

## Where the files live

| File | Use |
|---|---|
| `static/manifest.webmanifest` | Install metadata, served by `/manifest.webmanifest` |
| `static/icons/` | Favicon, touch icon and the 192, 512 and maskable PNGs |
| `static/sw.js` | Service worker, served by `/sw.js` at root scope |
| `static/offline.html` | The offline notice |
| `static/js/pwa.js` | Registers the worker |

Regenerate the icons with `scripts/build_icons.sh`. The script reads
`docs/brand/favicon.svg` and writes every size, so the art has one source.
