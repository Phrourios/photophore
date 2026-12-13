/* Photophore service worker.
 *
 * Scope: static assets only. This is a security console, so the worker never
 * caches an HTML page, an API response or anything that carries a session.
 * The one HTML file in the cache is the static offline notice, which holds no
 * data. Navigations go to the network first and fall back to that notice.
 */
const CACHE = "photophore-static-v1";
const OFFLINE = "/static/offline.html";
const PRECACHE = [
  OFFLINE,
  "/static/css/app.css",
  "/static/icons/favicon.svg",
  "/static/icons/icon-192.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) => cache.addAll(PRECACHE))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  // Navigations: network first. The cache only supplies the offline notice.
  if (request.mode === "navigate") {
    event.respondWith(fetch(request).catch(() => caches.match(OFFLINE)));
    return;
  }

  // Static assets: network first, cache as the offline copy. A hub update
  // changes CSS and JS under the same path, so a cache-first worker would keep
  // serving the old files until someone bumps CACHE by hand.
  if (url.pathname.startsWith("/static/")) {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok && response.type === "basic") {
            const copy = response.clone();
            caches.open(CACHE).then((cache) => cache.put(request, copy));
          }
          return response;
        })
        .catch(() => caches.match(request))
    );
    return;
  }

  // Everything else (API, forms, application pages) stays network only.
});
