/* Register the service worker from a static file. The CSP allows scripts from
 * 'self' and a nonce only, so this file carries no inline script. */
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {
      /* A page without a worker still works. The hub needs no install step. */
    });
  });
}
