/* Self-hosted COOP/COEP service worker for static hosts (GitHub Pages).
 * Enables SharedArrayBuffer / crossOriginIsolated without external scripts.
 */
(() => {
  const RELOAD_FLAG = 'coiReloaded';

  if (typeof window === 'undefined') {
    self.addEventListener('install', () => {
      self.skipWaiting();
    });

    self.addEventListener('activate', (event) => {
      event.waitUntil(self.clients.claim());
    });

    self.addEventListener('fetch', (event) => {
      const req = event.request;
      if (req.cache === 'only-if-cached' && req.mode !== 'same-origin') {
        return;
      }
      if (!req.url.startsWith(self.location.origin)) {
        return;
      }
      event.respondWith(
        fetch(req)
          .then((res) => {
            if (res.status === 0 || res.type === 'opaqueredirect') {
              return res;
            }
            const headers = new Headers(res.headers);
            headers.set('Cross-Origin-Opener-Policy', 'same-origin');
            headers.set('Cross-Origin-Embedder-Policy', 'require-corp');
            headers.set('Cross-Origin-Resource-Policy', 'cross-origin');
            const body =
              res.status === 204 || res.status === 205 || res.status === 304 ? null : res.body;
            return new Response(body, {
              status: res.status,
              statusText: res.statusText,
              headers,
            });
          })
          .catch((err) => {
            console.error('[coi-sw] fetch failed:', req.url, err);
            throw err;
          }),
      );
    });
    return;
  }

  if (window.crossOriginIsolated) {
    try {
      window.sessionStorage.removeItem(RELOAD_FLAG);
    } catch {
      // ignore storage errors
    }
    return;
  }

  if (!('serviceWorker' in navigator) || !window.isSecureContext) {
    return;
  }

  // Inside a cross-origin iframe, registering a service worker cannot enable
  // crossOriginIsolated unless the parent document also sends COOP/COEP headers.
  if (window.self !== window.top) {
    return;
  }

  const reloadOnce = () => {
    try {
      if (window.sessionStorage.getItem(RELOAD_FLAG) === '1') {
        return;
      }
      window.sessionStorage.setItem(RELOAD_FLAG, '1');
    } catch {
      // ignore storage errors and still reload once
    }
    window.location.reload();
  };

  const swUrl =
    (document.currentScript && document.currentScript.src) ||
    new URL('./coi-serviceworker.js', window.location.href).href;

  navigator.serviceWorker
    .register(swUrl)
    .then((registration) => {
      if (navigator.serviceWorker.controller) {
        reloadOnce();
        return;
      }
      const onControllerChange = () => {
        if (navigator.serviceWorker.controller && !window.crossOriginIsolated) {
          reloadOnce();
        }
      };
      navigator.serviceWorker.addEventListener('controllerchange', onControllerChange, {
        once: true,
      });
      registration.addEventListener('updatefound', () => {
        const installing = registration.installing;
        if (!installing) return;
        installing.addEventListener('statechange', () => {
          if (installing.state === 'activated' && !window.crossOriginIsolated) {
            if (navigator.serviceWorker.controller) {
              reloadOnce();
            }
          }
        });
      });
      navigator.serviceWorker.ready.then(() => {
        if (!window.crossOriginIsolated && navigator.serviceWorker.controller) {
          reloadOnce();
        }
      });
    })
    .catch((err) => {
      console.error('[coi-sw] registration failed:', err);
    });
})();
