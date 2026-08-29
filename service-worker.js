// Vyrify service worker.
// Goal: once the app has been opened online, the checker keeps working
// with no connection — including the OCR/PDF/QR libraries it loads
// from a CDN, since those are cached the first time they're used.

const CACHE_VERSION = "v3";
const STATIC_CACHE = `vyrify-static-${CACHE_VERSION}`;
const RUNTIME_CACHE = `vyrify-runtime-${CACHE_VERSION}`;

// Same-origin files needed to render the app shell offline.
const APP_SHELL = [
    "./",
    "./index.html",
    "./style.css",
    "./script.js",
    "./reveal.js",
    "./favicon.svg",
    "./manifest.webmanifest",
    "./icons/icon-192.png",
    "./icons/icon-512.png"
];

self.addEventListener("install", (event) => {
    event.waitUntil(
        caches
            .open(STATIC_CACHE)
            .then((cache) => cache.addAll(APP_SHELL))
            .then(() => self.skipWaiting())
    );
});

self.addEventListener("activate", (event) => {
    event.waitUntil(
        caches
            .keys()
            .then((keys) =>
                Promise.all(
                    keys
                        .filter(
                            (key) =>
                                key !== STATIC_CACHE &&
                                key !== RUNTIME_CACHE
                        )
                        .map((key) => caches.delete(key))
                )
            )
            .then(() => self.clients.claim())
    );
});

self.addEventListener("fetch", (event) => {
    const { request } = event;

    // Only cache safe, cacheable GET requests.
    if (request.method !== "GET") {
        return;
    }

    const url = new URL(request.url);

    // Page navigations: try the network first so updates are picked up
    // while online, but fall back to the cached shell when offline.
    if (request.mode === "navigate") {
        event.respondWith(
            fetch(request)
                .then((response) => {
                    const copy = response.clone();
                    caches
                        .open(STATIC_CACHE)
                        .then((cache) =>
                            cache.put("./index.html", copy)
                        );
                    return response;
                })
                .catch(() => caches.match("./index.html"))
        );
        return;
    }

    // Same-origin assets (CSS, JS, icons): stale-while-revalidate, so
    // the cached copy loads instantly and refreshes in the background.
    if (url.origin === self.location.origin) {
        event.respondWith(
            caches.match(request).then((cached) => {
                const network = fetch(request)
                    .then((response) => {
                        if (response && response.status === 200) {
                            const copy = response.clone();
                            caches
                                .open(STATIC_CACHE)
                                .then((cache) =>
                                    cache.put(request, copy)
                                );
                        }
                        return response;
                    })
                    .catch(() => cached);

                return cached || network;
            })
        );
        return;
    }

    // Cross-origin (Google Fonts, the jsQR/Tesseract/pdf.js CDN files,
    // and Tesseract's language data): cache the first successful fetch,
    // then serve straight from cache so the checker works offline too.
    event.respondWith(
        caches.match(request).then((cached) => {
            if (cached) {
                return cached;
            }

            return fetch(request)
                .then((response) => {
                    const copy = response.clone();
                    caches
                        .open(RUNTIME_CACHE)
                        .then((cache) => cache.put(request, copy));
                    return response;
                })
                .catch(() => cached);
        })
    );
});
