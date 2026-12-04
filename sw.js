// Service worker: aplikace se otevře i bez internetu (platby se pak uloží do fronty).
// Strategie "nejdřív síť": když je internet, vždy se načte nejnovější verze ze serveru,
// takže úpravy správce se v telefonu projeví hned po dalším otevření.
const CACHE = 'pokladna-v3';
const FILES = ['./', 'index.html', 'eet.js', 'playground-cert.js', 'manifest.webmanifest', 'icon.svg'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)));
  self.skipWaiting();
});
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin) return; // EET server neřešíme
  e.respondWith(
    fetch(e.request)
      .then((res) => {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(e.request, copy));
        return res;
      })
      .catch(() => caches.match(e.request))
  );
});
