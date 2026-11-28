// Pehle internet se nayi file, internet na ho toh saved copy
const CACHE = 'private-chat-v2';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  const wanted = url.origin === location.origin ||
    ['unpkg.com', 'cdnjs.cloudflare.com', 'cdn.jsdelivr.net'].includes(url.hostname);
  if (e.request.method !== 'GET' || !wanted) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    try {
      const response = await fetch(e.request);
      if (response.ok || response.type === 'opaque') await cache.put(e.request, response.clone());
      return response;
    } catch (err) {
      const saved = await cache.match(e.request, { ignoreSearch: true });
      if (saved) return saved;
      throw err;
    }
  })());
});
