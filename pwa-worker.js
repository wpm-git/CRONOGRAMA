// Only public installation assets. Never intercept navigations or API calls.
const assets = ['/manifest.webmanifest','/cronograma-192.png?v=13','/cronograma-512.png?v=13'];
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.method === 'GET' && url.origin === location.origin &&
      assets.includes(url.pathname + url.search)) event.respondWith(fetch(event.request));
});
