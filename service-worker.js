// Retire the old offline shell without touching local records or unrelated caches.
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{
 await self.clients.claim();
 const names=await caches.keys();
 await Promise.all(names.filter(name=>/^cronogramas-pwa-v\d+$/.test(name)).map(name=>caches.delete(name)));
})()));
