const CACHE_NAME = 'novma-pwa-v20';
const APP_SHELL = [
  './',
  './index2.html',
  './manifest.json?v=4',
  './models.json',
  './icon-192.png?v=4',
  './icon-512.png?v=4',
  './icon-maskable-512.png?v=4',
  './apple-touch-icon.png?v=4'
];

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => Promise.allSettled(APP_SHELL.map(url => cache.add(url))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('push', event => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch {
    payload = { title: 'Novma', body: event.data ? event.data.text() : '' };
  }
  const title = payload.title || 'Novma';
  const kind = payload.kind || 'calendar';
  const options = {
    body: payload.body || '',
    icon: './icon-192.png?v=4',
    badge: './icon-192.png?v=4',
    tag: payload.tag || `novma-${kind}-${Date.now()}`,
    silent: Boolean(payload.silent),
    data: {
      kind,
      eventId: payload.eventId || '',
      tab: payload.tab || ''
    }
  };
  if (Array.isArray(payload.vibrate) && payload.vibrate.length && !options.silent) {
    options.vibrate = payload.vibrate;
  } else if (!options.silent && (kind === 'quests' || kind === 'weekly' || kind === 'monthly')) {
    options.vibrate = [90, 50, 120];
  }
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const data = event.notification?.data || {};
  const kind = data.kind || 'calendar';
  const eventId = data.eventId || '';
  const tab = data.tab || '';
  const targetUrl = `./index2.html?open=${encodeURIComponent(kind)}${eventId ? `&eventId=${encodeURIComponent(eventId)}` : ''}${tab ? `&tab=${encodeURIComponent(tab)}` : ''}`;

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(clientList => {
      for (const client of clientList) {
        if ('focus' in client) {
          client.postMessage({ type: 'NOVMA_OPEN_TARGET', kind, eventId, tab });
          return client.focus();
        }
      }
      if (self.clients.openWindow) return self.clients.openWindow(targetUrl);
    })
  );
});

self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET') return;
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;

  event.respondWith(
    fetch(event.request)
      .then(res => {
        if (res && res.ok && res.type === 'basic') {
          const copy = res.clone();
          caches.open(CACHE_NAME).then(cache => cache.put(event.request, copy)).catch(() => {});
        }
        return res;
      })
      .catch(async () => {
        const cached = await caches.match(event.request);
        if (cached) return cached;
        if (event.request.mode === 'navigate') {
          return (await caches.match('./index2.html')) || (await caches.match('./'));
        }
        return Response.error();
      })
  );
});
