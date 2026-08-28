// Nanobot PWA Service Worker
const CACHE_NAME = 'nanobot-v5';
const urlsToCache = [
  '/',
  '/static/css/dashboard.css',
  '/static/js/dashboard.js',
  '/static/js/honeyports_fase7.js',
  '/static/js/honeyports_fase13.js',
  '/static/js/honeyports_fase17.js',
  '/manifest.json'
];

// Installa service worker e cache risorse
self.addEventListener('install', event => {
  console.log('[SW] Installazione...');
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => {
        console.log('[SW] Cache aperta');
        return cache.addAll(urlsToCache);
      })
  );
  self.skipWaiting();
});

// Attiva service worker
self.addEventListener('activate', event => {
  console.log('[SW] Attivazione...');
  event.waitUntil(
    caches.keys().then(cacheNames => {
      return Promise.all(
        cacheNames.map(cacheName => {
          if (cacheName !== CACHE_NAME) {
            console.log('[SW] Elimino cache vecchia:', cacheName);
            return caches.delete(cacheName);
          }
        })
      );
    })
  );
  self.clients.claim();
});

// Intercepta fetch e usa cache quando offline
self.addEventListener('fetch', event => {
  event.respondWith(
    caches.match(event.request)
      .then(response => {
        // Cache hit - ritorna risposta dalla cache
        if (response) {
          return response;
        }
        
        // Fetch dalla rete
        return fetch(event.request).then(
          response => {
            // Controlla se risposta valida
            if (!response || response.status !== 200 || response.type !== 'basic') {
              return response;
            }
            
            // Clona risposta (perché è uno stream)
            const responseToCache = response.clone();
            
            caches.open(CACHE_NAME)
              .then(cache => {
                cache.put(event.request, responseToCache);
              });
            
            return response;
          }
        );
      })
  );
});

// Push notifications (preparazione per SOAR alerts)
self.addEventListener('push', event => {
  console.log('[SW] Push ricevuto:', event.data ? event.data.text() : 'no data');
  
  const options = {
    body: event.data ? event.data.text() : 'Nuovo alert',
    icon: '/static/icons/icon-192.png',
    badge: '/static/icons/icon-192.png',
    vibrate: [200, 100, 200],
    data: {
      dateOfArrival: Date.now(),
      primaryKey: 1
    },
    actions: [
      { action: 'view', title: 'Visualizza' },
      { action: 'close', title: 'Chiudi' }
    ]
  };
  
  event.waitUntil(
    self.registration.showNotification('Nanobot Alert', options)
  );
});

// Click su notifica
self.addEventListener('notificationclick', event => {
  console.log('[SW] Notifica cliccata:', event.action);
  event.notification.close();
  
  if (event.action === 'view') {
    event.waitUntil(
      clients.openWindow('/')
    );
  }
});
