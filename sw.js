/* Thanh Vân Tiên Cảnh — service worker: chơi offline + cài lên màn hình chính.
   Tăng CACHE khi phát hành bản mới để client nhận file mới. */
const CACHE = 'thanhvan-v4';
const PRECACHE = [
  './',
  'index.html',
  'assets/three.min.js',
  'manifest.json',
  'icon.svg',
  'icon-192.png',
  'icon-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => Promise.allSettled(PRECACHE.map((u) => cache.add(u))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  /* API tài khoản/lưu tiến trình: luôn đi mạng, không cache */
  if (url.pathname.startsWith('/api/')) return;

  if (req.mode === 'navigate') {
    /* Trang chính: ưu tiên bản mới nhất, mất mạng thì dùng bản đã cache */
    event.respondWith(
      fetch(req)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put('index.html', copy));
          return res;
        })
        .catch(() => caches.match('index.html').then((r) => r || caches.match('./')))
    );
    return;
  }

  /* Tài nguyên tĩnh: trả cache ngay cho nhanh, đồng thời cập nhật nền */
  event.respondWith(
    caches.match(req).then((cached) => {
      const network = fetch(req)
        .then((res) => {
          if (res && res.ok) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put(req, copy));
          }
          return res;
        })
        .catch(() => cached);
      return cached || network;
    })
  );
});
