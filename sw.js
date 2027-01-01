/* 셀 출석·기도제목 — Service Worker v19 (완전 오프라인 프리캐시)
 *  - 설치 즉시 앱 셸(HTML/CSS/JS/암호문 번들/매니페스트/아이콘) 전부를 캐시에 저장한다.
 *  - 첫 1회 접속·설치 이후에는 인터넷 없이도 재열림·복호화·저장·새로고침이 동작한다.
 *  - 이전 v1(dream46-*) 캐시는 activate 시 자동 삭제한다.
 */
var VERSION = 'cell-attendance-pwa-v19';
var CORE = [
  './',
  './index.html',
  './app.css',
  './app.js',
  './bundle.js',
  './cells_index.js',
  './pwa.js',
  './manifest.webmanifest',
  './icons/apple-touch-icon.png',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(VERSION).then(function (cache) {
      // HTTP 캐시를 건너뛰고 새 파일을 받아 둔다.
      return cache.addAll(CORE.map(function (url) {
        return new Request(url, { cache: 'reload' });
      }));
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (k) {
        var ours = k.indexOf('dream46-') === 0 || k.indexOf('cell-attendance-pwa-') === 0;
        if (ours && k !== VERSION) return caches.delete(k);
        return null;
      }));
    }).then(function () {
      return self.clients.claim();
    })
  );
});

function withTimeout(promise, ms) {
  return new Promise(function (resolve, reject) {
    var timer = setTimeout(function () { reject(new Error('timeout')); }, ms);
    promise.then(function (v) { clearTimeout(timer); resolve(v); }, function (e) { clearTimeout(timer); reject(e); });
  });
}

function networkFirst(request, key) {
  return caches.open(VERSION).then(function (cache) {
    var net = fetch(request).then(function (res) {
      if (res && res.ok) {
        try { cache.put(key, res.clone()).catch(function () {}); } catch (e) {}
      }
      return res;
    });
    net.catch(function () {});
    return withTimeout(net, 4000).catch(function () {
      return cache.match(key, { ignoreSearch: true }).then(function (hit) {
        if (hit) return hit;
        return net;
      });
    });
  });
}

function cacheFirstRefresh(request) {
  return caches.open(VERSION).then(function (cache) {
    return cache.match(request, { ignoreSearch: true }).then(function (hit) {
      var net = fetch(request).then(function (res) {
        if (res && res.ok) {
          try { cache.put(request, res.clone()).catch(function () {}); } catch (e) {}
        }
        return res;
      });
      if (hit) {
        net.catch(function () {});
        return hit;
      }
      return net;
    });
  });
}

self.addEventListener('fetch', function (event) {
  var req = event.request;
  if (req.method !== 'GET') return;
  var url;
  try { url = new URL(req.url); } catch (e) { return; }
  var scope = new URL(self.registration.scope);
  if (url.origin !== scope.origin) return;
  if (url.pathname.indexOf(scope.pathname) !== 0) return;

  // 화면 이동(내비게이션): 네트워크 우선 + 실패/오프라인 시 캐시된 index.html
  if (req.mode === 'navigate') {
    event.respondWith(networkFirst(req, './index.html'));
    return;
  }

  // 앱 셸 자원: 캐시 우선(즉시 응답) + 백그라운드 갱신
  event.respondWith(cacheFirstRefresh(req));
});
