/* 드림공동체 46셀 — Service Worker (정적 셸 + 암호문 오프라인 캐시) */
var VERSION = 'dream46-bff702a655';
var CORE = [
  './',
  './index.html',
  './manifest.webmanifest',
  './enc_payload.json',
  './icons/apple-touch-icon.png',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png'
];
var NETWORK_FIRST = { '': 1, 'index.html': 1, 'enc_payload.json': 1, 'manifest.webmanifest': 1 };

self.addEventListener('install', function(event){
  event.waitUntil(
    caches.open(VERSION).then(function(cache){
      return cache.addAll(CORE);
    }).then(function(){
      return self.skipWaiting();
    })
  );
});

self.addEventListener('activate', function(event){
  event.waitUntil(
    caches.keys().then(function(keys){
      return Promise.all(keys.map(function(k){
        if (k.indexOf('dream46-') === 0 && k !== VERSION) return caches.delete(k);
        return null;
      }));
    }).then(function(){
      return self.clients.claim();
    })
  );
});

function withTimeout(promise, ms){
  return new Promise(function(resolve, reject){
    var timer = setTimeout(function(){ reject(new Error('timeout')); }, ms);
    promise.then(function(v){ clearTimeout(timer); resolve(v); }, function(e){ clearTimeout(timer); reject(e); });
  });
}

function networkFirst(request, key){
  return caches.open(VERSION).then(function(cache){
    var net = fetch(request).then(function(res){
      if (res && res.ok) {
        try { cache.put(key, res.clone()).catch(function(){}); } catch (e) {}
      }
      return res;
    });
    net.catch(function(){});
    return withTimeout(net, 4500).catch(function(){
      return cache.match(key, {ignoreSearch: true}).then(function(hit){
        if (hit) return hit;
        return net;
      });
    });
  });
}

self.addEventListener('fetch', function(event){
  var req = event.request;
  if (req.method !== 'GET') return;
  var url;
  try { url = new URL(req.url); } catch (e) { return; }
  var scope = new URL(self.registration.scope);
  if (url.origin !== scope.origin) return;
  if (url.pathname.indexOf(scope.pathname) !== 0) return;

  if (req.mode === 'navigate') {
    event.respondWith(networkFirst(req, './index.html'));
    return;
  }

  var path = url.pathname.slice(scope.pathname.length);
  if (NETWORK_FIRST[path]) {
    event.respondWith(networkFirst(req, './' + path));
    return;
  }

  // 아이콘 등 정적 파일: 캐시 우선
  event.respondWith(
    caches.open(VERSION).then(function(cache){
      return cache.match(req, {ignoreSearch: true}).then(function(hit){
        if (hit) return hit;
        return fetch(req).then(function(res){
          if (res && res.ok) {
            try { cache.put(req, res.clone()).catch(function(){}); } catch (e) {}
          }
          return res;
        });
      });
    })
  );
});
