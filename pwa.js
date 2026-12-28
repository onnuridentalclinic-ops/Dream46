/* Service Worker 등록 — 첫 1회 접속 후 완전 오프라인 동작용 */
(function () {
  'use strict';
  if (!('serviceWorker' in navigator)) return;
  function register() {
    try {
      navigator.serviceWorker.register('./sw.js', { scope: './', updateViaCache: 'none' })
        .then(function (reg) {
          try { if (reg && reg.update) reg.update(); } catch (e) {}
        })
        .catch(function () {});
    } catch (e) {}
  }
  if (document.readyState === 'complete') register();
  else window.addEventListener('load', register);
})();
