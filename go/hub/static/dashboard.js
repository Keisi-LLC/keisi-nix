// keisi-hub dashboard: turns Web Push notifications on and off. The
// service worker (/sw.js) shows them. textContent only.
'use strict';
(function () {
  var csrf = document.querySelector('meta[name="csrf"]').content;
  var vapid = document.querySelector('meta[name="vapid"]').content;
  var msg = document.getElementById('pushmsg');
  var on = document.getElementById('pushon');
  var off = document.getElementById('pushoff');
  function say(t) { msg.textContent = t; }
  function fromB64u(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), b = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
    return b;
  }
  function post(path, body) {
    return fetch(path, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(body)
    }).then(function (r) { return r.json(); });
  }
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
    say('This browser cannot receive notifications here. On an iPhone, add the hub to the Home Screen and open it from there.');
    return;
  }
  var reg = null;
  function show(sub) { on.hidden = !!sub; off.hidden = !sub; say(sub ? 'Notifications are on for this device.' : 'Notifications are off for this device.'); }
  navigator.serviceWorker.register('/sw.js', { scope: '/' }).then(function (r) {
    reg = r;
    return r.pushManager.getSubscription();
  }).then(show).catch(function () { say('Notifications are not available here.'); });

  on.addEventListener('click', function () {
    if (!reg) return;
    on.disabled = true;
    Notification.requestPermission().then(function (perm) {
      if (perm !== 'granted') { on.disabled = false; say('Notifications were not allowed. Allow them in the settings for this app.'); return null; }
      return reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64u(vapid) });
    }).then(function (sub) {
      if (!sub) return;
      var j = sub.toJSON();
      return post('/push/subscribe', { endpoint: j.endpoint, p256dh: j.keys.p256dh, auth: j.keys.auth }).then(function (d) {
        on.disabled = false;
        if (d && d.ok === true) { show(sub); } else { sub.unsubscribe(); say('The hub refused this push service.'); }
      });
    }).catch(function (e) { on.disabled = false; say('Could not turn notifications on (' + ((e && e.name) || 'error') + ').'); });
  });
  off.addEventListener('click', function () {
    if (!reg) return;
    reg.pushManager.getSubscription().then(function (sub) {
      if (!sub) { show(null); return; }
      var ep = sub.endpoint;
      return sub.unsubscribe().then(function () { return post('/push/unsubscribe', { endpoint: ep }); }).then(function () { show(null); });
    }).catch(function () { say('Could not turn notifications off.'); });
  });
})();
