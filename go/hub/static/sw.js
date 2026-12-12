// keisi-hub service worker: shows a push notification (title and body are
// fixed words, counts and names from the hub) and opens the page it names, a
// review or a deploy of the hub's and nothing else, when tapped.
'use strict';
self.addEventListener('push', function (event) {
  var d = { title: 'keisi-hub', body: 'A new build finished.' };
  try { if (event.data) d = event.data.json(); } catch (e) { /* keep the default */ }
  event.waitUntil(self.registration.showNotification(String(d.title || 'keisi-hub'), {
    body: String(d.body || ''), icon: '/static/icon-192.png', tag: String(d.title || 'keisi-hub'),
    renotify: true, // the same news again (a daily reminder) is heard again
    data: String(d.url || '/')
  }));
});
self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  var u = String(event.notification.data || '/');
  event.waitUntil(self.clients.openWindow(/^\/(review|job)\/[0-9a-f]{32}$/.test(u) ? u : '/'));
});
