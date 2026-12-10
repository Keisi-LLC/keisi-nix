// keisi-hub service worker: shows a push notification (title and body are
// an app name and a tag, from the hub) and opens the hub when tapped.
'use strict';
self.addEventListener('push', function (event) {
  var d = { title: 'keisi-hub', body: 'A new build finished.' };
  try { if (event.data) d = event.data.json(); } catch (e) { /* keep the default */ }
  event.waitUntil(self.registration.showNotification(String(d.title || 'keisi-hub'), {
    body: String(d.body || ''), icon: '/static/icon-192.png', tag: String(d.title || 'keisi-hub')
  }));
});
self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  event.waitUntil(self.clients.openWindow('/'));
});
