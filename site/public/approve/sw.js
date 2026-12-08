// Parole approvals service worker. Pushes carry no payload: the notification is always the same
// generic line, so nothing about the request passes through Apple's or Google's push servers.
// No fetch handler and no cache: the page is always loaded fresh from parole.sh.

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  e.waitUntil(
    (async () => {
      await self.registration.showNotification("Parole needs your approval", {
        body: "Open to see what your agent wants to do.",
        tag: "parole-approve",
        renotify: true,
        icon: "/icon-512.png",
        badge: "/favicon-32.png",
      });
      for (const c of await self.clients.matchAll({ type: "window" })) c.postMessage("refresh");
    })(),
  );
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(
    (async () => {
      const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      for (const c of all) {
        if (new URL(c.url).pathname.startsWith("/approve/")) {
          c.postMessage("refresh");
          return c.focus();
        }
      }
      return self.clients.openWindow("/approve/");
    })(),
  );
});
