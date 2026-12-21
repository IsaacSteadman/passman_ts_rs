import { clientHeader } from "./clientVersion";
import { messages } from "./failure";
// Service worker: keeps a copy of the app so it starts offline, and shows
// push notifications (boot key release requests). The vault is never handled
// here; API requests go straight to the network, and the vault cached for
// offline use is kept (encrypted) in IndexedDB by the page.
//
// Type-checked with tsconfig.sw.json (it needs the WebWorker types).

import { manifest, version } from "@parcel/service-worker";
import { openPushMessage } from "./pushKeys";

declare const self: ServiceWorkerGlobalScope;

const CACHE = `passman-${version}`;
/** The page itself, cached under this URL whatever query it was loaded with. */
const PAGE = "/";
/** How long a page load waits for the network before using the cached copy. */
const NETWORK_TIMEOUT_MS = 4000;

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(CACHE);
      await cache.addAll([PAGE, ...manifest]);
      // replace the previous version right away; the page loads everything it
      // needs at startup, so a running page isn't affected
      await self.skipWaiting();
    })(),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      for (const key of await caches.keys())
        if (key !== CACHE) await caches.delete(key);
      await self.clients.claim();
    })(),
  );
});

/** The network's response, or undefined if it failed or took too long. */
async function fromNetwork(request: Request): Promise<Response | undefined> {
  const timeout = new Promise<undefined>((resolve) =>
    setTimeout(resolve, NETWORK_TIMEOUT_MS),
  );
  const network = fetch(request).catch(() => undefined);
  return Promise.race([network, timeout]);
}

self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return;

  if (request.mode === "navigate") {
    // the page: the latest from the network, so updates apply on the next
    // load; the cached copy when offline
    event.respondWith(
      (async () => {
        const response = await fromNetwork(request);
        if (response?.ok) {
          const copy = response.clone();
          event.waitUntil(
            caches.open(CACHE).then((cache) => cache.put(PAGE, copy)),
          );
          return response;
        }
        return response ?? (await caches.match(PAGE)) ?? Response.error();
      })(),
    );
    return;
  }

  // the app's other files were cached together with this service worker, so
  // they match this version of the app (a new build installs a new one)
  if (manifest.includes(url.pathname))
    event.respondWith(
      (async () => (await caches.match(request)) ?? fetch(request))(),
    );
});

// ── Push notifications ───────────────────────────────────────────────────────

type BootNotification = {
  type: "boot-request";
  owner: string;
  machineId: string;
  nonce: string;
  time: number;
  ip: string | null;
  matchedSet: string | null;
  /** The machine asked before in this boot, went quiet and came back. */
  returning: boolean;
  /** When this boot first asked (Unix ms). */
  bootStarted: number;
  denyToken: string;
};

function isBootNotification(value: unknown): value is BootNotification {
  if (value == null || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    v.type === "boot-request" &&
    typeof v.machineId === "string" &&
    typeof v.nonce === "string" &&
    typeof v.denyToken === "string"
  );
}

/** A notification action button (not in every browser's typings). */
type Action = { action: string; title: string };

self.addEventListener("push", (event) => {
  event.waitUntil(
    (async () => {
      let message: unknown = null;
      try {
        message = event.data?.json();
      } catch {
        // not ours
      }
      const opened = await openPushMessage(message);
      const notification = opened?.notification;
      if (
        notification &&
        typeof notification === "object" &&
        "type" in notification &&
        notification.type === "backup-failed"
      ) {
        await self.registration.showNotification("Passman backup failed", {
          body: "Open the infrastructure vault to check backup status.",
          tag: "passman-backup",
          data: { type: "backup-failed" },
        });
        return;
      }
      if (isBootNotification(notification)) {
        const pcrs = notification.matchedSet
          ? `PCRs match "${notification.matchedSet}"`
          : "PCRs match NO approved set";
        const actions: Action[] = [
          { action: "review", title: "Review" },
          { action: "deny", title: "Deny" },
        ];
        const back = notification.returning
          ? ` Back online; this boot first asked ${new Date(notification.bootStarted).toLocaleString()}.`
          : "";
        await self.registration.showNotification(
          notification.returning
            ? `Boot request: ${notification.machineId} is back`
            : `Boot request: ${notification.machineId}`,
          {
            body: `${pcrs}. From ${notification.ip ?? "an unknown address"} at ${new Date(notification.time).toLocaleTimeString()}.${back} Account ${opened!.username}.`,
            tag: `boot-${notification.nonce}`,
            requireInteraction: true,
            data: notification,
            ...{ actions },
          },
        );
        return;
      }
      // a push has to show something; this one couldn't be opened (e.g.
      // the subscription was removed on this device)
      await self.registration.showNotification(
        opened ? "Passman" : "Passman notification",
        {
          body: opened
            ? `Notifications work for ${opened.username}.`
            : "Open Passman to see what's new.",
          tag: "passman",
        },
      );
    })(),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data: unknown = event.notification.data;
  const failure =
    !!data &&
    typeof data === "object" &&
    "type" in data &&
    data.type === "backup-failed";
  if (event.action === "deny" && isBootNotification(data)) {
    event.waitUntil(
      (async () => {
        const response = await fetch("/boot/v1/deny-token", {
          method: "POST",
          headers: {
            ...clientHeader("web"),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ token: data.denyToken }),
        }).catch(() => null);
        if (response?.status === 426)
          await self.registration.update().catch(() => undefined);
        await self.registration.showNotification(
          response?.status === 426
            ? messages.update
            : response?.ok
              ? `Boot of ${data.machineId} denied`
              : `Couldn't deny the boot of ${data.machineId}`,
          {
            body:
              response?.status === 426
                ? messages.update
                : response?.ok
                  ? "The machine won't get its disk keys for this boot."
                  : "It may have been answered already. Open Passman to check.",
            tag: `boot-${data.nonce}`,
          },
        );
      })(),
    );
    return;
  }
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      const open = windows.find(
        (client) => new URL(client.url).origin === self.location.origin,
      );
      if (open) {
        await open.focus();
        if (!failure) open.postMessage({ type: "boot-request" });
      } else {
        await self.clients.openWindow(failure ? "/" : "/#boot");
      }
    })(),
  );
});
