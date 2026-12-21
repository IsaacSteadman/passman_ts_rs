// Push notifications on this device (for boot key release requests). The
// browser subscribes with its push service; the server and this device then
// agree on a notification key with X-Wing (post-quantum), which the service
// worker uses to open each message (see `crate::push` on the server, and
// pushKeys.ts). Only where the browser supports Web Push with a service
// worker: not in the Android app's WebView.

import {
  push_decapsulate,
  push_public_key,
  push_secret_generate,
} from "passman_crypto";
import { ApiError, accountRequest } from "./accountApi";
import type { Session } from "./contentArea";
import { fromBase64Url, toBase64Url } from "./passman_crypto_glue";
import { allPushKeys, deletePushKey, putPushKey } from "./pushKeys";
import { serverFetch, serverUrl } from "./serverOrigin";

export type DeviceSubscription = {
  id: string;
  label: string;
  host: string;
  createdAt: number;
};

export function pushSupported(): boolean {
  return (
    "serviceWorker" in navigator &&
    "PushManager" in window &&
    "Notification" in window &&
    window.isSecureContext
  );
}

const call = accountRequest;

/** Whether the server sends notifications, and its key. */
async function serverKey(): Promise<string | null> {
  const response = await serverFetch(serverUrl("/push/v1/vapid"), {
    cache: "no-store",
  });
  if (!response.ok) return null;
  const body = (await response.json()) as {
    enabled: boolean;
    publicKey: string;
  };
  return body.enabled ? body.publicKey : null;
}

export async function pushAvailable(): Promise<boolean> {
  return pushSupported() && (await serverKey().catch(() => null)) != null;
}

/** The account's subscribed devices, as the server lists them. */
export async function listDevices(
  session: Session,
): Promise<DeviceSubscription[]> {
  const response = await call(session, "GET", "/push/v1/subscriptions");
  return (await response.json()) as DeviceSubscription[];
}

/** The ids of this device's subscriptions for `username`. */
export async function thisDeviceIds(username: string): Promise<string[]> {
  if (!pushSupported()) return [];
  return (await allPushKeys())
    .filter((record) => record.username === username)
    .map((record) => record.id);
}

function deviceLabel(): string {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua)
    ? "Edge"
    : /Firefox\//.test(ua)
      ? "Firefox"
      : /Chrome\//.test(ua)
        ? "Chrome"
        : /Safari\//.test(ua)
          ? "Safari"
          : "Browser";
  const os = /Android/.test(ua)
    ? "Android"
    : /iPhone|iPad/.test(ua)
      ? "iOS"
      : /Mac OS X/.test(ua)
        ? "macOS"
        : /Windows/.test(ua)
          ? "Windows"
          : /Linux/.test(ua)
            ? "Linux"
            : "";
  return os ? `${browser} on ${os}` : browser;
}

/** Subscribes this device; returns its subscription id. */
export async function enableOnThisDevice(session: Session): Promise<string> {
  if (!pushSupported())
    throw new Error("This browser can't receive push notifications.");
  // Check storage before replacing the server subscription.
  const previous = await thisDeviceIds(session.username);
  const vapid = await serverKey();
  if (vapid == null)
    throw new Error("This server doesn't send push notifications.");
  if ((await Notification.requestPermission()) !== "granted")
    throw new Error("Notifications aren't allowed for this site.");
  const registration = await navigator.serviceWorker.ready;
  const applicationServerKey = fromBase64Url(vapid);
  let subscription = await registration.pushManager.getSubscription();
  const existingKey = subscription?.options.applicationServerKey;
  if (
    subscription != null &&
    existingKey != null &&
    toBase64Url(new Uint8Array(existingKey)) !== vapid
  ) {
    // made for another server key: start over
    await subscription.unsubscribe();
    subscription = null;
  }
  subscription ??= await registration.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey,
  });
  const p256dh = subscription.getKey("p256dh");
  const auth = subscription.getKey("auth");
  if (p256dh == null || auth == null)
    throw new Error("The browser's subscription has no encryption keys.");

  const secret = push_secret_generate();
  const response = await call(session, "POST", "/push/v1/subscriptions", {
    endpoint: subscription.endpoint,
    p256dh: toBase64Url(new Uint8Array(p256dh)),
    auth: toBase64Url(new Uint8Array(auth)),
    pqPublicKey: toBase64Url(push_public_key(secret)),
    label: deviceLabel(),
  });
  const { id, ciphertext } = (await response.json()) as {
    id: string;
    ciphertext: string;
  };
  const raw = push_decapsulate(secret, fromBase64Url(ciphertext), id);
  secret.fill(0);
  const key = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(raw),
    "AES-GCM",
    false,
    ["decrypt"],
  );
  raw.fill(0);
  // an earlier subscription of this account here is replaced on the server
  await putPushKey({ id, username: session.username, key });
  for (const old of previous) if (old !== id) await deletePushKey(old);
  return id;
}

/** Removes a subscription (this device's or another's). */
export async function removeDevice(
  session: Session,
  id: string,
): Promise<void> {
  await call(
    session,
    "DELETE",
    `/push/v1/subscriptions/${encodeURIComponent(id)}`,
  ).catch((e: unknown) => {
    // already gone there
    if (!(e instanceof ApiError && e.status === 404)) throw e;
  });
  if (!pushSupported()) return;
  await deletePushKey(id);
  if ((await allPushKeys()).length === 0) {
    const registration = await navigator.serviceWorker.ready;
    await (await registration.pushManager.getSubscription())?.unsubscribe();
  }
}

export async function sendTest(session: Session, id: string): Promise<void> {
  await call(
    session,
    "POST",
    `/push/v1/subscriptions/${encodeURIComponent(id)}/test`,
  );
}
