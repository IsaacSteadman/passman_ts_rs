import {
  changeRecord,
  checkRecord,
  newerDevice,
  storageError,
} from "./deviceFormat";
import { Failure } from "./failure";
// The notification keys of this device's push subscriptions, kept in
// IndexedDB as non-extractable AES-GCM keys: the page stores them when it
// subscribes, the service worker uses them to open notifications (see
// pushNotifications.ts and sw.ts). Shared by both, so no DOM here.

const DB = "passman-push";
const STORE = "keys";

export type PushKeyRecord = {
  /** The subscription's id on the server. */
  id: string;
  username: string;
  key: CryptoKey;
};

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB, 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore(STORE, { keyPath: "id" });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(storageError(request.error));
  });
}

function run(
  mode: "readwrite",
  action: (store: IDBObjectStore) => void,
): Promise<void>;
function run<T>(
  mode: "readonly",
  action: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T>;
async function run<T>(
  mode: IDBTransactionMode,
  action: (store: IDBObjectStore) => IDBRequest<T> | void,
): Promise<T | void> {
  const db = await open();
  try {
    return await new Promise<T | void>((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const request = action(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(request ? request.result : undefined);
      tx.onerror = () => reject(tx.error ?? new Failure("update", newerDevice));
      tx.onabort = () => reject(tx.error ?? new Failure("update", newerDevice));
    });
  } finally {
    db.close();
  }
}

export function putPushKey(record: PushKeyRecord): Promise<void> {
  return run("readwrite", (store) =>
    changeRecord(store.transaction, STORE, record.id, record),
  );
}

export async function getPushKey(id: string): Promise<PushKeyRecord | null> {
  const record = await run<PushKeyRecord | undefined>("readonly", (store) =>
    store.get(id),
  );
  if (record) checkRecord(record);
  return record ?? null;
}

export function deletePushKey(id: string): Promise<void> {
  return run("readwrite", (store) =>
    changeRecord(store.transaction, STORE, id),
  );
}

export async function allPushKeys(): Promise<PushKeyRecord[]> {
  const keys = await run<PushKeyRecord[]>("readonly", (store) =>
    store.getAll(),
  );
  keys.forEach(checkRecord);
  return keys;
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

/** What a push message carries (`push::SealedNotification`). */
type Sealed = { v: number; id: string; n: string; c: string };

function isSealed(value: unknown): value is Sealed {
  if (value == null || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    v.v === 1 &&
    typeof v.id === "string" &&
    typeof v.n === "string" &&
    typeof v.c === "string"
  );
}

/** Opens a push message: the notification, and whose it is; null if it
 *  isn't one of this device's or doesn't decrypt. */
export async function openPushMessage(
  message: unknown,
): Promise<{ username: string; notification: unknown } | null> {
  if (!isSealed(message)) return null;
  const record = await getPushKey(message.id);
  if (record == null) return null;
  try {
    const iv = fromBase64Url(message.n);
    if (iv.length !== 12) return null; // fixed AES-256-GCM notification profile
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: new TextEncoder().encode(message.id),
      },
      record.key,
      fromBase64Url(message.c),
    );
    return {
      username: record.username,
      notification: JSON.parse(new TextDecoder().decode(plaintext)),
    };
  } catch {
    return null;
  }
}
