import {
  changeRecord,
  checkRecord,
  currentRecord,
  newerDevice,
  storageError,
} from "./deviceFormat";
import { Failure } from "./failure";
import { currentFormat, type VaultFormat, checkVault } from "./vaultFormat";
// Accounts remembered on this device, kept in IndexedDB. Nothing here is
// synced to the server or between devices. The vault blobs are encrypted with
// the account's encryption key, exactly like the copy on the server; the
// account record itself (username, namespace, server password) is not
// encrypted, so the lock screen can list it before anything is unlocked.

export interface RememberedAccount {
  suite: number;
  id: string;
  username: string;
  serverNs: string | null;
  serverPass: string;
  /** When this account was last unlocked on this device (ms since epoch). */
  lastUsed: number;
}

export interface CachedVault extends VaultFormat {
  id: string;
  /** The vault as last downloaded from or saved to the server. It is the
   *  base for merging this device's unsaved changes. */
  syncedBlob: Uint8Array;
  syncedEtag: string | null;
  syncedLastModified: string | null;
  /** This device's changes the server doesn't have yet, if any. */
  pendingBlob: Uint8Array | null;
}

/** A shared vault kept on the device for a remembered account, so it can be
 *  opened and changed offline. Records and versions are as signed by their
 *  authors (and were checked before being stored); unsaved changes are
 *  encrypted with the key of the epoch they were made in. */
export interface CachedSharedVault extends VaultFormat {
  /** `sharedVaultCacheId(account, vaultId)` */
  id: string;
  account: string;
  vaultId: string;
  /** The vault's member list records, from the first. */
  records: Uint8Array[];
  /** The version last downloaded from or saved to the server. */
  synced: Uint8Array;
  sealedEpoch?: number;
  /** Saving is blocked until the user reviews a gap in membership history. */
  disconnected?: boolean;
  /** Keep the last readable copy read-only until a newer head verifies. */
  needsUpdate?: boolean;
  /** This device's unsaved changes: the epoch whose key encrypts them, and
   *  the encrypted contents. */
  pending: { epoch: number; blob: Uint8Array } | null;
}

/** What biometric unlock stores for an account (see keyProtector.ts). The
 *  shape depends on the protector, so it's opaque here. */
export interface StoredUnlockKey {
  suite: number;
  id: string;
}

const DB_NAME = "passman";
const DB_VERSION = 3;
const ACCOUNTS = "accounts";
const VAULTS = "vaults";
const UNLOCK_KEYS = "unlockKeys";
/** Keyed by vault, with an index on the account. */
const SHARED_VAULTS = "sharedVaults";

/** Every store holding per-account data, so forgetting an account clears all
 *  of it. */
const ACCOUNT_STORES = [ACCOUNTS, VAULTS, UNLOCK_KEYS];

export function accountId(username: string, serverNs: string | null): string {
  return JSON.stringify([serverNs ?? "", username]);
}

let unavailable = false;
export function deviceStorageAvailable() {
  return !unavailable;
}

function warnNewer() {
  if (document.getElementById("device-update")) return;
  const notice = document.createElement("div");
  notice.id = "device-update";
  notice.setAttribute("role", "alert");
  notice.textContent = newerDevice;
  document.body.prepend(notice);
}

let dbPromise: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
  dbPromise ??= new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      for (const name of ACCOUNT_STORES)
        if (!db.objectStoreNames.contains(name))
          db.createObjectStore(name, { keyPath: "id" });
      if (!db.objectStoreNames.contains(SHARED_VAULTS))
        db.createObjectStore(SHARED_VAULTS, { keyPath: "id" }).createIndex(
          "account",
          "account",
        );
    };
    request.onsuccess = () => {
      const db = request.result;
      // let a newer version of the app (e.g. in another tab) upgrade the
      // database; the next access here reopens it
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      resolve(db);
    };
    request.onerror = () => {
      dbPromise = null;
      if (request.error?.name === "VersionError") {
        unavailable = true;
        warnNewer();
      }
      reject(storageError(request.error));
    };
  });
  return dbPromise;
}

/** Runs `body` in one transaction and resolves once it has committed. The
 *  transaction is created as soon as the database is open, so transactions
 *  started in some order also run in that order. */
async function transaction<T>(
  stores: string[],
  mode: IDBTransactionMode,
  body: (tx: IDBTransaction) => IDBRequest<T> | void,
): Promise<T | undefined> {
  const db = await openDb().catch((e) => {
    if (unavailable && mode === "readonly") return null;
    throw e;
  });
  if (!db) return undefined;
  return new Promise((resolve, reject) => {
    const tx = db.transaction(stores, mode);
    const request = body(tx);
    tx.oncomplete = () => resolve(request ? request.result : undefined);
    tx.onerror = () => reject(tx.error ?? new Failure("update", newerDevice));
    tx.onabort = () => reject(tx.error ?? new Failure("update", newerDevice));
  });
}

export async function listAccounts(): Promise<RememberedAccount[]> {
  const accounts = await transaction<RememberedAccount[]>(
    [ACCOUNTS],
    "readonly",
    (tx) => tx.objectStore(ACCOUNTS).getAll(),
  );
  if (accounts?.some((a) => !currentRecord(a))) warnNewer();
  return (accounts ?? [])
    .filter(currentRecord)
    .sort((a, b) => b.lastUsed - a.lastUsed);
}

export async function getAccount(
  id: string,
): Promise<RememberedAccount | undefined> {
  const account = await transaction<RememberedAccount>(
    [ACCOUNTS],
    "readonly",
    (tx) => tx.objectStore(ACCOUNTS).get(id),
  );
  if (account) checkRecord(account);
  return account;
}

export async function putAccount(account: RememberedAccount): Promise<void> {
  await transaction([ACCOUNTS], "readwrite", (tx) => {
    changeRecord(tx, ACCOUNTS, account.id, account);
  });
}

export async function getVault(id: string): Promise<CachedVault | undefined> {
  return transaction<CachedVault>([VAULTS], "readonly", (tx) =>
    tx.objectStore(VAULTS).get(id),
  );
}

// Check the stored envelope inside the write transaction as another tab
// may have upgraded it since unlock. Carry its extra fields forward.
function putCache(
  store: string,
  vault:
    | Omit<CachedVault, keyof VaultFormat>
    | Omit<CachedSharedVault, keyof VaultFormat>,
) {
  return openDb().then(
    (db) =>
      new Promise<void>((resolve, reject) => {
        const tx = db.transaction(store, "readwrite");
        const records = tx.objectStore(store);
        const request = records.get(vault.id);
        tx.oncomplete = () => resolve();
        tx.onabort = () =>
          reject(tx.error ?? new Failure("update", newerDevice));
        request.onsuccess = () => {
          const previous = request.result as
            CachedVault | CachedSharedVault | undefined;
          try {
            if (previous) {
              checkRecord(previous);
              checkVault(previous, true);
            }
            const next = { ...previous, ...vault, ...currentFormat };
            if (
              previous &&
              "pending" in previous &&
              previous.pending &&
              "pending" in next &&
              next.pending
            )
              next.pending = { ...previous.pending, ...next.pending };
            records.put(next);
          } catch (error) {
            reject(error);
            tx.abort();
          }
        };
      }),
  );
}

export async function putVault(
  vault: Omit<CachedVault, keyof VaultFormat>,
): Promise<void> {
  await putCache(VAULTS, vault);
}

export async function getUnlockKey<T extends StoredUnlockKey>(
  id: string,
): Promise<T | undefined> {
  const key = await transaction<T>([UNLOCK_KEYS], "readonly", (tx) =>
    tx.objectStore(UNLOCK_KEYS).get(id),
  );
  if (key) checkRecord(key);
  return key;
}

export async function putUnlockKey(key: StoredUnlockKey): Promise<void> {
  await transaction([UNLOCK_KEYS], "readwrite", (tx) => {
    changeRecord(tx, UNLOCK_KEYS, key.id, key);
  });
}

export async function deleteUnlockKey(id: string): Promise<void> {
  await transaction([UNLOCK_KEYS], "readwrite", (tx) => {
    changeRecord(tx, UNLOCK_KEYS, id);
  });
}

export function sharedVaultCacheId(account: string, vaultId: string): string {
  return JSON.stringify([account, vaultId]);
}

export async function listSharedVaults(
  account: string,
): Promise<CachedSharedVault[]> {
  const vaults = await transaction<CachedSharedVault[]>(
    [SHARED_VAULTS],
    "readonly",
    (tx) => tx.objectStore(SHARED_VAULTS).index("account").getAll(account),
  );
  return vaults ?? [];
}

export async function putSharedVault(
  vault: Omit<CachedSharedVault, keyof VaultFormat>,
): Promise<void> {
  await putCache(SHARED_VAULTS, vault);
}

export async function deleteSharedVault(id: string): Promise<void> {
  await transaction([SHARED_VAULTS], "readwrite", (tx) => {
    changeRecord(tx, SHARED_VAULTS, id);
  });
}

/** Deletes everything this device holds for the account. */
export async function forgetAccount(id: string): Promise<void> {
  await transaction([...ACCOUNT_STORES, SHARED_VAULTS], "readwrite", (tx) => {
    for (const name of ACCOUNT_STORES) changeRecord(tx, name, id);
    const shared = tx.objectStore(SHARED_VAULTS);
    const keys = shared.index("account").getAllKeys(id);
    keys.onsuccess = () => {
      for (const key of keys.result)
        changeRecord(tx, SHARED_VAULTS, String(key));
    };
  });
}

/** Asks the browser not to clear this site's storage when the device runs low
 *  on space. Browsers may refuse; the data is then kept on a best-effort basis
 *  (installed iOS home screen apps are exempt from Safari's expiry anyway). */
export async function requestPersistentStorage(): Promise<void> {
  try {
    if (!(await navigator.storage?.persisted?.()))
      await navigator.storage?.persist?.();
  } catch {
    // not supported
  }
}

// Keep a minimal high-water mark even when the user doesn't cache a vault.
// Separate from the versioned cache so online-only unlock still checks it.
// Store no credentials. A readwrite transaction serializes concurrent tabs.
export async function suitePin(
  origin: string,
  username: string,
  used = 0,
): Promise<number> {
  // The namespace selects a server access policy. The account file and
  // derivation are per username, so changing that policy must not reset a pin.
  const key = JSON.stringify([origin, username]);
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("passman-kdf", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("pins");
    open.onerror = () => reject(storageError(open.error));
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction("pins", used ? "readwrite" : "readonly");
      const pins = tx.objectStore("pins");
      const read = pins.get(key);
      let highest = 0;
      read.onsuccess = () => {
        const old: unknown = read.result ?? 0;
        if (typeof old !== "number" || !Number.isSafeInteger(old) || old < 0) {
          tx.abort();
          return;
        }
        highest = Math.max(old, used);
        if (highest > old) pins.put(highest, key);
      };
      tx.onabort = () => reject(new Failure("invalid"));
      tx.oncomplete = () => resolve(highest);
      db.close();
    };
  });
}
