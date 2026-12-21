import { chooseSuite, newestSuite } from "./kdf";
import { checkRecord } from "./deviceFormat";
import {
  Failure,
  messages,
  describeError as parseError,
  ServerError,
  type FailureKind,
} from "./failure";
import { checkVault, forWrite } from "./vaultFormat";
import {
  accountId,
  deviceStorageAvailable,
  getAccount,
  suitePin,
  getVault,
  type CachedVault,
} from "./deviceStore";
import {
  canonicalUsername,
  decryptBlob,
  deriveAccountKeys,
  encryptBlob,
  toBase64Url,
} from "./passman_crypto_glue";
import { serverFetch, serverUrl } from "./serverOrigin";
import type { VaultRoot } from "./PassTable";

/** A version of the vault as stored on the server. */
export interface SyncedVault {
  data: VaultRoot;
  /** The encrypted vault exactly as the server holds it. */
  blob: Uint8Array;
  /** The version, sent back as If-Match when saving. */
  etag: string | null;
  lastModified: string | null;
}

export interface LoginResult {
  username: string;
  serverPass: string;
  serverNs: string | null;
  suite: number;
  authKeyB64: string;
  /** Full 64-byte Argon2 output — XChaCha20 uses only the first 32 bytes. */
  encryptionKey: Uint8Array;
  /** The server version this session starts from. */
  synced: SyncedVault;
  /** Changes made on this device that the server doesn't have yet. */
  pending: VaultRoot | null;
  /** Whether the account is (or is to be) remembered on this device. */
  remember: boolean;
  /** Leave a newer database or cache untouched, even on a manual save. */
  onlineOnly?: boolean;
  /** Whether `synced` was read from this device's cache rather than
   *  downloaded just now, so a newer version may be on the server. */
  fromCache: boolean;
  /** Set when the password was changed in another session: this device's
   *  copy (and biometric unlock) still use the old keys. */
  keysChanged: boolean;
}

/** Decrypts and parses a vault downloaded from the server (throws on failure). */
export function decodeVault(
  encryptionKey: Uint8Array,
  blob: Uint8Array,
): VaultRoot {
  const plaintext = decryptBlob(encryptionKey, blob);
  let parsed: Partial<VaultRoot> | null;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new Failure("damaged");
  }
  checkVault(parsed);
  if (!Array.isArray(parsed?.tables) || !Array.isArray(parsed.history))
    throw new Failure("damaged");
  return parsed as VaultRoot;
}

/** Derives the auth and encryption keys for a given username + password. */
export async function deriveUserKeys(
  username: string,
  password: string,
  suite: number,
  pinned = 0,
): Promise<UserKeys> {
  chooseSuite({ reported: suite, pinned });
  const { authKey, encryptionKey } = deriveAccountKeys(
    username,
    password,
    suite,
  );
  return { suite, authKeyB64: toBase64Url(authKey), encryptionKey };
}

/** The server sent an older version of the vault than one this device has
 *  seen: it wasn't used. */
export class RollbackError extends Failure {
  constructor() {
    super(
      "invalid",
      "the server sent an older version of the vault than this device has seen, so it wasn't used. This could mean the server was tampered with",
    );
  }
}

/** Throws a `RollbackError` if `latest` (from the server) is older than
 *  `known`, a version this device has seen. Without one there's nothing to
 *  compare with. */
export function checkNotOlder(
  latest: VaultRoot,
  known: VaultRoot | null,
): void {
  if (known != null && (latest.revision ?? 0) < (known.revision ?? 0))
    throw new RollbackError();
}

/** Encrypts `data` to replace the server version `base` (null for a new
 *  account): its revision is one past both. Returns the blob and the
 *  vault as saved. */
export function sealVault(
  encryptionKey: Uint8Array,
  data: VaultRoot,
  base: VaultRoot | null,
): { blob: Uint8Array<ArrayBuffer>; saved: VaultRoot } {
  if (base) checkVault(base, true);
  const revision = Math.max(data.revision ?? 0, base?.revision ?? 0) + 1;
  const saved: VaultRoot = { ...forWrite(data), revision };
  const json = JSON.stringify(saved);
  return {
    blob: encryptBlob(encryptionKey, new TextEncoder().encode(json)),
    saved: JSON.parse(json) as VaultRoot,
  };
}

/** Credentials go in headers rather than the URL so they stay out of server
 *  and proxy logs. The server password is percent-encoded because header
 *  values must be ASCII. */
export function credentialHeaders(
  authKeyB64: string,
  serverPass: string,
  suite: number,
): Record<string, string> {
  return {
    "Passman-Kdf": String(chooseSuite({ reported: suite })),
    "Passman-Auth-Key": authKeyB64,
    "Passman-Server-Pass": encodeURIComponent(serverPass),
  };
}

// Sessions have already authenticated with this suite. Only a password
// login can negotiate another one, using its actual pre-login pin below.
export async function describeError(response: Response, sent: number) {
  const error = await parseError(response);
  if (error.type === "kdf-mismatch") {
    try {
      chooseSuite({ reported: error.suite, pinned: sent, sent });
    } catch (e) {
      if (e instanceof Failure)
        return new ServerError(error.status, error.type, "", error.suite, e);
      throw e;
    }
  }
  return error;
}

export type Download =
  | {
      ok: true;
      blob: Uint8Array;
      etag: string | null;
      lastModified: string | null;
    }
  | {
      ok: false;
      /** "offline": the server couldn't be reached; "credentials": the server
       *  rejected the auth key (wrong password, or changed in another
       *  session). */
      reported?: unknown;
      reason: FailureKind;
      type?: string | null;
      message: string;
    };

/** Downloads the encrypted vault. */
export async function downloadVault(
  username: string,
  serverNs: string | null,
  serverPass: string,
  authKeyB64: string,
  suite: number,
): Promise<Download> {
  const url = serverUrl("/pass-table");
  url.searchParams.set("username", username);
  if (serverNs != null) url.searchParams.set("server_ns", serverNs);
  try {
    const response = await serverFetch(url, {
      headers: credentialHeaders(authKeyB64, serverPass, suite),
      cache: "no-store",
    });
    if (!response.ok) {
      const {
        message,
        type,
        kind,
        suite: reported,
      } = await describeError(response, suite);
      return { ok: false, reason: kind, type, message, reported };
    }
    return {
      ok: true,
      blob: new Uint8Array(await response.arrayBuffer()),
      etag: response.headers.get("ETag"),
      lastModified: response.headers.get("Last-Modified"),
    };
  } catch (e) {
    // fetch rejects only when no response arrived
    return { ok: false, reason: "offline", message: messages.offline };
  }
}

/** Decrypts a vault cached on this device (throws if the key is wrong). */
function decodeCached(
  encryptionKey: Uint8Array,
  cached: CachedVault,
): { synced: SyncedVault; pending: VaultRoot | null } {
  checkRecord(cached);
  checkVault(cached, true);
  const data = decodeVault(encryptionKey, cached.syncedBlob);
  const pending =
    cached.pendingBlob && decodeVault(encryptionKey, cached.pendingBlob);
  if (pending) {
    checkVault(data, true);
    checkVault(pending, true);
  }
  return {
    synced: {
      data,
      blob: cached.syncedBlob,
      etag: cached.syncedEtag,
      lastModified: cached.syncedLastModified,
    },
    pending,
  };
}

export interface UserKeys {
  suite: number;
  authKeyB64: string;
  encryptionKey: Uint8Array;
}

/** Checks a password and loads the vault (see `unlockWithKeys`). Returns an
 *  error message on failure. */
export async function unlockWithPassword(
  username: string,
  serverNs: string | null,
  serverPass: string,
  password: string,
  remember: boolean,
  extensionPin?: number,
): Promise<LoginResult | string> {
  try {
    username = canonicalUsername(username);
    const id = accountId(username, serverNs);
    const pinned = Math.max(
      extensionPin ?? 0,
      (await getAccount(id))?.suite ?? 0,
      await suitePin(serverUrl("/").origin, username),
    );
    // Start with what this device last used. A pin above newestSuite means
    // a newer Passman used this account here, so this one needs an update.
    const suite = chooseSuite({ reported: pinned || newestSuite, pinned });
    const keys = await deriveUserKeys(username, password, suite, pinned);
    return await unlockWithKeys(
      username,
      serverNs,
      serverPass,
      keys,
      remember,
      password,
      pinned,
    );
  } catch (e) {
    return e instanceof Failure ? e.message : String(e);
  }
}

/**
 * Loads the vault with keys from the password or from biometric unlock. An
 * account remembered on this device is unlocked from its cached copy, which
 * works offline: wrong keys fail to decrypt it. Other accounts are downloaded
 * from the server. Returns an error message on failure.
 */
export async function unlockWithKeys(
  username: string,
  serverNs: string | null,
  serverPass: string,
  keys: UserKeys,
  remember: boolean,
  password?: string,
  pin = 0,
  retried = false,
): Promise<LoginResult | string> {
  const { authKeyB64, encryptionKey, suite } = keys;
  const id = accountId(username, serverNs);
  let account, cached;
  try {
    account = await getAccount(id);
    pin = Math.max(
      pin,
      account?.suite ?? 0,
      await suitePin(serverUrl("/").origin, username),
    );
    if (password === undefined && suite !== account?.suite)
      return "Unlock with your password and enroll biometric unlock again.";
    chooseSuite({ reported: suite, pinned: pin });
    cached = account && (await getVault(id));
  } catch (e) {
    return e instanceof Failure ? e.message : String(e);
  }
  let onlineOnly = !deviceStorageAvailable();
  // the server password isn't asked for again when unlocking a remembered
  // account
  serverPass ||= account?.serverPass ?? "";
  const result = {
    username,
    serverNs,
    serverPass,
    authKeyB64,
    encryptionKey,
    suite,
  };

  if (cached) {
    try {
      return {
        ...result,
        ...decodeCached(encryptionKey, cached),
        remember: true,
        fromCache: true,
        keysChanged: false,
      };
    } catch (e) {
      if (e instanceof Failure) {
        if (cached.pendingBlob !== null) return e.message;
        onlineOnly = true;
        cached = undefined;
      }
      // a wrong password, or the password was changed in another session:
      // only the server can tell which
    }
  }

  const download = await downloadVault(
    username,
    serverNs,
    serverPass,
    authKeyB64,
    suite,
  );
  if (!download.ok) {
    if (download.type === "kdf-mismatch") {
      try {
        // A different tab may have upgraded the account during the request.
        pin = Math.max(
          pin,
          (await getAccount(id))?.suite ?? 0,
          await suitePin(serverUrl("/").origin, username),
        );
        const next = chooseSuite({
          reported: download.reported,
          pinned: pin,
          sent: suite,
        });
        if (password === undefined)
          return "Unlock with your password and enroll biometric unlock again.";
        if (retried) return messages.invalid;
        return await unlockWithKeys(
          username,
          serverNs,
          serverPass,
          await deriveUserKeys(username, password, next, pin),
          remember,
          password,
          pin,
          true,
        );
      } catch (e) {
        return e instanceof Failure ? e.message : String(e);
      }
    }
    if (cached && download.reason === "offline")
      return "Wrong password. (If it was changed on another device, connect to the internet to unlock with the new one.)";
    if (download.reason === "credentials" || download.reason === "update")
      return download.message;
    return `Login failed ${download.message}`;
  }
  if (cached?.pendingBlob)
    // the password was changed in another session, and this device's unsaved
    // changes are encrypted with the old one
    return "The password was changed in another session, but this device has changes that weren't saved yet. Unlock with the previous password to keep them (you'll then be asked for the new one), or forget this account on this device to discard them.";

  let data: VaultRoot;
  try {
    data = decodeVault(encryptionKey, download.blob);
    chooseSuite({
      reported: suite,
      pinned: await suitePin(serverUrl("/").origin, username, suite),
    });
  } catch (e) {
    return e instanceof Failure ? e.message : messages.invalid;
  }
  return {
    ...result,
    synced: {
      data,
      blob: download.blob,
      etag: download.etag,
      lastModified: download.lastModified,
    },
    pending: null,
    onlineOnly,
    remember: !onlineOnly && (remember || account != null),
    fromCache: false,
    keysChanged: cached != null,
  };
}

/** Reads server_pass and server_ns from the #server-access form. */
export function readServerAccessParams(): {
  serverPass: string;
  serverNs: string | null;
} {
  const form = document.querySelector(
    "form#server-access",
  ) as HTMLFormElement | null;
  const serverPass =
    (
      form?.querySelector(
        "input[name='server_pass']",
      ) as HTMLInputElement | null
    )?.value ?? "";
  const serverNsRaw =
    (form?.querySelector("input[name='server_ns']") as HTMLInputElement | null)
      ?.value ?? "";
  return { serverPass, serverNs: serverNsRaw || null };
}

export function initLoginArea(
  errorPanel: HTMLElement,
  onLogin: (result: LoginResult) => void,
): void {
  const loginDiv = document.querySelector("div#login") as HTMLDivElement;
  const form = loginDiv.querySelector("form")!;
  const usernameInput = form.querySelector(
    "input[name='username']",
  ) as HTMLInputElement;
  const passwordInput = form.querySelector(
    "input[name='password']",
  ) as HTMLInputElement;
  const showPasswordCheckbox = form.querySelector(
    "input[name='show-password']",
  ) as HTMLInputElement;
  showPasswordCheckbox.addEventListener("change", () => {
    passwordInput.type = showPasswordCheckbox.checked ? "text" : "password";
  });
  const submitButton = form.querySelector(
    "input[name='submit']",
  ) as HTMLInputElement;

  const rememberCheckbox = form.querySelector(
    "input[name='remember']",
  ) as HTMLInputElement;

  submitButton.addEventListener("click", async (event) => {
    event.preventDefault();
    errorPanel.textContent = "";
    const { serverPass, serverNs } = readServerAccessParams();
    submitButton.disabled = true;
    try {
      const result = await unlockWithPassword(
        usernameInput.value,
        serverNs,
        serverPass,
        passwordInput.value,
        rememberCheckbox.checked,
      );
      if (typeof result === "string") {
        errorPanel.textContent = result;
        return;
      }
      passwordInput.value = "";
      rememberCheckbox.checked = false;
      onLogin(result);
    } finally {
      submitButton.disabled = false;
    }
  });
}
