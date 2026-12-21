import { Failure } from "./failure";
import init, {
  account_keys,
  derive_account_backup_key,
  derive_key,
  hash_size,
  normalize_username,
  xchacha20_decrypt,
  xchacha20_encrypt,
  xchacha20_key_size,
} from "passman_crypto";
import * as passmanCrypto from "passman_crypto";
import { setWasm } from "./wasm";

// These are set by initWasm() before any function is called.
export let SALT_LEN: number;
export let XCHACHA20_KEY_SIZE: number;

/**
 * Must be awaited once (e.g. via top-level await in main.ts) before calling
 * any other export from this module.  Using --target web means the wasm
 * module is fetched/instantiated asynchronously; Parcel rewrites the
 * `new URL(...)` inside init() to point at the hashed emitted asset.
 */
export async function initWasm(): Promise<void> {
  await init();
  setWasm(passmanCrypto);
  SALT_LEN = hash_size();
  XCHACHA20_KEY_SIZE = xchacha20_key_size();
}

/** Derives a SALT_LEN-byte key from a password string and a SALT_LEN-byte salt. */
export function deriveKey(
  password: string,
  salt: Uint8Array,
  suite: number,
): Uint8Array {
  if (salt.byteLength !== SALT_LEN) {
    throw new Error(`salt must be ${SALT_LEN} bytes, got ${salt.byteLength}`);
  }
  return derive_key(password, salt, suite);
}

/** The key of a backup protected by `username`'s master password. */
export function deriveAccountBackupKey(
  username: string,
  password: string,
  salt: Uint8Array,
  suite: number,
): Uint8Array {
  if (salt.byteLength !== SALT_LEN) {
    throw new Error(`salt must be ${SALT_LEN} bytes, got ${salt.byteLength}`);
  }
  return derive_account_backup_key(username, password, salt, suite);
}

/** A username as the server stores it (NFKC, the same tables the key
 *  derivation uses), so it doesn't depend on the keyboard it was typed on. */
export function canonicalUsername(username: string): string {
  return normalize_username(username);
}

/** An account's auth and encryption keys, from one Argon2id of the password
 *  (see `derive_account_keys` in passman_crypto). */
export function deriveAccountKeys(
  username: string,
  password: string,
  suite: number,
): { authKey: Uint8Array; encryptionKey: Uint8Array } {
  const keys = account_keys(username, password, suite);
  return {
    authKey: keys.slice(0, SALT_LEN),
    encryptionKey: keys.slice(SALT_LEN),
  };
}

// Rust owns framing, nonce generation and authenticated version selection.
export function encryptBlob(
  encryptionKey: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array<ArrayBuffer> {
  return xchacha20_encrypt(
    encryptionKey.subarray(0, XCHACHA20_KEY_SIZE),
    plaintext,
  ).slice();
}

export function decryptBlob(
  encryptionKey: Uint8Array,
  blob: Uint8Array,
): Uint8Array {
  try {
    return xchacha20_decrypt(
      encryptionKey.subarray(0, XCHACHA20_KEY_SIZE),
      blob,
    );
  } catch (e) {
    if (e instanceof Error) {
      if (e.message === "Update Passman to open this blob")
        throw new Failure("update");
      if (e.message === "Damaged Passman blob") throw new Failure("damaged");
    }
    // A failed tag can also mean wrong credentials during offline unlock.
    throw e;
  }
}

/** URL-safe base64 without padding, as the server expects. */
export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}
