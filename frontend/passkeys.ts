// Passkeys kept in the vault. Passman is the authenticator: it makes a
// passkey's key pair when a site or app registers one, and signs with it when
// the passkey is used to sign in. Everything else, the client side of
// WebAuthn, is the platform's: it tells Passman which site (relying party)
// asks and gives the hash of the client data to sign. On Android the app
// checks who's asking and builds that hash (android/…/passkey/); on iOS the
// system does both. So this file is the same on every platform.
//
// A passkey is a cell of a password column, {type: "passkey", value}, whose
// value is the passkey as JSON with the fields of FIDO's Credential Exchange
// Format (CXF): it travels with the rest of the vault (sharing, history,
// merging, exports) like any other secret. The key is P-256 (ES256), which
// every site that takes passkeys accepts, unless the site prefers ML-DSA
// (post-quantum, COSE algorithms -48 to -50): then it's ML-DSA, whose PKCS#8
// says so.
//
// Passkeys are synced (backed up, in WebAuthn's terms) and keep no signature
// counter: signing in never changes the vault, so it works offline and with
// read-only shared vaults.

import type { PasswordCellData } from "./PassTable";
import { wasm } from "./wasm";

export interface Passkey {
  /** Base64url. */
  credentialId: string;
  /** The site's domain (relying party id), e.g. "example.com". */
  rpId: string;
  username: string;
  userDisplayName: string;
  /** The site's id for the account (base64url), returned when signing in. */
  userHandle: string;
  /** The private key: base64url PKCS#8 (P-256 or ML-DSA). */
  key: string;
  /** ISO 8601. */
  created: string;
}

/** COSE's ES256: ECDSA with P-256 and SHA-256. */
export const ES256 = -7;
/** COSE's ML-DSA algorithms (pure ML-DSA, empty context). */
export const ML_DSA_44 = -48;
export const ML_DSA_65 = -49;
export const ML_DSA_87 = -50;

const ML_DSA: Record<number, { name: string; publicKeySize: number }> = {
  [ML_DSA_44]: { name: "ml-dsa-44", publicKeySize: 1312 },
  [ML_DSA_65]: { name: "ml-dsa-65", publicKeySize: 1952 },
  [ML_DSA_87]: { name: "ml-dsa-87", publicKeySize: 2592 },
};
/** What Passman can make. */
const ALGORITHMS = [ES256, ML_DSA_44, ML_DSA_65, ML_DSA_87];

/** What a site asks for when registering a passkey. */
export interface PasskeyCreation {
  rpId: string;
  user: {
    /** Base64url user handle. */
    id: string;
    name: string;
    displayName: string;
  };
  /** The hash of the client data, from the platform. */
  clientDataHash: Uint8Array;
  /** The COSE algorithms the site takes, most preferred first (none: the
   *  WebAuthn defaults). */
  algorithms?: number[];
}

/** The new passkey as the authenticator returns it (base64url). */
export interface Registration {
  credentialId: string;
  attestationObject: string;
  authenticatorData: string;
  /** SubjectPublicKeyInfo (DER). */
  publicKey: string;
  publicKeyAlgorithm: number;
}

/** A signature for signing in (base64url). */
export interface Assertion {
  credentialId: string;
  authenticatorData: string;
  signature: string;
  userHandle: string;
}

// ── Encoding in the vault ──────────────────────────────────────────────────

const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** The longest credential id WebAuthn allows, in bytes. */
const MAX_CREDENTIAL_ID = 1023;
/** The longest user handle WebAuthn allows, in bytes. */
const MAX_USER_HANDLE = 64;

export function encodePasskey(passkey: Passkey): string {
  const {
    credentialId,
    rpId,
    username,
    userDisplayName,
    userHandle,
    key,
    created,
  } = passkey;
  return JSON.stringify({
    credentialId,
    rpId,
    username,
    userDisplayName,
    userHandle,
    key,
    created,
  });
}

/** The passkey in a cell's value, or null if it isn't a valid one. */
export function decodePasskey(value: string): Passkey | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    return null;
  }
  if (parsed == null || typeof parsed !== "object" || Array.isArray(parsed))
    return null;
  const fields = parsed as Record<string, unknown>;
  const text = (name: string) =>
    typeof fields[name] === "string" ? (fields[name] as string) : null;
  const credentialId = text("credentialId");
  const rpId = text("rpId");
  const userHandle = text("userHandle");
  const key = text("key");
  const username = text("username");
  const userDisplayName = text("userDisplayName");
  const created = text("created");
  if (
    credentialId == null ||
    rpId == null ||
    userHandle == null ||
    key == null ||
    username == null ||
    userDisplayName == null ||
    created == null
  )
    return null;
  if (!isRpId(rpId)) return null;
  if (![credentialId, userHandle, key].every((v) => BASE64URL.test(v)))
    return null;
  if (base64UrlLength(credentialId) > MAX_CREDENTIAL_ID) return null;
  if (base64UrlLength(userHandle) > MAX_USER_HANDLE) return null;
  return {
    credentialId,
    rpId,
    username,
    userDisplayName,
    userHandle,
    key,
    created,
  };
}

export function passkeyCell(passkey: Passkey): PasswordCellData {
  return { type: "passkey", value: encodePasskey(passkey) };
}

/** A domain name, lowercase, as relying party ids are. */
export function isRpId(rpId: string): boolean {
  return (
    rpId.length <= 253 &&
    /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$/.test(rpId)
  );
}

/**
 * Whether a page at `origin` may use passkeys for `rpId`: its host is the
 * domain or a subdomain of it, over https (or http on localhost, as browsers
 * allow). Browsers check this themselves before asking; Passman checks again.
 */
export function rpIdAllowedFor(rpId: string, origin: string): boolean {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  const host = url.hostname;
  const secure =
    url.protocol === "https:" ||
    (url.protocol === "http:" &&
      (host === "localhost" || host.endsWith(".localhost")));
  return secure && isRpId(rpId) && (host === rpId || host.endsWith(`.${rpId}`));
}

/** Whether a site that accepts the COSE `algorithms` takes Passman's
 *  passkeys. No algorithms means the WebAuthn defaults (ES256 and RS256). */
export function algorithmSupported(algorithms: number[]): boolean {
  return algorithms.length === 0 || algorithms.some((a) => ALGORITHMS.includes(a));
}

/** The algorithm of a new passkey for a site that takes `algorithms`: the
 *  first Passman can make, so ML-DSA only when the site prefers it. */
export function passkeyAlgorithm(algorithms: number[] = []): number {
  if (!algorithms.length) return ES256; // WebAuthn default only for an empty list
  const algorithm = algorithms.find((a) => ALGORITHMS.includes(a));
  if (algorithm === undefined) throw new Error("No supported passkey algorithm.");
  return algorithm;
}

/** The COSE algorithm of a passkey's key (PKCS#8): ML-DSA's object
 *  identifiers are 2.16.840.1.101.3.4.3.17 to .19. */
export function keyAlgorithm(pkcs8: Uint8Array): number {
  // Match the complete P-256 AlgorithmIdentifier after the DER sequence
  // length and version. WebCrypto validates the full key before use.
  const offset = 5 + (pkcs8[1] & 0x80 ? pkcs8[1] & 0x7f : 0);
  const p256 = [0x30, 0x13, 0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1,
    0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
  if (pkcs8[0] === 0x30 && p256.every((b, i) => pkcs8[offset + i] === b)) return ES256;
  // Let the Rust PKCS#8 parser identify ML-DSA. Other key-cell algorithms
  // are never valid here, even when key_sign also supports them.
  const key = JSON.parse(wasm().keypair_import(pkcs8)) as { algorithm: string };
  for (const [id, info] of Object.entries(ML_DSA))
    if (info.name === key.algorithm) return Number(id);
  throw new Error("Update Passman to use this passkey.");
}

// ── The authenticator ──────────────────────────────────────────────────────

const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;
const FLAG_BACKUP_ELIGIBLE = 0x08;
const FLAG_BACKED_UP = 0x10;
const FLAG_ATTESTED = 0x40;
/** The vault is unlocked (with the password or biometrics) for every use, and
 *  it's synced. */
const FLAGS =
  FLAG_USER_PRESENT |
  FLAG_USER_VERIFIED |
  FLAG_BACKUP_ELIGIBLE |
  FLAG_BACKED_UP;

const ECDSA_P256 = { name: "ECDSA", namedCurve: "P-256" } as const;

/** Makes a passkey for a site: the passkey to keep in the vault, and what
 *  goes back to the site. */
export async function createPasskey(
  request: PasskeyCreation,
): Promise<{ passkey: Passkey; registration: Registration }> {
  if (!isRpId(request.rpId))
    throw new Error(`"${request.rpId}" isn't a site's domain.`);
  const userHandle = fromBase64Url(request.user.id);
  if (userHandle.length === 0 || userHandle.length > MAX_USER_HANDLE)
    throw new Error("The site's id for the account isn't valid.");
  const credentialId = crypto.getRandomValues(new Uint8Array(16));
  const algorithm = passkeyAlgorithm(request.algorithms);
  const { pkcs8, spki, coseKey } =
    algorithm === ES256 ? await p256Key() : mlDsaKey(algorithm);
  const authenticatorData = concat(
    await rpIdHash(request.rpId),
    [FLAGS | FLAG_ATTESTED],
    [0, 0, 0, 0],
    // attested credential data: no AAGUID (zeros), as "none" attestation
    new Uint8Array(16),
    [credentialId.length >> 8, credentialId.length & 0xff],
    credentialId,
    coseKey,
  );
  const attestationObject = cborMap([
    [cborText("fmt"), cborText("none")],
    [cborText("attStmt"), cborMap([])],
    [cborText("authData"), cborBytes(authenticatorData)],
  ]);
  const passkey: Passkey = {
    credentialId: toBase64Url(credentialId),
    rpId: request.rpId,
    username: request.user.name,
    userDisplayName: request.user.displayName,
    userHandle: toBase64Url(userHandle),
    key: toBase64Url(pkcs8),
    created: new Date().toISOString(),
  };
  return {
    passkey,
    registration: {
      credentialId: passkey.credentialId,
      attestationObject: toBase64Url(Uint8Array.from(attestationObject)),
      authenticatorData: toBase64Url(authenticatorData),
      publicKey: toBase64Url(spki),
      publicKeyAlgorithm: algorithm,
    },
  };
}

type NewKey = { pkcs8: Uint8Array; spki: Uint8Array; coseKey: Cbor };

async function p256Key(): Promise<NewKey> {
  const keys = (await crypto.subtle.generateKey(ECDSA_P256, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const [pkcs8, raw, spki] = await Promise.all([
    crypto.subtle.exportKey("pkcs8", keys.privateKey),
    crypto.subtle.exportKey("raw", keys.publicKey),
    crypto.subtle.exportKey("spki", keys.publicKey),
  ]);
  const point = new Uint8Array(raw);
  // COSE_Key, in CTAP2's canonical order: kty EC2, alg ES256, crv P-256,
  // x, y
  const coseKey = cborMap([
    [cborInt(1), cborInt(2)],
    [cborInt(3), cborInt(ES256)],
    [cborInt(-1), cborInt(1)],
    [cborInt(-2), cborBytes(point.subarray(1, 33))],
    [cborInt(-3), cborBytes(point.subarray(33, 65))],
  ]);
  return { pkcs8: new Uint8Array(pkcs8), spki: new Uint8Array(spki), coseKey };
}

function mlDsaKey(algorithm: number): NewKey {
  const info = ML_DSA[algorithm];
  const { keypair_generate } = wasm();
  const pair = JSON.parse(keypair_generate(info.name)) as {
    privateKey: string;
    publicKey: string;
  };
  const spki = fromBase64Url(pair.publicKey);
  // the public key ends the SubjectPublicKeyInfo
  const publicKey = spki.subarray(spki.length - info.publicKeySize);
  // COSE_Key, in CTAP2's canonical order: kty AKP, alg, pub
  const coseKey = cborMap([
    [cborInt(1), cborInt(7)],
    [cborInt(3), cborInt(algorithm)],
    [cborInt(-1), cborBytes(publicKey)],
  ]);
  return { pkcs8: fromBase64Url(pair.privateKey), spki, coseKey };
}

/** Signs in with `passkey`: signs the authenticator data and the hash of the
 *  client data. */
export async function assertPasskey(
  passkey: Passkey,
  clientDataHash: Uint8Array,
): Promise<Assertion> {
  const pkcs8 = fromBase64Url(passkey.key);
  const authenticatorData = concat(
    await rpIdHash(passkey.rpId),
    [FLAGS],
    [0, 0, 0, 0],
  );
  const signed = concat(authenticatorData, clientDataHash);
  let signature: Uint8Array;
  if (keyAlgorithm(pkcs8) === ES256) {
    const key = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      ECDSA_P256,
      false,
      ["sign"],
    );
    signature = derSignature(
      new Uint8Array(
        await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, signed),
      ),
    );
  } else {
    // ML-DSA's signature is used as it is
    const { key_sign } = wasm();
    signature = new Uint8Array(key_sign(pkcs8, signed));
  }
  return {
    credentialId: passkey.credentialId,
    authenticatorData: toBase64Url(authenticatorData),
    signature: toBase64Url(signature),
    userHandle: passkey.userHandle,
  };
}

async function rpIdHash(rpId: string): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)),
  );
}

/** WebCrypto's ECDSA signature (r and s, 32 bytes each) as the DER
 *  ECDSA-Sig-Value WebAuthn uses. */
function derSignature(raw: Uint8Array): Uint8Array {
  const integer = (bytes: Uint8Array) => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    const value = bytes.subarray(start);
    const padded = value[0] & 0x80 ? concat([0], value) : value;
    return concat([0x02, padded.length], padded);
  };
  const r = integer(raw.subarray(0, 32));
  const s = integer(raw.subarray(32, 64));
  return concat([0x30, r.length + s.length], r, s);
}

// ── CBOR (what WebAuthn needs: integers, byte and text strings, maps) ───────

type Cbor = number[];

function cborHead(major: number, length: number): Cbor {
  const type = major << 5;
  if (length < 24) return [type | length];
  if (length < 0x100) return [type | 24, length];
  if (length < 0x10000) return [type | 25, length >> 8, length & 0xff];
  return [
    type | 26,
    (length >>> 24) & 0xff,
    (length >> 16) & 0xff,
    (length >> 8) & 0xff,
    length & 0xff,
  ];
}

function cborInt(n: number): Cbor {
  return n >= 0 ? cborHead(0, n) : cborHead(1, -1 - n);
}

function cborBytes(bytes: Uint8Array): Cbor {
  return [...cborHead(2, bytes.length), ...bytes];
}

function cborText(text: string): Cbor {
  const bytes = new TextEncoder().encode(text);
  return [...cborHead(3, bytes.length), ...bytes];
}

/** A map, with its entries in the order given (CTAP2's canonical order is
 *  the caller's to keep). */
function cborMap(entries: [Cbor, Cbor][]): Cbor {
  return [
    ...cborHead(5, entries.length),
    ...entries.flatMap(([key, value]) => [...key, ...value]),
  ];
}

// ── Bytes ──────────────────────────────────────────────────────────────────

function concat(...parts: ArrayLike<number>[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("Not base64url.");
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

function base64UrlLength(text: string): number {
  return Math.floor((text.length * 3) / 4);
}
