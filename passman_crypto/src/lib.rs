pub mod archive;
pub mod boot;
#[cfg(not(target_arch = "wasm32"))]
pub mod direct;
pub mod keys;
pub mod push;
pub mod sharing;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use wasm_bindgen::prelude::*;

/// The size in bytes of both the hash output and the salt used with Argon2.
/// This is the value the configured [`Argon2Params`] instance expects.
pub const HASH_SIZE: usize = 64;

/// Returns `HASH_SIZE` — the expected salt length and output key length in
/// bytes.  Exposed to JS/TS so callers can allocate the right buffer without
/// hard-coding the constant.
#[wasm_bindgen]
pub fn hash_size() -> usize {
    HASH_SIZE
}

/// Only compiled suites can select parameters. On unlock of an older account,
/// derive the newest keys and rotate via the password-change request.
/// Retire weak suites from normal login. Only an explicit user-confirmed
/// upgrade may use them, since a fresh device cannot detect a lying server.
pub const MIN_KDF: u32 = 1;
/// What new accounts use, and what the server reports for unknown usernames.
pub const NEWEST_KDF: u32 = 1;
pub fn supported_kdf(id: u32) -> bool {
    id >= MIN_KDF && matches!(id, 1)
}

/// A cloneable snapshot of the Argon2 parameters used by passman.
/// Call [`Argon2Params::make`] to produce a ready-to-use [`argon2::Argon2`]
/// instance.
#[derive(Clone)]
struct Argon2Params {
    pub algo: argon2::Algorithm,
    pub ver: argon2::Version,
    pub params: argon2::Params,
}

impl Argon2Params {
    /// Constructs the default Argon2id v1.3 parameters (64 MiB, 3 passes,
    /// 1 lane, [`HASH_SIZE`]-byte output). One lane, since the browser runs
    /// it on a single thread: more lanes would only help an attacker's GPUs.
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            algo: argon2::Algorithm::Argon2id,
            ver: argon2::Version::V0x13,
            params: match argon2::Params::new(64 * 1024, 3, 1, Some(HASH_SIZE)) {
                Err(e) => anyhow::bail!("params construct error {:?}", e),
                Ok(o) => o,
            },
        })
    }

    /// Creates a fresh [`argon2::Argon2`] hasher bound to these parameters.
    pub fn make(&self) -> argon2::Argon2<'_> {
        argon2::Argon2::new(self.algo, self.ver, self.params.clone())
    }
}

/// Key length in bytes required by XChaCha20-Poly1305 (32).
pub const XCHACHA20_KEY_SIZE: usize = 32;
/// Nonce length in bytes required by XChaCha20-Poly1305 (24).
pub const XCHACHA20_NONCE_SIZE: usize = 24;

/// Returns the XChaCha20-Poly1305 key size in bytes (32).
#[wasm_bindgen]
pub fn xchacha20_key_size() -> usize {
    XCHACHA20_KEY_SIZE
}

// Blob v1 is PMBL || version || nonce || ciphertext || tag. Authenticate
// the exact header. Future readers must explicitly allow each version.
const BLOB_MAGIC: &[u8] = b"PMBL";
const BLOB_VERSION: u8 = 1;
const BLOB_UPDATE: &str = "Update Passman to open this blob";
const BLOB_DAMAGED: &str = "Damaged Passman blob";

#[wasm_bindgen]
pub fn xchacha20_encrypt(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    encrypt_blob(key, plaintext).map_err(js_err)
}
fn encrypt_blob(key: &[u8], plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow::anyhow!("Invalid key"))?;
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let mut blob = BLOB_MAGIC.to_vec();
    blob.push(BLOB_VERSION);
    let encrypted = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &blob,
            },
        )
        .map_err(|_| anyhow::anyhow!("Encryption failed"))?;
    blob.extend_from_slice(&nonce);
    blob.extend(encrypted);
    Ok(blob)
}

#[wasm_bindgen]
pub fn xchacha20_decrypt(key: &[u8], blob: &[u8]) -> Result<Vec<u8>, JsError> {
    decrypt_blob(key, blob).map_err(js_err)
}
fn decrypt_blob(key: &[u8], blob: &[u8]) -> anyhow::Result<Vec<u8>> {
    use anyhow::ensure;
    ensure!(
        blob.starts_with(BLOB_MAGIC) && blob.len() > BLOB_MAGIC.len(),
        BLOB_DAMAGED
    );
    ensure!(blob[BLOB_MAGIC.len()] == BLOB_VERSION, BLOB_UPDATE);
    let (aad, body) = blob.split_at(BLOB_MAGIC.len() + 1);
    ensure!(body.len() >= XCHACHA20_NONCE_SIZE + 16, BLOB_DAMAGED);
    let (nonce, msg) = body.split_at(XCHACHA20_NONCE_SIZE);
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("Invalid key"))?
        .decrypt(XNonce::from_slice(nonce), Payload { msg, aad })
        .map_err(|_| anyhow::anyhow!("Incorrect credentials or damaged data"))
}

use zeroize::{Zeroize, Zeroizing};

/// NFKC, so text typed on another keyboard, OS or input method (composed
/// or decomposed accents, full-width forms, other spaces) derives the same
/// keys. Part of every suite: it happens here, in one place, so all clients
/// use the same Unicode tables.
pub fn normalize(text: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    // Reserve enough that typical text never reallocates and leaves a copy.
    let mut out = Zeroizing::new(String::with_capacity(text.len() * 3));
    out.extend(text.nfkc());
    out
}

/// Whether `text` is already what [`normalize`] makes of it.
pub fn is_normalized(text: &str) -> bool {
    unicode_normalization::is_nfkc(text)
}

/// The canonical form of a username, which the server requires.
#[wasm_bindgen]
pub fn normalize_username(username: &str) -> String {
    normalize(username).to_string()
}

// Own the scratch space so it is wiped on both success and error. Every
// password reaches Argon2 through here, normalized.
pub(crate) fn derive_into(
    argon: &argon2::Argon2<'_>,
    password: &str,
    salt: &[u8],
    output: &mut [u8],
) -> Result<(), argon2::Error> {
    let password = normalize(password);
    let mut blocks = Zeroizing::new(vec![argon2::Block::default(); argon.params().block_count()]);
    argon.hash_password_into_with_memory(password.as_bytes(), salt, output, &mut blocks[..])
}

/// The file salt is random. It never selects parameters or shares an
/// Argon2 domain with a username, even if a file supplies an account salt.
pub fn file_key(
    password: &str,
    salt: &[u8],
    suite: u32,
) -> anyhow::Result<Zeroizing<[u8; HASH_SIZE]>> {
    anyhow::ensure!(
        supported_kdf(suite),
        "Made by a newer version of Passman. Update Passman."
    );
    anyhow::ensure!(salt.len() == HASH_SIZE, "Invalid salt");
    let context = Sha512::new()
        .chain_update(b"passman file salt\0")
        .chain_update(suite.to_le_bytes())
        .chain_update(salt)
        .finalize();
    let mut output = Zeroizing::new([0; HASH_SIZE]);
    derive_into(
        &Argon2Params::new()?.make(),
        password,
        &context,
        &mut output[..],
    )
    .map_err(|e| anyhow::anyhow!("Argon2 failed: {e:?}"))?;
    Ok(output)
}

/// The key of a backup protected by the account's master password. The
/// password is normalized before it is packed, so the packing can't make two
/// equivalent passwords differ.
pub fn account_backup_key(
    username: &str,
    password: &str,
    salt: &[u8],
    suite: u32,
) -> anyhow::Result<Zeroizing<[u8; HASH_SIZE]>> {
    let packed = Zeroizing::new(serde_json::to_string(&[
        "passman-backup-account-v1",
        &normalize(username),
        &normalize(password),
    ])?);
    file_key(&packed, salt, suite)
}

#[wasm_bindgen]
pub fn derive_account_backup_key(
    username: &str,
    password: &str,
    salt: &[u8],
    suite: f64,
) -> Result<Vec<u8>, JsError> {
    Ok(
        account_backup_key(username, password, salt, suite_number(suite)?)
            .map_err(js_err)?
            .to_vec(),
    )
}

// wasm-bindgen coerces u32 arguments modulo 2^32. Reject aliases before casting.
fn suite_number(suite: f64) -> Result<u32, JsError> {
    if suite != f64::from(suite as u32) {
        return Err(JsError::new("Invalid KDF"));
    }
    Ok(suite as u32)
}

#[wasm_bindgen]
pub fn derive_key(password: &str, salt: &[u8], suite: f64) -> Result<Vec<u8>, JsError> {
    Ok(file_key(password, salt, suite_number(suite)?)
        .map_err(js_err)?
        .to_vec())
}

// ── Account keys ────────────────────────────────────────────────────────────

/// App-wide salts mixed into every account's key derivation. A salt must be
/// derivable from what the user types (a random one would have to come from
/// the server, which isn't trusted with it), so the username provides the
/// per-account part, and these make the result specific to this app: work an
/// attacker precomputed for a username elsewhere doesn't apply here.
const ACCOUNT_ARGON2_SALT: &[u8] =
    b"306089024748bb57f1a0ade46a02fe25ab4edd7f239d472ed651c8238855b160";
const ACCOUNT_HKDF_SALT: &[u8] =
    b"3c35885640f9e0054e332b36d19c4d0de179d6fd8231c55c41665952810812f8";

/// The keys of an account, from its username and password.
pub struct AccountKeys {
    /// Sent to the server to prove the password (which only stores its
    /// [`auth_key_hash`]).
    pub auth_key: [u8; HASH_SIZE],
    /// Encrypts the vault (XChaCha20-Poly1305 uses its first 32 bytes).
    pub encryption_key: [u8; HASH_SIZE],
}

impl Drop for AccountKeys {
    fn drop(&mut self) {
        self.auth_key.zeroize();
        self.encryption_key.zeroize();
    }
}

/// The Argon2 salt of `username`'s account.
fn account_salt(username: &str, suite: u32) -> [u8; HASH_SIZE] {
    let username = normalize(username);
    Sha512::new()
        .chain_update(b"passman account salt v2\0")
        .chain_update(suite.to_le_bytes())
        .chain_update(ACCOUNT_ARGON2_SALT)
        .chain_update((username.len() as u64).to_le_bytes())
        .chain_update(username.as_bytes())
        .finalize()
        .into()
}

/// Derives an account's keys: one Argon2id of the password, split into the
/// auth and encryption keys with HKDF. The server only ever sees the auth
/// key, from which the encryption key can't be computed; guessing the
/// password takes one Argon2id per guess either way.
pub fn derive_account_keys(
    username: &str,
    password: &str,
    suite: u32,
) -> anyhow::Result<AccountKeys> {
    anyhow::ensure!(supported_kdf(suite), "Update Passman to use this KDF");
    account_keys_for_suite(username, password, suite)
}
fn account_keys_for_suite(
    username: &str,
    password: &str,
    suite: u32,
) -> anyhow::Result<AccountKeys> {
    let mut master = Zeroizing::new([0u8; HASH_SIZE]);
    derive_into(
        &Argon2Params::new()?.make(),
        password,
        &account_salt(username, suite),
        &mut master[..],
    )
    .map_err(|e| anyhow::anyhow!("Argon2 failed: {e:?}"))?;
    let hkdf = Hkdf::<Sha512>::new(Some(ACCOUNT_HKDF_SALT), &master[..]);
    drop(master);
    let mut keys = AccountKeys {
        auth_key: [0; HASH_SIZE],
        encryption_key: [0; HASH_SIZE],
    };
    hkdf.expand(
        &[b"passman auth key v2".as_slice(), &suite.to_le_bytes()].concat(),
        &mut keys.auth_key,
    )
    .map_err(|_| anyhow::anyhow!("HKDF failed"))?;
    hkdf.expand(
        &[
            b"passman encryption key v2".as_slice(),
            &suite.to_le_bytes(),
        ]
        .concat(),
        &mut keys.encryption_key,
    )
    .map_err(|_| anyhow::anyhow!("HKDF failed"))?;
    Ok(keys)
}

/// What the server stores to check an auth key: its SHA-512. The auth key is
/// already the output of a slow hash with 512 bits of output, so a slow hash
/// here would add nothing (the encrypted vault, stored with it, can be
/// attacked at one Argon2id per guess anyway) except a way to load the
/// server.
pub fn auth_key_hash(auth_key: &[u8]) -> [u8; HASH_SIZE] {
    Sha512::new()
        .chain_update(b"passman auth key hash v2\0")
        .chain_update(auth_key)
        .finalize()
        .into()
}

/// The auth key followed by the encryption key ([`HASH_SIZE`] bytes each).
#[wasm_bindgen]
pub fn account_keys(username: &str, password: &str, suite: f64) -> Result<Vec<u8>, JsError> {
    let keys = derive_account_keys(username, password, suite_number(suite)?).map_err(js_err)?;
    let mut out = Vec::with_capacity(2 * HASH_SIZE);
    out.extend_from_slice(&keys.auth_key);
    out.extend_from_slice(&keys.encryption_key);
    Ok(out)
}

// ── Sharing (see `sharing`) ─────────────────────────────────────────────────
// Thin wrappers turning errors into JS exceptions; records and versions are
// passed as their signed bytes, and their bodies returned as JSON.

fn js_err(e: anyhow::Error) -> JsError {
    if e.is::<sharing::NeedsUpdate>() {
        return JsError::new("PASSMAN_SHARED_UPDATE");
    }
    JsError::new(&e.to_string())
}

pub const RELEASE_DOMAIN: &str = "owner release manifest v1";

// Only canonical paths and SHA-512 digests. The signing domain and
// hybrid signature pair are fixed by the verifier, never the manifest.
fn release_manifest(bytes: &[u8]) -> anyhow::Result<()> {
    use anyhow::ensure;
    let files: std::collections::BTreeMap<String, String> = serde_json::from_slice(bytes)?;
    ensure!(
        serde_json::to_vec(&files)? == bytes
            && files.contains_key("RELEASE")
            && files.contains_key("bin/passman_ts_rs")
            && files.contains_key("dist/index.html"),
        "Expected a canonical Passman release manifest"
    );
    for (path, hash) in files {
        ensure!(
            !path.split('/').any(|c| matches!(c, "" | "." | ".."))
                && !path.chars().any(char::is_control)
                && hash.len() == 128
                && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid release entry"
        );
    }
    Ok(())
}

#[wasm_bindgen]
pub fn release_sign(seed: &[u8], manifest: &[u8]) -> Result<Vec<u8>, JsError> {
    release_manifest(manifest).map_err(js_err)?;
    sharing::sign(seed, RELEASE_DOMAIN, manifest).map_err(js_err)
}

#[wasm_bindgen]
pub fn release_verify(public: &[u8], manifest: &[u8], signature: &[u8]) -> Result<(), JsError> {
    release_manifest(manifest).map_err(js_err)?;
    sharing::verify(public, RELEASE_DOMAIN, manifest, signature).map_err(js_err)
}

/// Generates the secret of a new sharing identity (32 bytes).
#[wasm_bindgen]
pub fn identity_generate() -> Vec<u8> {
    Zeroizing::new(sharing::generate_identity_secret()).to_vec()
}

#[wasm_bindgen]
pub fn identity_check(bundle: &[u8]) -> Result<(), JsError> {
    sharing::check_bundle(bundle).map_err(js_err)
}

/// The public bundle of an identity secret.
#[wasm_bindgen]
pub fn identity_bundle(secret: &[u8]) -> Result<Vec<u8>, JsError> {
    sharing::identity_bundle(secret).map_err(js_err)
}

#[wasm_bindgen]
pub fn identity_fingerprint(bundle: &[u8]) -> Vec<u8> {
    sharing::fingerprint(bundle).to_vec()
}

#[wasm_bindgen]
pub fn safety_number(
    user_a: &str,
    fingerprint_a: &[u8],
    user_b: &str,
    fingerprint_b: &[u8],
) -> String {
    sharing::safety_number(user_a, fingerprint_a, user_b, fingerprint_b)
}

#[wasm_bindgen]
pub fn epoch_secret_generate() -> Vec<u8> {
    Zeroizing::new(sharing::generate_epoch_secret()).to_vec()
}

#[wasm_bindgen]
pub fn epoch_subkey(epoch_secret: &[u8], label: &str) -> Vec<u8> {
    Zeroizing::new(sharing::epoch_subkey(epoch_secret, label)).to_vec()
}

#[wasm_bindgen]
pub fn epoch_key_context(vault_id: &str, seq: f64, username: &str) -> Vec<u8> {
    sharing::epoch_key_context(vault_id, seq as u64, username)
}

#[wasm_bindgen]
pub fn wrap_key(bundle: &[u8], key: &[u8], context: &[u8]) -> Result<Vec<u8>, JsError> {
    sharing::wrap_key(bundle, key, context).map_err(js_err)
}

#[wasm_bindgen]
pub fn unwrap_key(secret: &[u8], wrapped: &[u8], context: &[u8]) -> Result<Vec<u8>, JsError> {
    sharing::unwrap_key(secret, wrapped, context)
        .map(|k| Zeroizing::new(k).to_vec())
        .map_err(js_err)
}

/// Signs a record body (JSON of `sharing::RecordBody`).
#[wasm_bindgen]
pub fn record_sign(secret: &[u8], body_json: &str) -> Result<Vec<u8>, JsError> {
    let body: sharing::RecordBody =
        serde_json::from_str(body_json).map_err(|e| js_err(e.into()))?;
    sharing::sign_record(secret, &body).map_err(js_err)
}

#[wasm_bindgen]
pub fn record_hash(wire: &[u8]) -> String {
    sharing::record_hash(wire)
}

/// Checks a record follows `prev` (empty for the first) and returns its body
/// as JSON.
#[wasm_bindgen]
pub fn record_verify(prev: &[u8], wire: &[u8], author_bundle: &[u8]) -> Result<String, JsError> {
    let prev_body = if prev.is_empty() {
        None
    } else {
        Some(sharing::parse_record(prev).map_err(js_err)?)
    };
    let body = sharing::verify_record(prev_body.as_ref().map(|b| (b, prev)), wire, author_bundle)
        .map_err(js_err)?;
    serde_json::to_string(&body).map_err(|e| js_err(e.into()))
}

/// Checks the oldest record the server still keeps of a vault whose earlier
/// records were dropped (see `sharing::verify_anchor_record`), and returns
/// its body as JSON.
#[wasm_bindgen]
pub fn record_verify_anchor(wire: &[u8], author_bundle: &[u8]) -> Result<String, JsError> {
    let body = sharing::verify_anchor_record(wire, author_bundle).map_err(js_err)?;
    serde_json::to_string(&body).map_err(|e| js_err(e.into()))
}

/// Signs a statement that a member is leaving (JSON of `sharing::LeaveBody`).
#[wasm_bindgen]
pub fn leave_sign(secret: &[u8], body_json: &str) -> Result<Vec<u8>, JsError> {
    let body: sharing::LeaveBody = serde_json::from_str(body_json).map_err(|e| js_err(e.into()))?;
    sharing::sign_leave(secret, &body).map_err(js_err)
}

/// A leave statement's body, before it has been checked (to see who signed
/// it), as JSON.
#[wasm_bindgen]
pub fn leave_body(wire: &[u8]) -> Result<String, JsError> {
    let body = sharing::parse_leave(wire).map_err(js_err)?;
    serde_json::to_string(&body).map_err(|e| js_err(e.into()))
}

/// Checks a leave statement made in the epoch started by `record`, and
/// returns its body as JSON.
#[wasm_bindgen]
pub fn leave_verify(record: &[u8], wire: &[u8], author_bundle: &[u8]) -> Result<String, JsError> {
    let record = sharing::parse_record(record).map_err(js_err)?;
    let body = sharing::verify_leave(&record, wire, author_bundle).map_err(js_err)?;
    serde_json::to_string(&body).map_err(|e| js_err(e.into()))
}

/// Fingerprint to look up before verifying a fresh device's first record.
#[wasm_bindgen]
pub fn anchor_fingerprint(wire: &[u8]) -> Result<String, JsError> {
    let frames = sharing::decode_frames(wire, 2).map_err(js_err)?;
    Ok(sharing::anchor_signer(frames[0])
        .map_err(js_err)?
        .fingerprint)
}

/// The body of a record already checked, as JSON.
#[wasm_bindgen]
pub fn record_body(wire: &[u8]) -> Result<String, JsError> {
    let body = sharing::parse_record(wire).map_err(js_err)?;
    serde_json::to_string(&body).map_err(|e| js_err(e.into()))
}

/// Signs a version body (JSON of `sharing::VersionBody`) with its contents.
#[wasm_bindgen]
pub fn version_sign(
    secret: &[u8],
    body_json: &str,
    tables: &[u8],
    history: &[u8],
) -> Result<Vec<u8>, JsError> {
    let body: sharing::VersionBody =
        serde_json::from_str(body_json).map_err(|e| js_err(e.into()))?;
    sharing::sign_version(secret, &body, tables, history).map_err(js_err)
}

/// Checks a version (or, if `archived`, an archived version) of the epoch
/// started by `record`, and returns its body as JSON.
#[wasm_bindgen]
pub fn version_verify(
    record: &[u8],
    wire: &[u8],
    author_bundle: &[u8],
    archived: bool,
) -> Result<String, JsError> {
    let record = sharing::parse_record(record).map_err(js_err)?;
    let body = if archived {
        sharing::verify_archive(&record, wire, author_bundle)
    } else {
        sharing::verify_version(&record, wire, author_bundle)
    }
    .map_err(js_err)?;
    serde_json::to_string(&body).map_err(|e| js_err(e.into()))
}

/// SHA-256 (base64) of `data`, as used in version bodies.
#[wasm_bindgen]
pub fn content_hash(data: &[u8]) -> String {
    use sha2::Digest;
    sharing::b64_encode(&sha2::Sha256::digest(data))
}

// ── Keys kept in the vault (see `keys`) ─────────────────────────────────────

/// The id of a symmetric key (16 bytes; see `keys::symmetric_key_id`).
#[wasm_bindgen]
pub fn symmetric_key_id(key: &[u8]) -> Vec<u8> {
    keys::symmetric_key_id(key).to_vec()
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, JsError> {
    serde_json::to_string(value).map_err(|e| js_err(e.into()))
}

/// A new key pair of `algorithm` (e.g. "rsa-2048", "ml-dsa-65"), as JSON
/// (`keys::KeyPairInfo`).
#[wasm_bindgen]
pub fn keypair_generate(algorithm: &str) -> Result<String, JsError> {
    to_json(&keys::generate_key_pair(algorithm).map_err(js_err)?)
}

/// Reads a private key (PEM or PKCS#8 DER), as JSON (`keys::KeyPairInfo`).
#[wasm_bindgen]
pub fn keypair_import(data: &[u8]) -> Result<String, JsError> {
    to_json(&keys::import_private_key(data).map_err(js_err)?)
}

/// Reads an X.509 certificate (PEM or DER), as JSON (`keys::CertificateInfo`).
#[wasm_bindgen]
pub fn certificate_parse(data: &[u8]) -> Result<String, JsError> {
    to_json(&keys::certificate_info(data).map_err(js_err)?)
}

/// A self-signed CA certificate (DER) for the private key `pkcs8`, valid
/// from `now_ms` (`Date.now()`) for `days`.
#[wasm_bindgen]
pub fn certificate_self_signed(
    pkcs8: &[u8],
    common_name: &str,
    days: u32,
    now_ms: f64,
) -> Result<Vec<u8>, JsError> {
    if !(now_ms.is_finite() && now_ms >= 0.0) {
        return Err(JsError::new("bad time"));
    }
    let now = std::time::Duration::from_millis(now_ms as u64);
    keys::self_signed_certificate(pkcs8, common_name, days, now).map_err(js_err)
}

/// Signs `data` with the private key `pkcs8` (see `keys::sign`).
#[wasm_bindgen]
pub fn key_sign(pkcs8: &[u8], data: &[u8]) -> Result<Vec<u8>, JsError> {
    keys::sign(pkcs8, data).map_err(js_err)
}

/// A detached CMS signature of `data` (see `keys::sign_cms`).
#[wasm_bindgen]
pub fn key_sign_cms(pkcs8: &[u8], certificate: &[u8], data: &[u8]) -> Result<Vec<u8>, JsError> {
    keys::sign_cms(pkcs8, certificate, data).map_err(js_err)
}

/// Whether `signature` is the public key `spki`'s signature of `data`.
#[wasm_bindgen]
pub fn key_verify(spki: &[u8], data: &[u8], signature: &[u8]) -> bool {
    keys::verify(spki, data, signature).is_ok()
}

// ── Boot key release (see `boot`) ───────────────────────────────────────────

/// A new secret for a hybrid signing key (the vault's release key, VK).
#[wasm_bindgen]
pub fn boot_signing_secret() -> Vec<u8> {
    Zeroizing::new(boot::HybridSigner::generate_secret()).to_vec()
}

#[wasm_bindgen]
pub fn boot_signing_public(secret: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(boot::HybridSigner::from_secret(secret)
        .map_err(js_err)?
        .public_key())
}

/// A hybrid public key's fingerprint (hex), checking its form.
#[wasm_bindgen]
pub fn boot_fingerprint(public: &[u8]) -> Result<String, JsError> {
    boot::check_hybrid_public(public).map_err(js_err)?;
    Ok(boot::fingerprint(public))
}

/// An attestation key (PEM or base64url DER) as DER.
#[wasm_bindgen]
pub fn boot_normalize_ak(text: &str) -> Result<Vec<u8>, JsError> {
    boot::normalize_attestation_key(text).map_err(js_err)
}

/// Checks a machine's policy (JSON of `boot::MachinePolicy`).
#[wasm_bindgen]
pub fn boot_check_policy(policy_json: &str) -> Result<(), JsError> {
    let policy: boot::MachinePolicy =
        serde_json::from_str(policy_json).map_err(|e| js_err(e.into()))?;
    policy.check().map_err(js_err)
}

/// Checks a release request against a machine's policy, returning what it
/// attests (JSON of `boot::Attestation`).
#[wasm_bindgen]
pub fn boot_check_request(policy_json: &str, request_json: &str) -> Result<String, JsError> {
    let policy: boot::MachinePolicy =
        serde_json::from_str(policy_json).map_err(|e| js_err(e.into()))?;
    let request: boot::ReleaseRequest =
        serde_json::from_str(request_json).map_err(|e| js_err(e.into()))?;
    to_json(&boot::check_request(&policy, &request).map_err(js_err)?)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyToRelease {
    key_id: String,
    /// Base64url.
    key: String,
}

/// Answers a release request (JSON) with the disk keys (JSON array of
/// `{keyId, key}`), signed with VK; returns `boot::ReleaseResponse` as JSON.
#[wasm_bindgen]
pub fn boot_make_response(
    vk_secret: &[u8],
    request_json: &str,
    keys_json: &str,
) -> Result<String, JsError> {
    let request: boot::ReleaseRequest =
        serde_json::from_str(request_json).map_err(|e| js_err(e.into()))?;
    let wanted: Vec<KeyToRelease> =
        serde_json::from_str(keys_json).map_err(|e| js_err(e.into()))?;
    let mut keys = Vec::new();
    for key in wanted {
        let id = (0..key.key_id.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(key.key_id.get(i..i + 2).unwrap_or("zz"), 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| JsError::new("bad key id"))?;
        let bytes = sharing::b64_decode_pub(&key.key).map_err(js_err)?;
        keys.push((id, bytes));
    }
    to_json(&boot::make_response(vk_secret, &request, &keys).map_err(js_err)?)
}

// ── Push notifications (see `push`) ─────────────────────────────────────────

#[wasm_bindgen]
pub fn push_secret_generate() -> Vec<u8> {
    Zeroizing::new(push::generate_secret()).to_vec()
}

#[wasm_bindgen]
pub fn push_public_key(secret: &[u8]) -> Result<Vec<u8>, JsError> {
    push::public_key(secret).map_err(js_err)
}

/// The notification key from the server's ciphertext.
#[wasm_bindgen]
pub fn push_decapsulate(
    secret: &[u8],
    ciphertext: &[u8],
    subscription_id: &str,
) -> Result<Vec<u8>, JsError> {
    push::decapsulate(secret, ciphertext, subscription_id)
        .map(|k| Zeroizing::new(k).to_vec())
        .map_err(js_err)
}

#[wasm_bindgen]
pub fn archive_open(data: &[u8], keys: &[u8], signer: &[u8]) -> Result<Vec<u8>, JsError> {
    archive::open(data, keys, signer).map_err(js_err)
}

#[cfg(test)]
mod known_answer {
    use super::*;

    const KAT_NON_ASCII_AUTH: &str = concat!(
        "05b6808351e2fdbea2fd04eb30bc1c612d0c414f8ee234824541d9214960cb69",
        "4d2d8021dad6637a84a43fa1bf4276c183da24615982e5e8078701aff20a64f8"
    );

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn equivalent_spellings_derive_the_same_keys() {
        // composed, decomposed, full-width letters and a no-break space
        let passwords = [
            "p\u{e4}ss w\u{f6}rd",
            "pa\u{308}ss wo\u{308}rd",
            "\u{ff50}\u{e4}\u{ff53}\u{ff53}\u{a0}w\u{f6}rd",
        ];
        let usernames = ["Jos\u{e9}", "Jose\u{301}", "\u{ff2a}\u{ff4f}\u{ff53}\u{e9}"];
        let keys = |u: &str, p: &str| {
            let k = derive_account_keys(u, p, 1).unwrap();
            (hex(&k.auth_key), hex(&k.encryption_key))
        };
        let expected = keys(usernames[0], passwords[0]);
        for (u, p) in usernames.iter().zip(passwords) {
            assert_eq!(keys(u, p), expected);
        }
        // Frozen: normalization is part of suite 1.
        assert_eq!(expected.0, KAT_NON_ASCII_AUTH);
        assert_ne!(keys("Jose", "pass word").0, expected.0);

        let salt = [9; HASH_SIZE];
        assert_eq!(
            hex(&file_key(passwords[1], &salt, 1).unwrap()[..]),
            hex(&file_key(passwords[2], &salt, 1).unwrap()[..])
        );
        // A full-width quote must not change an account backup's packing.
        assert_eq!(
            hex(&account_backup_key(usernames[2], "a\u{ff02}b", &salt, 1).unwrap()[..]),
            hex(&account_backup_key(usernames[0], "a\"b", &salt, 1).unwrap()[..])
        );
        assert!(is_normalized(usernames[0]));
        assert!(!is_normalized(usernames[1]) && !is_normalized(usernames[2]));
        assert_eq!(normalize_username(usernames[2]), usernames[0]);
    }

    #[test]
    fn suite_domains_and_file_vector() {
        assert!(derive_account_keys("alice", "pw", 2).is_err());
        assert!(file_key("pw", &[7; 64], 0).is_err());
        assert!(file_key("pw", &[7; 64], 2).is_err());
        let a = derive_account_keys("alice", "pw", 1).unwrap();
        let b = account_keys_for_suite("alice", "pw", 2).unwrap();
        assert_ne!(a.auth_key, b.auth_key);
        assert_ne!(a.encryption_key, b.encryption_key);
        assert_ne!(account_salt("alice", 1), account_salt("alice", 2));
        let file = file_key("pw", &account_salt("alice", 1), 1).unwrap();
        assert_ne!(*file, a.encryption_key);
        let key = derive_key("test password", &[7; 64], 1.0).unwrap();
        assert_eq!(
            key.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            concat!(
                "0a9777ff258cc62a4c9308cc219f45c2e4305c3d53ed8d92750cbd8aad49040d",
                "28ef0788917c431be2a8282ae768ddb85a6b5ea73d47629d4ea64c927cbee325"
            )
        );
    }

    #[test]
    fn authenticated_blob_header() {
        let key = [7; 32];
        let mut blob = encrypt_blob(&key, b"vault").unwrap();
        assert_eq!(&blob[..5], b"PMBL\x01");
        assert_eq!(decrypt_blob(&key, &blob).unwrap(), b"vault");
        assert!(decrypt_blob(&[8; 32], &blob).is_err());
        assert!(decrypt_blob(&key, &blob[5..]).is_err());
        // A valid tag made with another header cannot be transplanted.
        let cipher = XChaCha20Poly1305::new((&key).into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&blob[5..29]),
                Payload {
                    msg: b"vault",
                    aad: b"PMBL\x02",
                },
            )
            .unwrap();
        blob[29..].copy_from_slice(&ct);
        assert!(decrypt_blob(&key, &blob).is_err());
        blob[4] = 2;
        assert_eq!(
            decrypt_blob(&key, &blob).unwrap_err().to_string(),
            BLOB_UPDATE
        );
        blob[0] ^= 1;
        assert_eq!(
            decrypt_blob(&key, &blob).unwrap_err().to_string(),
            BLOB_DAMAGED
        );
    }

    #[test]
    fn account_keys_known_answer() {
        let bytes = account_keys("alice", "test password", 1.0).unwrap();
        assert_eq!(
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            concat!(
                "cd04690c581b9fe46fd15818410d82884cc46c0dbcb3183c1a6e3a0177ed425a",
                "c2f33a1dad360785a28f49511cbafa5de957cf5a1f2c6c1a766ce980fe5ea111",
                "7350ab72d425489d0a97b046466b87e48ae8c399a76e91713945f7fe5a512169",
                "b4669e9a276061bcb2db2b5f40184dee6751d1719bac6ca88c5536cbad8c78d3",
            )
        );
    }
}
