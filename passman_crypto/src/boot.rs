//! The vault's side of boot-time disk key release for RM4A machines (see
//! docs/boot-release.md, which also says what the machine's initramfs
//! client sends).
//!
//! A machine asks for its disk key on every boot with a TPM 2.0 quote of its
//! measured boot (PCRs), bound to a fresh nonce and to a one-time
//! ML-KEM-768 + X25519 key, and signs the whole request with its device key
//! (DK, Ed25519 + ML-DSA-65, sealed to its TPM). The server checks the
//! request and asks the owner; the owner's browser checks it again against
//! what it enrolled, and, if the owner approves, encrypts the disk key to
//! the one-time key and signs the answer with the vault's release key (VK,
//! Ed25519 + ML-DSA-65, which the machine knows from its signed boot image).
//! The server never sees the disk key or VK.
//!
//! Everything here is shared by the server (`check_request` as defense in
//! depth, `verify_response`), the browser (all of it, through `lib.rs`) and
//! the reference client in `examples/boot_sim.rs` (`client`, `sim`).

use crate::sharing::{b64_encode, decode_frames, encode_frames};
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead as _, KeyInit as _, Payload},
};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hybrid_array::Array;
use ml_kem::{Decapsulate as _, KeyExport as _, MlKem768};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;
use signature::Verifier as _;
use std::collections::{BTreeMap, BTreeSet};

pub const NONCE_SIZE: usize = 32;
/// The secret a hybrid signing key (DK or VK) is derived from.
pub const HYBRID_SECRET_SIZE: usize = 32;
const ED25519_PUBLIC_SIZE: usize = 32;
const ED25519_SIGNATURE_SIZE: usize = 64;
const ML_DSA_PUBLIC_SIZE: usize = 1952;
const ML_DSA_SIGNATURE_SIZE: usize = 3309;
const HYBRID_VERSION: u8 = 1;
/// A version byte, then the Ed25519 and ML-DSA-65 public keys.
pub const HYBRID_PUBLIC_SIZE: usize = 1 + ED25519_PUBLIC_SIZE + ML_DSA_PUBLIC_SIZE;
/// Ed25519's signature, then ML-DSA-65's.
pub const HYBRID_SIGNATURE_SIZE: usize = ED25519_SIGNATURE_SIZE + ML_DSA_SIGNATURE_SIZE;
const ML_KEM_PUBLIC_SIZE: usize = 1184;
const ML_KEM_CIPHERTEXT_SIZE: usize = 1088;
/// The machine's one-time key: ML-KEM-768's encapsulation key, then X25519's.
pub const EPHEMERAL_PUBLIC_SIZE: usize = ML_KEM_PUBLIC_SIZE + 32;
/// Its secret: ML-KEM-768's 64-byte seed (d ‖ z), then X25519's scalar.
pub const EPHEMERAL_SECRET_SIZE: usize = 64 + 32;
pub const KEY_ID_SIZE: usize = crate::keys::KEY_ID_SIZE;
/// The most disk keys one request may ask for.
pub const MAX_KEY_IDS: usize = 4;
/// The largest disk key (RM4A's is 64 bytes).
pub const MAX_DISK_KEY_SIZE: usize = 128;
/// PCRs 0 to 23 (a PC client TPM's).
pub const PCR_COUNT: u8 = 24;

pub const CONTEXT_REQUEST: &str = "rm4a-release-req-v1";
pub const CONTEXT_RESPONSE: &str = "rm4a-release-resp-v1";
pub const CONTEXT_CHECK_IN: &str = "rm4a-check-in-v1";
/// The challenge a check-in signs (see `check_in_message`).
pub const CHALLENGE_SIZE: usize = 32;
const KDF_INFO: &[u8] = b"rm4a-release-v1";
const QUOTE_LABEL: &[u8] = b"rm4a-q";

fn b64_decode(value: &str, what: &str) -> Result<Vec<u8>> {
    B64.decode(value)
        .map_err(|_| anyhow!("{what} isn't base64url"))
}

fn b64_decode_sized(value: &str, what: &str, size: usize) -> Result<Vec<u8>> {
    let bytes = b64_decode(value, what)?;
    ensure!(bytes.len() == size, "{what} must be {size} bytes");
    Ok(bytes)
}

fn hex_decode(value: &str, what: &str) -> Result<Vec<u8>> {
    ensure!(
        value.len().is_multiple_of(2) && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "{what} isn't hex"
    );
    Ok((0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("checked hex"))
        .collect())
}

fn hex(bytes: &[u8]) -> String {
    crate::keys::hex(bytes)
}

fn sha3(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// A machine id: lowercase letters, digits and dashes, 1 to 63 of them,
/// starting with a letter or digit.
pub fn valid_machine_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
}

// ── Hybrid signing keys (DK, VK) ─────────────────────────────────────────────

/// An Ed25519 + ML-DSA-65 key pair, derived from a 32-byte secret. A
/// signature is valid only if both halves are: Ed25519 signs `context ‖ 0 ‖
/// message`, ML-DSA-65 signs `message` with `context` as its FIPS 204
/// context string.
pub struct HybridSigner {
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
}

fn hkdf_sha3(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    hkdf::SimpleHkdf::<Sha3_256>::new(Some(salt), ikm)
        .expand(info, out)
        .expect("a valid HKDF-SHA3-256 output length");
}

impl HybridSigner {
    pub fn from_secret(secret: &[u8]) -> Result<Self> {
        ensure!(
            secret.len() == HYBRID_SECRET_SIZE,
            "a signing key's secret must be {HYBRID_SECRET_SIZE} bytes"
        );
        let mut ed = [0u8; 32];
        let mut xi = [0u8; 32];
        hkdf_sha3(secret, b"rm4a hybrid signing key v1", b"ed25519", &mut ed);
        hkdf_sha3(secret, b"rm4a hybrid signing key v1", b"ml-dsa-65", &mut xi);
        Ok(Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(&ed),
            ml_dsa: ml_dsa::SigningKey::from_seed(&Array(xi)),
        })
    }

    pub fn generate_secret() -> [u8; HYBRID_SECRET_SIZE] {
        let mut out = [0u8; HYBRID_SECRET_SIZE];
        getrandom_04::fill(&mut out).expect("the system's random number generator failed");
        out
    }

    pub fn public_key(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PUBLIC_SIZE);
        out.push(HYBRID_VERSION);
        out.extend_from_slice(self.ed25519.verifying_key().as_bytes());
        out.extend_from_slice(&signature::Keypair::verifying_key(&self.ml_dsa).encode());
        out
    }

    pub fn sign(&self, context: &str, message: &[u8]) -> Result<Vec<u8>> {
        use ed25519_dalek::Signer as _;
        let mut out = Vec::with_capacity(HYBRID_SIGNATURE_SIZE);
        out.extend_from_slice(
            &self
                .ed25519
                .sign(&ed25519_message(context, message))
                .to_bytes(),
        );
        let dsa = self
            .ml_dsa
            .expanded_key()
            .sign_deterministic(message, context.as_bytes())
            .map_err(|_| anyhow!("ML-DSA signing failed"))?;
        out.extend_from_slice(&dsa.encode());
        Ok(out)
    }
}

fn ed25519_message(context: &str, message: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(context.len() + 1 + message.len());
    m.extend_from_slice(context.as_bytes());
    m.push(0);
    m.extend_from_slice(message);
    m
}

/// Checks a hybrid public key's form.
pub fn check_hybrid_public(public: &[u8]) -> Result<()> {
    parse_hybrid_public(public).map(|_| ())
}

fn parse_hybrid_public(
    public: &[u8],
) -> Result<(
    ed25519_dalek::VerifyingKey,
    ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
)> {
    ensure!(
        public.len() == HYBRID_PUBLIC_SIZE && public[0] == HYBRID_VERSION,
        "not an Ed25519 + ML-DSA-65 public key"
    );
    let (ed, dsa) = public[1..].split_at(ED25519_PUBLIC_SIZE);
    let ed = ed25519_dalek::VerifyingKey::from_bytes(ed.try_into()?)
        .map_err(|_| anyhow!("bad Ed25519 public key"))?;
    let dsa = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(dsa)
        .map_err(|_| anyhow!("bad ML-DSA-65 public key"))?;
    Ok((ed, ml_dsa::VerifyingKey::decode(&dsa)))
}

/// Checks both halves of a hybrid signature.
pub fn hybrid_verify(public: &[u8], context: &str, message: &[u8], signature: &[u8]) -> Result<()> {
    let (ed, dsa) = parse_hybrid_public(public)?;
    ensure!(
        signature.len() == HYBRID_SIGNATURE_SIZE,
        "bad signature length"
    );
    let (ed_sig, dsa_sig) = signature.split_at(ED25519_SIGNATURE_SIZE);
    ed.verify_strict(
        &ed25519_message(context, message),
        &ed25519_dalek::Signature::from_bytes(ed_sig.try_into()?),
    )
    .map_err(|_| anyhow!("bad Ed25519 signature"))?;
    let dsa_sig = ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(dsa_sig)
        .ok()
        .and_then(|enc| ml_dsa::Signature::decode(&enc))
        .ok_or_else(|| anyhow!("bad ML-DSA-65 signature"))?;
    ensure!(
        dsa.verify_with_context(message, context.as_bytes(), &dsa_sig),
        "bad ML-DSA-65 signature"
    );
    Ok(())
}

/// SHA3-256 of a public key (hex): what the owner compares when enrolling.
pub fn fingerprint(public: &[u8]) -> String {
    hex(&sha3(&[b"rm4a key fingerprint v1\0", public]))
}

// ── TPM 2.0 quotes ───────────────────────────────────────────────────────────

const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_SHA256: u16 = 0x000b;
const TPM_ALG_RSASSA: u16 = 0x0014;
const TPM_ALG_ECDSA: u16 = 0x0018;

/// Big-endian reader for TPM structures.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.0.len() >= n, "truncated TPM structure");
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into()?))
    }
    /// A TPM2B: a u16 size, then that many bytes.
    fn sized(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "trailing bytes after a TPM structure");
        Ok(())
    }
}

/// What a TPM2_Quote's TPMS_ATTEST says.
#[derive(Debug, Clone)]
pub struct QuoteInfo {
    pub extra_data: Vec<u8>,
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: bool,
    pub firmware_version: u64,
    /// The quoted PCRs of the SHA-256 bank, in the order hashed.
    pub pcrs: Vec<u8>,
    pub pcr_digest: Vec<u8>,
}

/// Reads a TPMS_ATTEST of a quote of the SHA-256 bank.
pub fn parse_quote(attest: &[u8]) -> Result<QuoteInfo> {
    let mut r = Reader(attest);
    ensure!(
        r.u32()? == TPM_GENERATED_VALUE,
        "not a TPM-generated structure"
    );
    ensure!(r.u16()? == TPM_ST_ATTEST_QUOTE, "not a quote");
    let _qualified_signer = r.sized()?;
    let extra_data = r.sized()?.to_vec();
    let clock = r.u64()?;
    let reset_count = r.u32()?;
    let restart_count = r.u32()?;
    let safe = r.u8()? != 0;
    let firmware_version = r.u64()?;
    let count = r.u32()?;
    ensure!(count <= 4, "too many PCR selections");
    let mut pcrs = Vec::new();
    for _ in 0..count {
        let hash = r.u16()?;
        let size = r.u8()? as usize;
        ensure!(size <= 4, "PCR selection too large");
        let bitmap = r.take(size)?;
        let selected = bitmap.iter().any(|b| *b != 0);
        if !selected {
            continue;
        }
        ensure!(
            hash == TPM_ALG_SHA256,
            "only the SHA-256 PCR bank is supported"
        );
        ensure!(pcrs.is_empty(), "the SHA-256 bank is selected twice");
        for (byte, bits) in bitmap.iter().enumerate() {
            for bit in 0..8 {
                if bits & (1 << bit) != 0 {
                    let index = (byte * 8 + bit) as u8;
                    ensure!(index < PCR_COUNT, "PCR {index} doesn't exist");
                    pcrs.push(index);
                }
            }
        }
    }
    let pcr_digest = r.sized()?.to_vec();
    r.end()?;
    Ok(QuoteInfo {
        extra_data,
        clock,
        reset_count,
        restart_count,
        safe,
        firmware_version,
        pcrs,
        pcr_digest,
    })
}

/// Checks a TPMT_SIGNATURE over `attest` with the attestation key `ak` (a
/// P-256 or RSA SubjectPublicKeyInfo, DER).
pub fn verify_quote_signature(ak: &[u8], attest: &[u8], signature: &[u8]) -> Result<()> {
    use spki::DecodePublicKey as _;
    let mut r = Reader(signature);
    let alg = r.u16()?;
    let hash = r.u16()?;
    ensure!(
        hash == TPM_ALG_SHA256,
        "the quote must be signed with SHA-256"
    );
    let bad = || anyhow!("the quote's signature doesn't match the machine's attestation key");
    match alg {
        TPM_ALG_ECDSA => {
            let pad = |x: &[u8]| -> Result<[u8; 32]> {
                ensure!(x.len() <= 32, "bad ECDSA signature");
                let mut out = [0u8; 32];
                out[32 - x.len()..].copy_from_slice(x);
                Ok(out)
            };
            let sig_r = pad(r.sized()?)?;
            let sig_s = pad(r.sized()?)?;
            r.end()?;
            let key = p256::ecdsa::VerifyingKey::from_public_key_der(ak)
                .map_err(|_| anyhow!("the attestation key isn't a P-256 key"))?;
            let sig = p256::ecdsa::Signature::from_scalars(sig_r, sig_s).map_err(|_| bad())?;
            key.verify(attest, &sig).map_err(|_| bad())
        }
        TPM_ALG_RSASSA => {
            let sig = r.sized()?;
            r.end()?;
            let key = rsa::PublicKey::from_public_key_der(ak)
                .map_err(|_| anyhow!("the attestation key isn't an RSA key"))?;
            let sig = rsa::pkcs1v15::Signature::try_from(sig).map_err(|_| bad())?;
            rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key)
                .verify(attest, &sig)
                .map_err(|_| bad())
        }
        _ => bail!("the quote must be signed with ECDSA or RSASSA"),
    }
}

/// Reads an attestation key: a PEM "PUBLIC KEY" (as `tpm2_readpublic -f pem`
/// writes it) or base64url DER, P-256 or RSA. Returns the DER.
pub fn normalize_attestation_key(text: &str) -> Result<Vec<u8>> {
    use spki::DecodePublicKey as _;
    let text = text.trim();
    let der = if text.starts_with("-----BEGIN PUBLIC KEY-----") {
        let body: String = text
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .map(str::trim)
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .context("the attestation key's PEM isn't base64")?
    } else {
        b64_decode(text, "the attestation key")?
    };
    if p256::ecdsa::VerifyingKey::from_public_key_der(&der).is_err() {
        let key = rsa::PublicKey::from_public_key_der(&der)
            .map_err(|_| anyhow!("the attestation key must be a P-256 or RSA public key"))?;
        let bits = rsa::traits::PublicKeyParts::size(&key) * 8;
        ensure!(
            bits >= 2048,
            "the attestation key is too small ({bits} bits)"
        );
    }
    Ok(der)
}

/// The value qualifying a quote for a request: SHA3-256("rm4a-q" ‖ nonce ‖
/// one-time public key).
/// What the TPM's quote is bound to: the nonce, the one-time key and the
/// check-in key (each a fixed size).
pub fn qualifying_data(nonce: &[u8], ephemeral_public: &[u8], check_in_public: &[u8]) -> [u8; 32] {
    sha3(&[QUOTE_LABEL, nonce, ephemeral_public, check_in_public])
}

/// What a check-in signs (with `CONTEXT_CHECK_IN`): the machine is still
/// there, in the boot that made this request, and has seen this challenge.
pub fn check_in_message(machine_id: &str, nonce: &[u8], challenge: &[u8]) -> Vec<u8> {
    encode_frames(&[machine_id.as_bytes(), nonce, challenge])
}

/// Checks a check-in's signature with the request's check-in key.
pub fn verify_check_in(request: &ReleaseRequest, challenge: &[u8], signature: &[u8]) -> Result<()> {
    let decoded = request.decode()?;
    hybrid_verify(
        &decoded.check_in_key,
        CONTEXT_CHECK_IN,
        &check_in_message(&request.machine_id, &decoded.nonce, challenge),
        signature,
    )
}

// ── Machines ─────────────────────────────────────────────────────────────────

/// Expected PCR values, approved by the owner.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PcrSet {
    pub name: String,
    /// PCR index → SHA-256 bank value (hex).
    pub values: BTreeMap<u8, String>,
}

/// What the server and the owner's browser check a machine's requests
/// against. The browser keeps it (and the disk keys and VK's secret) in the
/// owner's vault; the server keeps a copy to check requests before bothering
/// the owner.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachinePolicy {
    pub machine_id: String,
    /// The TPM attestation key (SubjectPublicKeyInfo DER, base64url).
    pub ak_public_key: String,
    /// The device key, DK (base64url).
    pub dk_public_key: String,
    /// The vault's release key, VK (base64url).
    pub vk_public_key: String,
    /// The PCRs that must match an approved set.
    pub enforced_pcrs: Vec<u8>,
    pub pcr_sets: Vec<PcrSet>,
    /// The ids of the disk keys this machine may be sent (hex).
    pub key_ids: Vec<String>,
}

pub const MAX_PCR_SETS: usize = 16;

impl MachinePolicy {
    pub fn check(&self) -> Result<()> {
        ensure!(valid_machine_id(&self.machine_id), "bad machine id");
        normalize_attestation_key(&self.ak_public_key)?;
        check_hybrid_public(&b64_decode(&self.dk_public_key, "the device key")?)?;
        check_hybrid_public(&b64_decode(&self.vk_public_key, "the release key")?)?;
        ensure!(
            !self.enforced_pcrs.is_empty(),
            "at least one PCR must be enforced"
        );
        let enforced: BTreeSet<u8> = self.enforced_pcrs.iter().copied().collect();
        ensure!(
            enforced.len() == self.enforced_pcrs.len() && enforced.iter().all(|i| *i < PCR_COUNT),
            "bad enforced PCRs"
        );
        ensure!(
            self.pcr_sets.len() <= MAX_PCR_SETS,
            "at most {MAX_PCR_SETS} approved PCR sets"
        );
        let mut names = BTreeSet::new();
        for set in &self.pcr_sets {
            ensure!(
                !set.name.is_empty() && set.name.len() <= 64,
                "a PCR set needs a name of up to 64 characters"
            );
            ensure!(
                names.insert(set.name.as_str()),
                "two PCR sets are named {:?}",
                set.name
            );
            for (index, value) in &set.values {
                ensure!(*index < PCR_COUNT, "PCR {index} doesn't exist");
                ensure!(
                    hex_decode(value, "a PCR value")?.len() == 32,
                    "PCR values must be SHA-256 (32 bytes)"
                );
            }
            for index in &enforced {
                ensure!(
                    set.values.contains_key(index),
                    "the PCR set {:?} has no value for enforced PCR {index}",
                    set.name
                );
            }
        }
        ensure!(
            !self.key_ids.is_empty() && self.key_ids.len() <= MAX_KEY_IDS,
            "a machine needs 1 to {MAX_KEY_IDS} disk keys"
        );
        for id in &self.key_ids {
            ensure!(
                hex_decode(id, "a key id")?.len() == KEY_ID_SIZE,
                "key ids are {KEY_ID_SIZE} bytes"
            );
        }
        Ok(())
    }
}

/// What a machine prints when it's installed, for its owner to enroll it.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Enrollment {
    pub v: u32,
    pub machine_id: String,
    /// PEM or base64url DER.
    pub ak_public_key: String,
    /// Base64url.
    pub dk_public_key: String,
    /// The TPM's endorsement key certificate chain (PEM), kept for reference.
    #[serde(default)]
    pub ek_certificates: Vec<String>,
    /// The PCR values it expects to boot with.
    pub pcrs: PcrValues,
}

// ── Requests ─────────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PcrValues {
    /// Only "sha256".
    pub bank: String,
    /// PCR index → value (hex).
    pub values: BTreeMap<u8, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Quote {
    /// The TPMS_ATTEST the TPM signed (base64url).
    pub attest: String,
    /// Its TPMT_SIGNATURE (base64url).
    pub signature: String,
}

/// A machine's request for its disk key(s).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseRequest {
    pub machine_id: String,
    /// The server's challenge (base64url, 32 bytes).
    pub nonce: String,
    /// The one-time public key to encrypt the disk key to (base64url).
    pub ephemeral_key: String,
    /// A one-time signing key (Ed25519 + ML-DSA-65, base64url) the machine
    /// signs its check-ins with while it waits.
    pub check_in_key: String,
    pub quote: Quote,
    pub pcrs: PcrValues,
    /// The disk keys asked for (hex key ids).
    pub key_ids: Vec<String>,
    /// DK's signature of all the above (base64url).
    pub signature: String,
}

/// A request's fields, decoded.
pub struct DecodedRequest {
    pub nonce: [u8; NONCE_SIZE],
    pub ephemeral_key: Vec<u8>,
    pub check_in_key: Vec<u8>,
    pub attest: Vec<u8>,
    pub quote_signature: Vec<u8>,
    pub pcrs: BTreeMap<u8, [u8; 32]>,
    pub key_ids: Vec<[u8; KEY_ID_SIZE]>,
    pub signature: Vec<u8>,
}

impl ReleaseRequest {
    pub fn decode(&self) -> Result<DecodedRequest> {
        ensure!(valid_machine_id(&self.machine_id), "bad machine id");
        ensure!(
            self.pcrs.bank == "sha256",
            "only the SHA-256 PCR bank is supported"
        );
        ensure!(
            !self.key_ids.is_empty() && self.key_ids.len() <= MAX_KEY_IDS,
            "a request asks for 1 to {MAX_KEY_IDS} disk keys"
        );
        let mut pcrs = BTreeMap::new();
        for (index, value) in &self.pcrs.values {
            ensure!(*index < PCR_COUNT, "PCR {index} doesn't exist");
            let value: [u8; 32] = hex_decode(value, "a PCR value")?
                .try_into()
                .map_err(|_| anyhow!("PCR values must be 32 bytes"))?;
            pcrs.insert(*index, value);
        }
        let mut key_ids = Vec::new();
        for id in &self.key_ids {
            let id: [u8; KEY_ID_SIZE] = hex_decode(id, "a key id")?
                .try_into()
                .map_err(|_| anyhow!("key ids are {KEY_ID_SIZE} bytes"))?;
            ensure!(!key_ids.contains(&id), "a key is asked for twice");
            key_ids.push(id);
        }
        let attest = b64_decode(&self.quote.attest, "the quote")?;
        let quote_signature = b64_decode(&self.quote.signature, "the quote's signature")?;
        ensure!(
            attest.len() <= 1024 && quote_signature.len() <= 1024,
            "the quote is too large"
        );
        Ok(DecodedRequest {
            nonce: b64_decode_sized(&self.nonce, "the nonce", NONCE_SIZE)?
                .try_into()
                .expect("sized"),
            ephemeral_key: b64_decode_sized(
                &self.ephemeral_key,
                "the one-time key",
                EPHEMERAL_PUBLIC_SIZE,
            )?,
            check_in_key: b64_decode_sized(
                &self.check_in_key,
                "the check-in key",
                HYBRID_PUBLIC_SIZE,
            )?,
            attest,
            quote_signature,
            pcrs,
            key_ids,
            signature: b64_decode_sized(&self.signature, "the signature", HYBRID_SIGNATURE_SIZE)?,
        })
    }
}

impl DecodedRequest {
    /// What DK signs: the request's fields as length-prefixed frames.
    pub fn signed_bytes(&self, machine_id: &str) -> Vec<u8> {
        signed_request_bytes(
            machine_id,
            &self.nonce,
            &self.ephemeral_key,
            &self.check_in_key,
            &self.attest,
            &self.quote_signature,
            &self.pcrs,
            &self.key_ids,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn signed_request_bytes(
    machine_id: &str,
    nonce: &[u8],
    ephemeral_key: &[u8],
    check_in_key: &[u8],
    attest: &[u8],
    quote_signature: &[u8],
    pcrs: &BTreeMap<u8, [u8; 32]>,
    key_ids: &[[u8; KEY_ID_SIZE]],
) -> Vec<u8> {
    let pcr_entries: Vec<Vec<u8>> = pcrs
        .iter()
        .map(|(index, value)| {
            let mut entry = vec![*index];
            entry.extend_from_slice(value);
            entry
        })
        .collect();
    let pcr_frames = encode_frames(&pcr_entries.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let ids: Vec<u8> = key_ids.concat();
    encode_frames(&[
        machine_id.as_bytes(),
        nonce,
        ephemeral_key,
        check_in_key,
        attest,
        quote_signature,
        b"sha256",
        &pcr_frames,
        &ids,
    ])
}

/// How a PCR compares with the closest approved set.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PcrStatus {
    pub index: u8,
    pub value: String,
    /// The approved value, if a set has one.
    pub expected: Option<String>,
    pub enforced: bool,
    pub matches: bool,
}

/// What a checked request shows about the machine.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Attestation {
    pub machine_id: String,
    /// The approved PCR set every enforced PCR matches, if one does.
    pub matched_set: Option<String>,
    /// The closest set when none matches (the one most enforced PCRs match).
    pub closest_set: Option<String>,
    pub pcrs: Vec<PcrStatus>,
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: bool,
    pub firmware_version: String,
    pub key_ids: Vec<String>,
    /// Fingerprints of the keys that signed, for display.
    pub dk_fingerprint: String,
}

/// Checks a request against a machine's policy: DK's signature, the quote's
/// signature by the attestation key, that the quote is bound to this nonce
/// and one-time key, that the PCR values sent are the ones quoted, and that
/// only this machine's disk keys are asked for. PCRs that differ from every
/// approved set don't make it fail: the result says so (`matched_set` is
/// `None`), for the owner to decide.
pub fn check_request(policy: &MachinePolicy, request: &ReleaseRequest) -> Result<Attestation> {
    ensure!(
        request.machine_id == policy.machine_id,
        "the request is for another machine"
    );
    let decoded = request.decode()?;
    check_hybrid_public(&decoded.check_in_key)
        .map_err(|e| anyhow!("the check-in key isn't valid ({e})"))?;
    let dk = b64_decode(&policy.dk_public_key, "the device key")?;
    hybrid_verify(
        &dk,
        CONTEXT_REQUEST,
        &decoded.signed_bytes(&request.machine_id),
        &decoded.signature,
    )
    .map_err(|e| anyhow!("the request isn't signed by the machine's device key ({e})"))?;
    let ak = normalize_attestation_key(&policy.ak_public_key)?;
    verify_quote_signature(&ak, &decoded.attest, &decoded.quote_signature)?;
    let quote = parse_quote(&decoded.attest)?;
    ensure!(
        quote.extra_data
            == qualifying_data(
                &decoded.nonce,
                &decoded.ephemeral_key,
                &decoded.check_in_key
            ),
        "the quote isn't bound to this request's nonce and one-time keys"
    );
    // the values sent must be exactly the ones quoted
    let quoted: BTreeSet<u8> = quote.pcrs.iter().copied().collect();
    let sent: BTreeSet<u8> = decoded.pcrs.keys().copied().collect();
    ensure!(quoted == sent, "the PCR values sent aren't the ones quoted");
    let mut digest = Sha256::new();
    for index in &quote.pcrs {
        digest.update(decoded.pcrs[index]);
    }
    ensure!(
        digest.finalize().as_slice() == quote.pcr_digest.as_slice(),
        "the PCR values sent don't match the quote's digest"
    );
    for index in &policy.enforced_pcrs {
        ensure!(
            quoted.contains(index),
            "the quote doesn't cover enforced PCR {index}"
        );
    }
    for id in &decoded.key_ids {
        ensure!(
            policy
                .key_ids
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&hex(id))),
            "the request asks for a disk key ({}) that isn't this machine's",
            hex(id)
        );
    }

    // compare with the approved sets
    let enforced: BTreeSet<u8> = policy.enforced_pcrs.iter().copied().collect();
    let matching = |set: &PcrSet| {
        enforced
            .iter()
            .filter(|i| {
                set.values
                    .get(i)
                    .is_some_and(|v| v.eq_ignore_ascii_case(&hex(&decoded.pcrs[i])))
            })
            .count()
    };
    let matched = policy
        .pcr_sets
        .iter()
        .find(|set| matching(set) == enforced.len());
    let closest = matched.or_else(|| policy.pcr_sets.iter().max_by_key(|set| matching(set)));
    let pcrs = decoded
        .pcrs
        .iter()
        .map(|(index, value)| {
            let value = hex(value);
            let expected = closest.and_then(|set| set.values.get(index)).cloned();
            PcrStatus {
                index: *index,
                matches: expected
                    .as_ref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(&value)),
                enforced: enforced.contains(index),
                expected,
                value,
            }
        })
        .collect();
    Ok(Attestation {
        machine_id: request.machine_id.clone(),
        matched_set: matched.map(|set| set.name.clone()),
        closest_set: if matched.is_none() {
            closest.map(|set| set.name.clone())
        } else {
            None
        },
        pcrs,
        clock: quote.clock,
        reset_count: quote.reset_count,
        restart_count: quote.restart_count,
        safe: quote.safe,
        firmware_version: format!("{:016x}", quote.firmware_version),
        key_ids: decoded.key_ids.iter().map(|id| hex(id)).collect(),
        dk_fingerprint: fingerprint(&dk),
    })
}

// ── Responses ────────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleasedKey {
    /// Hex.
    pub key_id: String,
    /// The key encrypted with AES-256-GCM (base64url).
    pub ciphertext: String,
}

/// The owner's answer to an approved request.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseResponse {
    /// ML-KEM-768's ciphertext (base64url).
    pub ct_kem: String,
    /// The X25519 public key the vault made for this answer (base64url).
    pub ct_x: String,
    pub keys: Vec<ReleasedKey>,
    /// VK's signature (base64url).
    pub signature: String,
}

/// The AES-256-GCM key for an answer: HKDF-SHA3-256 of both shared secrets,
/// bound to the request and both ciphertexts.
fn release_key(
    ss_kem: &[u8],
    ss_x: &[u8],
    nonce: &[u8],
    ephemeral_key: &[u8],
    ct_kem: &[u8],
    ct_x: &[u8],
) -> Result<[u8; 32]> {
    ensure!(
        ss_x.iter().any(|b| *b != 0),
        "the one-time X25519 key is degenerate"
    );
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(ss_kem);
    ikm.extend_from_slice(ss_x);
    let info = encode_frames(&[KDF_INFO, nonce, ephemeral_key, ct_kem, ct_x]);
    let mut key = [0u8; 32];
    hkdf::SimpleHkdf::<Sha3_256>::new(None, &ikm)
        .expand(&info, &mut key)
        .expect("32 bytes is a valid HKDF-SHA3-256 output length");
    Ok(key)
}

/// The i-th key's GCM nonce (each answer has its own AES key).
fn gcm_nonce(i: usize) -> aes_gcm::Nonce<aes_gcm::aead::consts::U12> {
    let mut nonce = [0u8; 12];
    nonce[8..].copy_from_slice(&(i as u32).to_be_bytes());
    nonce.into()
}

fn key_aad(nonce: &[u8], machine_id: &str, key_id: &[u8]) -> Vec<u8> {
    encode_frames(&[nonce, machine_id.as_bytes(), key_id])
}

fn signed_response_bytes(
    machine_id: &str,
    nonce: &[u8],
    ct_kem: &[u8],
    ct_x: &[u8],
    keys: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = keys
        .iter()
        .map(|(id, ct)| encode_frames(&[id, ct]))
        .collect();
    let keys = encode_frames(&entries.iter().map(Vec::as_slice).collect::<Vec<_>>());
    encode_frames(&[machine_id.as_bytes(), nonce, ct_kem, ct_x, &keys])
}

/// Answers a request with `keys` (each key id and the disk key), encrypted
/// to its one-time key and signed with VK (whose secret is `vk_secret`).
/// The keys must be exactly the ones asked for, in order, and each must
/// match its id.
pub fn make_response(
    vk_secret: &[u8],
    request: &ReleaseRequest,
    keys: &[(Vec<u8>, Vec<u8>)],
) -> Result<ReleaseResponse> {
    let decoded = request.decode()?;
    ensure!(
        keys.len() == decoded.key_ids.len()
            && keys
                .iter()
                .zip(&decoded.key_ids)
                .all(|((id, _), want)| id == want),
        "the keys must be the ones the machine asked for"
    );
    for (id, key) in keys {
        ensure!(
            !key.is_empty() && key.len() <= MAX_DISK_KEY_SIZE,
            "disk keys are 1 to {MAX_DISK_KEY_SIZE} bytes"
        );
        ensure!(
            crate::keys::symmetric_key_id(key).as_slice() == id.as_slice(),
            "the key doesn't match its id"
        );
    }
    let (ek_kem, ek_x) = decoded.ephemeral_key.split_at(ML_KEM_PUBLIC_SIZE);
    let ek_kem = ml_kem::EncapsulationKey::<MlKem768>::new(
        ek_kem.try_into().map_err(|_| anyhow!("bad ML-KEM key"))?,
    )
    .map_err(|_| anyhow!("the one-time ML-KEM key is invalid"))?;
    let mut m = [0u8; 32];
    getrandom_04::fill(&mut m).expect("the system's random number generator failed");
    let (ct_kem, ss_kem) = ek_kem.encapsulate_deterministic(&Array(m));
    let mut x_secret = [0u8; 32];
    getrandom_04::fill(&mut x_secret).expect("the system's random number generator failed");
    let ct_x = x25519_dalek::x25519(x_secret, x25519_dalek::X25519_BASEPOINT_BYTES);
    let ss_x = x25519_dalek::x25519(x_secret, ek_x.try_into()?);
    let key = release_key(
        &ss_kem,
        &ss_x,
        &decoded.nonce,
        &decoded.ephemeral_key,
        &ct_kem,
        &ct_x,
    )?;
    let cipher = Aes256Gcm::new(&key.into());
    let mut sealed = Vec::new();
    for (i, (id, disk_key)) in keys.iter().enumerate() {
        let aad = key_aad(&decoded.nonce, &request.machine_id, id);
        let ct = cipher
            .encrypt(
                &gcm_nonce(i),
                Payload {
                    msg: disk_key,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("encrypting the disk key failed"))?;
        sealed.push((id.clone(), ct));
    }
    let signed =
        signed_response_bytes(&request.machine_id, &decoded.nonce, &ct_kem, &ct_x, &sealed);
    let signature = HybridSigner::from_secret(vk_secret)?.sign(CONTEXT_RESPONSE, &signed)?;
    Ok(ReleaseResponse {
        ct_kem: b64_encode(&ct_kem),
        ct_x: b64_encode(&ct_x),
        keys: sealed
            .iter()
            .map(|(id, ct)| ReleasedKey {
                key_id: hex(id),
                ciphertext: b64_encode(ct),
            })
            .collect(),
        signature: b64_encode(&signature),
    })
}

struct DecodedResponse {
    ct_kem: Vec<u8>,
    ct_x: Vec<u8>,
    keys: Vec<(Vec<u8>, Vec<u8>)>,
    signature: Vec<u8>,
}

fn decode_response(response: &ReleaseResponse) -> Result<DecodedResponse> {
    ensure!(
        !response.keys.is_empty() && response.keys.len() <= MAX_KEY_IDS,
        "bad number of keys"
    );
    let mut keys = Vec::new();
    for key in &response.keys {
        let id = hex_decode(&key.key_id, "a key id")?;
        ensure!(id.len() == KEY_ID_SIZE, "bad key id");
        let ct = b64_decode(&key.ciphertext, "a released key")?;
        ensure!(
            ct.len() > 16 && ct.len() <= MAX_DISK_KEY_SIZE + 16,
            "bad released key"
        );
        keys.push((id, ct));
    }
    Ok(DecodedResponse {
        ct_kem: b64_decode_sized(&response.ct_kem, "ctKem", ML_KEM_CIPHERTEXT_SIZE)?,
        ct_x: b64_decode_sized(&response.ct_x, "ctX", 32)?,
        keys,
        signature: b64_decode_sized(&response.signature, "the signature", HYBRID_SIGNATURE_SIZE)?,
    })
}

/// Checks VK's signature of an answer to `request` (without opening it), as
/// the server does before passing it on.
pub fn verify_response(
    vk_public: &[u8],
    request: &ReleaseRequest,
    response: &ReleaseResponse,
) -> Result<()> {
    let nonce = b64_decode_sized(&request.nonce, "the nonce", NONCE_SIZE)?;
    let decoded = decode_response(response)?;
    let ids: Vec<String> = decoded.keys.iter().map(|(id, _)| hex(id)).collect();
    ensure!(
        ids.len() == request.key_ids.len()
            && ids
                .iter()
                .zip(&request.key_ids)
                .all(|(a, b)| a.eq_ignore_ascii_case(b)),
        "the answer isn't for the keys asked for"
    );
    let signed = signed_response_bytes(
        &request.machine_id,
        &nonce,
        &decoded.ct_kem,
        &decoded.ct_x,
        &decoded.keys,
    );
    hybrid_verify(vk_public, CONTEXT_RESPONSE, &signed, &decoded.signature)
        .map_err(|e| anyhow!("the answer isn't signed by the vault's release key ({e})"))
}

// ── The machine's side ───────────────────────────────────────────────────────

/// What the machine's initramfs client does (`rm4a-unlock` in the RM4A
/// project), apart from talking to its TPM: see `examples/boot_sim.rs`.
pub mod client {
    use super::*;

    /// A one-time key pair for one request: (secret, public).
    pub fn ephemeral_key() -> (Vec<u8>, Vec<u8>) {
        let mut secret = vec![0u8; EPHEMERAL_SECRET_SIZE];
        getrandom_04::fill(&mut secret).expect("the system's random number generator failed");
        let public = ephemeral_public(&secret).expect("a valid secret");
        (secret, public)
    }

    fn kem_key(secret: &[u8]) -> Result<ml_kem::DecapsulationKey<MlKem768>> {
        ensure!(secret.len() == EPHEMERAL_SECRET_SIZE, "bad one-time secret");
        let seed: [u8; 64] = secret[..64].try_into()?;
        Ok(ml_kem::DecapsulationKey::<MlKem768>::from_seed(Array(seed)))
    }

    /// The check-in key a one-time secret signs check-ins with: derived from
    /// it, so the machine keeps one secret per request. (Only the public key
    /// is in the protocol: a client may make its check-in key any way.)
    pub fn check_in_signer(ephemeral_secret: &[u8]) -> Result<HybridSigner> {
        ensure!(
            ephemeral_secret.len() == EPHEMERAL_SECRET_SIZE,
            "bad one-time secret"
        );
        HybridSigner::from_secret(&sha3(&[b"rm4a-check-in-key", ephemeral_secret]))
    }

    /// A check-in for `request`, signing the server's latest challenge.
    pub fn sign_check_in(
        ephemeral_secret: &[u8],
        request: &ReleaseRequest,
        challenge: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = b64_decode_sized(&request.nonce, "the nonce", NONCE_SIZE)?;
        check_in_signer(ephemeral_secret)?.sign(
            CONTEXT_CHECK_IN,
            &check_in_message(&request.machine_id, &nonce, challenge),
        )
    }

    pub fn ephemeral_public(secret: &[u8]) -> Result<Vec<u8>> {
        let kem = kem_key(secret)?;
        let mut out = kem.encapsulation_key().to_bytes().to_vec();
        let x: [u8; 32] = secret[64..].try_into()?;
        out.extend_from_slice(&x25519_dalek::x25519(
            x,
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ));
        Ok(out)
    }

    /// Signs a request with DK, given the TPM's quote over
    /// `qualifying_data(nonce, ephemeral_public, check_in_public)` and the
    /// PCR values.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_request(
        dk_secret: &[u8],
        machine_id: &str,
        nonce: &[u8],
        ephemeral_public: &[u8],
        check_in_public: &[u8],
        attest: &[u8],
        quote_signature: &[u8],
        pcrs: &BTreeMap<u8, [u8; 32]>,
        key_ids: &[[u8; KEY_ID_SIZE]],
    ) -> Result<ReleaseRequest> {
        let signed = signed_request_bytes(
            machine_id,
            nonce,
            ephemeral_public,
            check_in_public,
            attest,
            quote_signature,
            pcrs,
            key_ids,
        );
        let signature = HybridSigner::from_secret(dk_secret)?.sign(CONTEXT_REQUEST, &signed)?;
        Ok(ReleaseRequest {
            machine_id: machine_id.to_string(),
            nonce: b64_encode(nonce),
            ephemeral_key: b64_encode(ephemeral_public),
            check_in_key: b64_encode(check_in_public),
            quote: Quote {
                attest: b64_encode(attest),
                signature: b64_encode(quote_signature),
            },
            pcrs: PcrValues {
                bank: "sha256".to_string(),
                values: pcrs.iter().map(|(i, v)| (*i, hex(v))).collect(),
            },
            key_ids: key_ids.iter().map(|id| hex(id)).collect(),
            signature: b64_encode(&signature),
        })
    }

    /// Checks the answer with VK's public key (from the signed boot image)
    /// and decrypts the disk keys, checking each matches its id.
    pub fn open_response(
        vk_public: &[u8],
        ephemeral_secret: &[u8],
        request: &ReleaseRequest,
        response: &ReleaseResponse,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        verify_response(vk_public, request, response)?;
        let decoded = decode_response(response)?;
        let nonce = b64_decode_sized(&request.nonce, "the nonce", NONCE_SIZE)?;
        let ephemeral_public = ephemeral_public(ephemeral_secret)?;
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(decoded.ct_kem.as_slice())
            .map_err(|_| anyhow!("bad ML-KEM ciphertext"))?;
        let ss_kem = kem_key(ephemeral_secret)?.decapsulate(&ct);
        let x: [u8; 32] = ephemeral_secret[64..].try_into()?;
        let ss_x = x25519_dalek::x25519(x, decoded.ct_x.as_slice().try_into()?);
        let key = release_key(
            &ss_kem,
            &ss_x,
            &nonce,
            &ephemeral_public,
            &decoded.ct_kem,
            &decoded.ct_x,
        )?;
        let cipher = Aes256Gcm::new(&key.into());
        let mut out = Vec::new();
        for (i, (id, ct)) in decoded.keys.iter().enumerate() {
            let aad = key_aad(&nonce, &request.machine_id, id);
            let disk_key = cipher
                .decrypt(&gcm_nonce(i), Payload { msg: ct, aad: &aad })
                .map_err(|_| anyhow!("a released key doesn't decrypt"))?;
            ensure!(
                crate::keys::symmetric_key_id(&disk_key).as_slice() == id.as_slice(),
                "a released key doesn't match its id"
            );
            out.push((id.clone(), disk_key));
        }
        Ok(out)
    }
}

/// A software stand-in for a machine's TPM, for tests and for trying the
/// protocol without the hardware.
pub mod sim {
    use super::*;
    use p256::ecdsa::SigningKey;

    pub struct SoftwareTpm {
        pub ak: SigningKey,
        pub pcrs: BTreeMap<u8, [u8; 32]>,
        /// TPMS_CLOCK_INFO: how many times the TPM was reset (at each boot),
        /// and its clock (milliseconds it has been powered).
        pub reset_count: u32,
        pub clock: u64,
    }

    impl SoftwareTpm {
        /// A TPM with a random attestation key and PCRs 0 to 11 measured
        /// from `seed`.
        pub fn new(seed: &[u8]) -> Self {
            let mut key = [0u8; 32];
            getrandom_04::fill(&mut key).expect("random");
            let pcrs = (0..12u8)
                .map(|i| (i, sha3(&[b"sim pcr", seed, &[i]])))
                .collect();
            Self {
                ak: SigningKey::from_slice(&key).expect("a valid scalar"),
                pcrs,
                reset_count: 7,
                clock: 123_456,
            }
        }

        /// A TPM with this attestation key (a P-256 secret scalar) and PCRs.
        pub fn from_parts(
            ak_secret: &[u8],
            pcrs: BTreeMap<u8, [u8; 32]>,
            reset_count: u32,
            clock: u64,
        ) -> Result<Self> {
            Ok(Self {
                ak: SigningKey::from_slice(ak_secret).map_err(|_| anyhow!("bad AK"))?,
                pcrs,
                reset_count,
                clock,
            })
        }

        pub fn ak_secret(&self) -> Vec<u8> {
            self.ak.to_bytes().to_vec()
        }

        pub fn ak_public_der(&self) -> Vec<u8> {
            use spki::EncodePublicKey as _;
            self.ak
                .verifying_key()
                .to_public_key_der()
                .expect("encodes")
                .as_bytes()
                .to_vec()
        }

        /// TPM2_Quote of `pcrs` (SHA-256 bank) with `qualifying` as its
        /// extra data: (TPMS_ATTEST, TPMT_SIGNATURE).
        pub fn quote(&self, qualifying: &[u8], pcrs: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let mut bitmap = [0u8; 3];
            for i in pcrs {
                bitmap[(*i / 8) as usize] |= 1 << (i % 8);
            }
            let mut digest = Sha256::new();
            for i in 0..PCR_COUNT {
                if bitmap[(i / 8) as usize] & (1 << (i % 8)) != 0 {
                    digest.update(self.pcrs[&i]);
                }
            }
            let digest = digest.finalize();
            let mut attest = Vec::new();
            attest.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
            attest.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
            let name = [0x00, 0x0b, 1, 2, 3, 4];
            attest.extend_from_slice(&(name.len() as u16).to_be_bytes());
            attest.extend_from_slice(&name);
            attest.extend_from_slice(&(qualifying.len() as u16).to_be_bytes());
            attest.extend_from_slice(qualifying);
            attest.extend_from_slice(&self.clock.to_be_bytes());
            attest.extend_from_slice(&self.reset_count.to_be_bytes());
            attest.extend_from_slice(&0u32.to_be_bytes()); // restart count
            attest.push(1); // safe
            attest.extend_from_slice(&0x0006_0001_0000_0000u64.to_be_bytes());
            attest.extend_from_slice(&1u32.to_be_bytes());
            attest.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
            attest.push(3);
            attest.extend_from_slice(&bitmap);
            attest.extend_from_slice(&32u16.to_be_bytes());
            attest.extend_from_slice(&digest);

            let signature: p256::ecdsa::Signature = signature::Signer::sign(&self.ak, &attest);
            let (r, s) = signature.split_bytes();
            let mut sig = Vec::new();
            sig.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
            sig.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
            sig.extend_from_slice(&32u16.to_be_bytes());
            sig.extend_from_slice(&r);
            sig.extend_from_slice(&32u16.to_be_bytes());
            sig.extend_from_slice(&s);
            (attest, sig)
        }
    }

    /// A whole request from a simulated machine.
    pub fn request(
        tpm: &SoftwareTpm,
        dk_secret: &[u8],
        machine_id: &str,
        nonce: &[u8],
        quoted: &[u8],
        key_ids: &[[u8; KEY_ID_SIZE]],
    ) -> Result<(Vec<u8>, ReleaseRequest)> {
        let (secret, public) = client::ephemeral_key();
        let check_in = client::check_in_signer(&secret)?.public_key();
        let (attest, sig) = tpm.quote(&qualifying_data(nonce, &public, &check_in), quoted);
        let pcrs: BTreeMap<u8, [u8; 32]> = quoted.iter().map(|i| (*i, tpm.pcrs[i])).collect();
        let request = client::sign_request(
            dk_secret, machine_id, nonce, &public, &check_in, &attest, &sig, &pcrs, key_ids,
        )?;
        Ok((secret, request))
    }
}

/// Frames decoding is used by tests in the server crate.
pub fn split_frames(data: &[u8], count: usize) -> Result<Vec<&[u8]>> {
    decode_frames(data, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENFORCED: [u8; 5] = [0, 2, 4, 7, 11];

    fn setup() -> (sim::SoftwareTpm, Vec<u8>, Vec<u8>, Vec<u8>, MachinePolicy) {
        let tpm = sim::SoftwareTpm::new(b"good boot");
        let dk = HybridSigner::generate_secret().to_vec();
        let vk = HybridSigner::generate_secret().to_vec();
        let disk_key = vec![0x5a; 64];
        let id = crate::keys::symmetric_key_id(&disk_key);
        let policy = MachinePolicy {
            machine_id: "rm4a".into(),
            ak_public_key: b64_encode(&tpm.ak_public_der()),
            dk_public_key: b64_encode(&HybridSigner::from_secret(&dk).unwrap().public_key()),
            vk_public_key: b64_encode(&HybridSigner::from_secret(&vk).unwrap().public_key()),
            enforced_pcrs: ENFORCED.to_vec(),
            pcr_sets: vec![PcrSet {
                name: "install".into(),
                values: ENFORCED.iter().map(|i| (*i, hex(&tpm.pcrs[i]))).collect(),
            }],
            key_ids: vec![hex(&id)],
        };
        policy.check().unwrap();
        (tpm, dk, vk, disk_key, policy)
    }

    #[test]
    fn release_round_trip() {
        let (tpm, dk, vk, disk_key, policy) = setup();
        let id = crate::keys::symmetric_key_id(&disk_key);
        let nonce = [9u8; 32];
        let quoted = [0, 1, 2, 4, 7, 11];
        let (secret, request) = sim::request(&tpm, &dk, "rm4a", &nonce, &quoted, &[id]).unwrap();
        let attestation = check_request(&policy, &request).unwrap();
        assert_eq!(attestation.matched_set.as_deref(), Some("install"));
        assert!(attestation.pcrs.iter().all(|p| p.matches || !p.enforced));
        // PCR 1 is reported but not enforced
        assert!(attestation.pcrs.iter().any(|p| p.index == 1 && !p.enforced));

        let response = make_response(&vk, &request, &[(id.to_vec(), disk_key.clone())]).unwrap();
        let vk_public = HybridSigner::from_secret(&vk).unwrap().public_key();
        verify_response(&vk_public, &request, &response).unwrap();
        let keys = client::open_response(&vk_public, &secret, &request, &response).unwrap();
        assert_eq!(keys, vec![(id.to_vec(), disk_key.clone())]);

        // the wire format round-trips through JSON
        let json = serde_json::to_string(&response).unwrap();
        let back: ReleaseResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(back, response);

        // another machine's one-time key can't open it
        let (other_secret, _) = client::ephemeral_key();
        assert!(client::open_response(&vk_public, &other_secret, &request, &response).is_err());
        // a key other than VK's can't have signed it
        let other_vk = HybridSigner::from_secret(&HybridSigner::generate_secret())
            .unwrap()
            .public_key();
        assert!(verify_response(&other_vk, &request, &response).is_err());
        // tampering is noticed
        let mut tampered = response.clone();
        tampered.keys[0].ciphertext = b64_encode(&[0u8; 80]);
        assert!(client::open_response(&vk_public, &secret, &request, &tampered).is_err());
        // the wrong key for an id is refused
        assert!(make_response(&vk, &request, &[(id.to_vec(), vec![1; 64])]).is_err());
    }

    #[test]
    fn check_ins_are_signed_by_the_requests_own_key() {
        let (tpm, dk, _, disk_key, policy) = setup();
        let id = crate::keys::symmetric_key_id(&disk_key);
        let (secret, request) =
            sim::request(&tpm, &dk, "rm4a", &[5; 32], &ENFORCED, &[id]).unwrap();
        check_request(&policy, &request).unwrap();
        let challenge = [9u8; CHALLENGE_SIZE];
        let signature = client::sign_check_in(&secret, &request, &challenge).unwrap();
        verify_check_in(&request, &challenge, &signature).unwrap();
        // for this challenge only
        assert!(verify_check_in(&request, &[8u8; CHALLENGE_SIZE], &signature).is_err());
        // and only by this request's one-time secret
        let (other_secret, _) = client::ephemeral_key();
        let other = client::sign_check_in(&other_secret, &request, &challenge).unwrap();
        assert!(verify_check_in(&request, &challenge, &other).is_err());
        // another request (another boot) can't sign for this one
        let (_, request2) = sim::request(&tpm, &dk, "rm4a", &[6; 32], &ENFORCED, &[id]).unwrap();
        assert!(verify_check_in(&request2, &challenge, &signature).is_err());

        // the check-in key is bound by the quote: one swapped in and signed
        // with DK (an attacker with DK but not the TPM) is refused
        let decoded = request.decode().unwrap();
        let (third_secret, _) = client::ephemeral_key();
        let swapped = client::check_in_signer(&third_secret).unwrap().public_key();
        let resigned = client::sign_request(
            &dk,
            "rm4a",
            &decoded.nonce,
            &decoded.ephemeral_key,
            &swapped,
            &decoded.attest,
            &decoded.quote_signature,
            &decoded.pcrs,
            &decoded.key_ids,
        )
        .unwrap();
        assert!(
            check_request(&policy, &resigned)
                .unwrap_err()
                .to_string()
                .contains("bound")
        );
        // and a key that isn't one is refused outright
        let mut garbage = request.clone();
        garbage.check_in_key = b64_encode(&[0u8; HYBRID_PUBLIC_SIZE]);
        assert!(check_request(&policy, &garbage).is_err());
    }

    #[test]
    fn pcr_mismatch_is_reported_not_refused() {
        let (_, dk, _, disk_key, policy) = setup();
        let changed = sim::SoftwareTpm::new(b"new kernel");
        let mut policy = policy;
        policy.ak_public_key = b64_encode(&changed.ak_public_der());
        let id = crate::keys::symmetric_key_id(&disk_key);
        let (_, request) = sim::request(&changed, &dk, "rm4a", &[1; 32], &ENFORCED, &[id]).unwrap();
        let attestation = check_request(&policy, &request).unwrap();
        assert_eq!(attestation.matched_set, None);
        assert_eq!(attestation.closest_set.as_deref(), Some("install"));
        assert!(attestation.pcrs.iter().all(|p| !p.matches));
    }

    #[test]
    fn forged_requests_are_refused() {
        let (tpm, dk, _, disk_key, policy) = setup();
        let id = crate::keys::symmetric_key_id(&disk_key);
        let nonce = [3u8; 32];
        let (_, request) = sim::request(&tpm, &dk, "rm4a", &nonce, &ENFORCED, &[id]).unwrap();
        check_request(&policy, &request).unwrap();

        // not signed by DK
        let other_dk = HybridSigner::generate_secret();
        let (_, forged) = sim::request(&tpm, &other_dk, "rm4a", &nonce, &ENFORCED, &[id]).unwrap();
        assert!(check_request(&policy, &forged).is_err());

        // a quote by another TPM
        let other_tpm = sim::SoftwareTpm::new(b"good boot");
        let (_, forged) = sim::request(&other_tpm, &dk, "rm4a", &nonce, &ENFORCED, &[id]).unwrap();
        assert!(check_request(&policy, &forged).is_err());

        // PCR values other than the quoted ones
        let mut forged = request.clone();
        forged.pcrs.values.insert(0, hex(&[0u8; 32]));
        assert!(check_request(&policy, &forged).is_err());

        // a quote not bound to this one-time key: swap in another key and
        // re-sign with DK (the attacker has DK but not the TPM)
        let decoded = request.decode().unwrap();
        let (_, other_public) = client::ephemeral_key();
        let resigned = client::sign_request(
            &dk,
            "rm4a",
            &decoded.nonce,
            &other_public,
            &decoded.check_in_key,
            &decoded.attest,
            &decoded.quote_signature,
            &decoded.pcrs,
            &decoded.key_ids,
        )
        .unwrap();
        assert!(
            check_request(&policy, &resigned)
                .unwrap_err()
                .to_string()
                .contains("bound")
        );

        // another machine's key
        let (_, forged) =
            sim::request(&tpm, &dk, "rm4a", &nonce, &ENFORCED, &[[7u8; KEY_ID_SIZE]]).unwrap();
        assert!(check_request(&policy, &forged).is_err());

        // not covering an enforced PCR
        let (_, partial) = sim::request(&tpm, &dk, "rm4a", &nonce, &[0, 2, 4], &[id]).unwrap();
        assert!(check_request(&policy, &partial).is_err());
    }

    #[test]
    fn policies_are_checked() {
        let (_, _, _, _, policy) = setup();
        // a set may hold PCRs that aren't enforced (yet)
        let mut more = policy.clone();
        more.pcr_sets[0].values.insert(1, hex(&[1; 32]));
        more.check().unwrap();
        // but must have every enforced one
        let mut missing = policy.clone();
        missing.enforced_pcrs.push(1);
        assert!(missing.check().is_err());
        more.enforced_pcrs.push(1);
        more.check().unwrap();
        // set names are unique
        let mut twice = policy.clone();
        twice.pcr_sets.push(twice.pcr_sets[0].clone());
        assert!(twice.check().unwrap_err().to_string().contains("named"));
    }

    #[test]
    fn hybrid_signatures_need_both_halves() {
        let signer = HybridSigner::from_secret(&[1; 32]).unwrap();
        let public = signer.public_key();
        let sig = signer.sign("ctx", b"message").unwrap();
        hybrid_verify(&public, "ctx", b"message", &sig).unwrap();
        assert!(hybrid_verify(&public, "other", b"message", &sig).is_err());
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(hybrid_verify(&public, "ctx", b"message", &bad).is_err());
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(hybrid_verify(&public, "ctx", b"message", &bad).is_err());
    }
}
