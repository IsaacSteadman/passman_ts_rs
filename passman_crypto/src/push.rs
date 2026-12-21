//! The post-quantum layer of push notifications. A device that wants
//! notifications makes an X-Wing (ML-KEM-768 + X25519) key pair and gives
//! the server its public key; the server encapsulates a key to it once, and
//! encrypts each notification with that key (AES-256-GCM) inside the Web
//! Push encryption (RFC 8291, P-256 only). So a push service, or someone
//! recording its traffic for a future quantum computer, can't read them, and
//! can't forge one without the key. The device only ever needs the AES key
//! after that, which its service worker can use with WebCrypto.

use crate::sharing::{b64_decode_pub, b64_encode};
use aes_gcm::{
    Aes128Gcm, Aes256Gcm, KeyInit as _, Nonce,
    aead::{Aead as _, Payload},
};
use anyhow::{Result, anyhow, ensure};
use hkdf::Hkdf;
use hybrid_array::Array;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x_wing::{Decapsulate as _, Decapsulator as _, KeyExport as _};

pub const PUSH_SECRET_SIZE: usize = 32;
pub const PUSH_PUBLIC_SIZE: usize = x_wing::ENCAPSULATION_KEY_SIZE;
pub const PUSH_CIPHERTEXT_SIZE: usize = x_wing::CIPHERTEXT_SIZE;

fn notification_key(shared: &[u8], subscription_id: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"passman push v1"), shared)
        .expand(subscription_id.as_bytes(), &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

pub fn generate_secret() -> [u8; PUSH_SECRET_SIZE] {
    let mut out = [0u8; PUSH_SECRET_SIZE];
    getrandom_04::fill(&mut out).expect("the system's random number generator failed");
    out
}

pub fn public_key(secret: &[u8]) -> Result<Vec<u8>> {
    let seed: [u8; PUSH_SECRET_SIZE] = secret
        .try_into()
        .map_err(|_| anyhow!("a push key secret is {PUSH_SECRET_SIZE} bytes"))?;
    Ok(x_wing::DecapsulationKey::from(seed)
        .encapsulation_key()
        .to_bytes()
        .to_vec())
}

/// The server's side: a new notification key for the device whose public
/// key is `public`, and the ciphertext to send it.
pub fn encapsulate(public: &[u8], subscription_id: &str) -> Result<(Vec<u8>, [u8; 32])> {
    ensure!(public.len() == PUSH_PUBLIC_SIZE, "not an X-Wing public key");
    let key = x_wing::EncapsulationKey::try_from(public)
        .map_err(|_| anyhow!("not an X-Wing public key"))?;
    let mut randomness = [0u8; x_wing::ENCAPSULATION_RANDOMNESS_SIZE];
    getrandom_04::fill(&mut randomness).expect("the system's random number generator failed");
    let (ct, shared) = key.encapsulate_deterministic(&Array(randomness));
    Ok((ct.to_vec(), notification_key(&shared, subscription_id)))
}

/// The device's side: the notification key from the server's ciphertext.
// Only X-Wing ciphertexts are accepted. Subscription IDs bind the
// derivation to a destination and never select parameters.
pub fn decapsulate(secret: &[u8], ciphertext: &[u8], subscription_id: &str) -> Result<[u8; 32]> {
    let seed: [u8; PUSH_SECRET_SIZE] = secret
        .try_into()
        .map_err(|_| anyhow!("a push key secret is {PUSH_SECRET_SIZE} bytes"))?;
    let ct = x_wing::Ciphertext::try_from(ciphertext)
        .map_err(|_| anyhow!("not an X-Wing ciphertext"))?;
    let shared = x_wing::DecapsulationKey::from(seed).decapsulate(&ct);
    Ok(notification_key(&shared, subscription_id))
}

// ── The notification itself ─────────────────────────────────────────────────

/// What a push message carries, inside the Web Push encryption: the
/// notification, encrypted with the subscription's notification key.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealedNotification {
    pub v: u32,
    /// The subscription, so the device knows which key to use.
    pub id: String,
    /// The AES-256-GCM nonce (base64url).
    pub n: String,
    /// The notification (JSON) encrypted (base64url).
    pub c: String,
}

/// Encrypts a notification with a subscription's key; the subscription id
/// is bound as associated data.
pub fn seal_notification(
    key: &[u8; 32],
    subscription_id: &str,
    plaintext: &[u8],
) -> Result<SealedNotification> {
    let mut nonce = [0u8; 12];
    getrandom_04::fill(&mut nonce).expect("the system's random number generator failed");
    let ct = Aes256Gcm::new(&(*key).into())
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: subscription_id.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok(SealedNotification {
        v: 1,
        id: subscription_id.to_string(),
        n: b64_encode(&nonce),
        c: b64_encode(&ct),
    })
}

/// The device's side of `seal_notification` (the service worker does the
/// same with WebCrypto).
pub fn open_notification(key: &[u8; 32], sealed: &SealedNotification) -> Result<Vec<u8>> {
    ensure!(sealed.v == 1, "unknown notification version");
    let nonce: [u8; 12] = b64_decode_pub(&sealed.n)?
        .try_into()
        .map_err(|_| anyhow!("bad nonce"))?;
    Aes256Gcm::new(&(*key).into())
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &b64_decode_pub(&sealed.c)?,
                aad: sealed.id.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("the notification doesn't decrypt"))
}

// ── Web Push (RFC 8291 encryption, RFC 8292 VAPID) ───────────────────────────

/// A P-256 public key, uncompressed.
pub const P256_PUBLIC_SIZE: usize = 65;
pub const AUTH_SECRET_SIZE: usize = 16;
/// The record size we declare; a message is always one record.
const RECORD_SIZE: u32 = 4096;
/// The most plaintext one message can carry (push services take at least
/// 4096 bytes of body; the header is 86, the tag 16, the delimiter 1).
pub const MAX_PUSH_PLAINTEXT: usize = 4096 - 86 - 16 - 1;

/// A new VAPID (application server) key: the P-256 secret scalar.
pub fn vapid_generate() -> [u8; 32] {
    loop {
        let mut bytes = [0u8; 32];
        getrandom_04::fill(&mut bytes).expect("the system's random number generator failed");
        if p256::SecretKey::from_slice(&bytes).is_ok() {
            return bytes;
        }
    }
}

fn p256_public(secret: &p256::SecretKey) -> [u8; P256_PUBLIC_SIZE] {
    secret
        .public_key()
        .as_affine()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .expect("an uncompressed P-256 point is 65 bytes")
}

/// Whether `bytes` is an uncompressed P-256 public key (a browser's
/// `p256dh`).
pub fn valid_p256_public(bytes: &[u8]) -> bool {
    bytes.len() == P256_PUBLIC_SIZE && p256::PublicKey::from_sec1_bytes(bytes).is_ok()
}

/// The VAPID public key, as browsers take it (`applicationServerKey`).
pub fn vapid_public(secret: &[u8]) -> Result<[u8; P256_PUBLIC_SIZE]> {
    let secret = p256::SecretKey::from_slice(secret).map_err(|_| anyhow!("bad VAPID key"))?;
    Ok(p256_public(&secret))
}

/// The `Authorization` header for a push to `audience` (the push service's
/// origin, e.g. `https://fcm.googleapis.com`): a VAPID JWT (ES256) valid
/// until `expires` (seconds since the epoch, at most a day ahead), naming
/// `subject` (a `mailto:` or `https:` contact) as the sender.
pub fn vapid_authorization(
    secret: &[u8],
    audience: &str,
    subject: &str,
    expires: u64,
) -> Result<String> {
    use signature::Signer as _;
    let key = p256::SecretKey::from_slice(secret).map_err(|_| anyhow!("bad VAPID key"))?;
    let header = b64_encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = b64_encode(
        serde_json::json!({ "aud": audience, "exp": expires, "sub": subject })
            .to_string()
            .as_bytes(),
    );
    let signing_input = format!("{header}.{claims}");
    let signature: p256::ecdsa::Signature =
        p256::ecdsa::SigningKey::from(&key).sign(signing_input.as_bytes());
    Ok(format!(
        "vapid t={signing_input}.{}, k={}",
        b64_encode(&signature.to_bytes()),
        b64_encode(&p256_public(&key))
    ))
}

fn hkdf_expand<const N: usize>(prk: &Hkdf<Sha256>, info: &[&[u8]]) -> [u8; N] {
    let mut out = [0u8; N];
    prk.expand_multi_info(info, &mut out)
        .expect("a valid HKDF-SHA256 output length");
    out
}

/// Encrypts a push message for a subscription (its `p256dh` key and `auth`
/// secret) with the `aes128gcm` content coding (RFC 8291), padded to a
/// multiple of 256 bytes so its length says little.
pub fn encrypt_web_push(ua_public: &[u8], auth_secret: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    getrandom_04::fill(&mut salt).expect("the system's random number generator failed");
    let as_secret = p256::SecretKey::from_slice(&vapid_generate()).expect("a valid scalar");
    // the record (message, delimiter, padding) fills whole 256-byte blocks
    let record = (plaintext.len() + 1).div_ceil(256) * 256;
    let padding = record
        .min(MAX_PUSH_PLAINTEXT + 1)
        .saturating_sub(plaintext.len() + 1);
    encrypt_web_push_with(ua_public, auth_secret, plaintext, &as_secret, salt, padding)
}

fn encrypt_web_push_with(
    ua_public: &[u8],
    auth_secret: &[u8],
    plaintext: &[u8],
    as_secret: &p256::SecretKey,
    salt: [u8; 16],
    padding: usize,
) -> Result<Vec<u8>> {
    ensure!(
        plaintext.len() + padding <= MAX_PUSH_PLAINTEXT,
        "the push message is too long"
    );
    ensure!(
        auth_secret.len() == AUTH_SECRET_SIZE,
        "bad push auth secret"
    );
    let ua = p256::PublicKey::from_sec1_bytes(ua_public)
        .map_err(|_| anyhow!("bad push subscription key"))?;
    let ua_public = ua.as_affine().to_sec1_point(false);
    let as_public = p256_public(as_secret);
    let ecdh = as_secret.diffie_hellman(&ua);
    let prk_key = Hkdf::<Sha256>::new(Some(auth_secret), ecdh.raw_secret_bytes());
    let ikm: [u8; 32] = hkdf_expand(
        &prk_key,
        &[b"WebPush: info\0", ua_public.as_bytes(), &as_public],
    );
    let prk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let cek: [u8; 16] = hkdf_expand(&prk, &[b"Content-Encoding: aes128gcm\0"]);
    let nonce: [u8; 12] = hkdf_expand(&prk, &[b"Content-Encoding: nonce\0"]);

    let mut record = Vec::with_capacity(plaintext.len() + 1 + padding);
    record.extend_from_slice(plaintext);
    record.push(2); // the last record's delimiter, then zeros
    record.resize(plaintext.len() + 1 + padding, 0);
    let ct = Aes128Gcm::new(&cek.into())
        .encrypt(&Nonce::from(nonce), record.as_slice())
        .map_err(|_| anyhow!("encryption failed"))?;

    let mut out = Vec::with_capacity(86 + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    out.push(P256_PUBLIC_SIZE as u8);
    out.extend_from_slice(&as_public);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The receiving side of `encrypt_web_push` (browsers do this; here for
/// tests).
pub fn decrypt_web_push(ua_secret: &[u8], auth_secret: &[u8], body: &[u8]) -> Result<Vec<u8>> {
    ensure!(body.len() > 86, "too short");
    let ua_secret = p256::SecretKey::from_slice(ua_secret).map_err(|_| anyhow!("bad key"))?;
    let salt = &body[..16];
    ensure!(body[20] as usize == P256_PUBLIC_SIZE, "bad key id");
    let as_public = &body[21..86];
    let as_key = p256::PublicKey::from_sec1_bytes(as_public).map_err(|_| anyhow!("bad key"))?;
    let ecdh = ua_secret.diffie_hellman(&as_key);
    let prk_key = Hkdf::<Sha256>::new(Some(auth_secret), ecdh.raw_secret_bytes());
    let ikm: [u8; 32] = hkdf_expand(
        &prk_key,
        &[b"WebPush: info\0", &p256_public(&ua_secret), as_public],
    );
    let prk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let cek: [u8; 16] = hkdf_expand(&prk, &[b"Content-Encoding: aes128gcm\0"]);
    let nonce: [u8; 12] = hkdf_expand(&prk, &[b"Content-Encoding: nonce\0"]);
    let mut record = Aes128Gcm::new(&cek.into())
        .decrypt(&Nonce::from(nonce), &body[86..])
        .map_err(|_| anyhow!("doesn't decrypt"))?;
    while record.last() == Some(&0) {
        record.pop();
    }
    ensure!(record.pop() == Some(2), "bad padding");
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(value: &str) -> Vec<u8> {
        b64_decode_pub(&value.replace([' ', '\n'], "")).unwrap()
    }

    /// The example in RFC 8291 section 5 (intermediate values in its
    /// appendix A).
    #[test]
    fn rfc8291_example() {
        let as_secret =
            p256::SecretKey::from_slice(&b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
                .unwrap();
        let ua_public = b64(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        );
        let body = encrypt_web_push_with(
            &ua_public,
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            b"When I grow up, I want to be a watermelon",
            &as_secret,
            b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap(),
            0,
        )
        .unwrap();
        let expected = b64(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml
             mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT
             pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
        );
        assert_eq!(body, expected);
        let opened = decrypt_web_push(
            &b64("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"),
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            &body,
        )
        .unwrap();
        assert_eq!(opened, b"When I grow up, I want to be a watermelon");
    }

    #[test]
    fn padded_web_push_round_trips() {
        let ua_secret = vapid_generate();
        let ua_public = vapid_public(&ua_secret).unwrap();
        let auth = [7u8; 16];
        let body = encrypt_web_push(&ua_public, &auth, b"hello").unwrap();
        assert_eq!(body.len(), 86 + 256 + 16);
        assert_eq!(
            encrypt_web_push(&ua_public, &auth, &[1; 255])
                .unwrap()
                .len(),
            86 + 256 + 16
        );
        assert_eq!(
            decrypt_web_push(&ua_secret, &auth, &body).unwrap(),
            b"hello"
        );
        let long = vec![b'x'; MAX_PUSH_PLAINTEXT];
        let body = encrypt_web_push(&ua_public, &auth, &long).unwrap();
        assert_eq!(body.len(), 4096);
        assert!(encrypt_web_push(&ua_public, &auth, &[0; MAX_PUSH_PLAINTEXT + 1]).is_err());
    }

    #[test]
    fn vapid_jwt_verifies() {
        use signature::Verifier as _;
        let secret = vapid_generate();
        let header = vapid_authorization(
            &secret,
            "https://push.example.net",
            "mailto:a@example.com",
            99,
        )
        .unwrap();
        let rest = header.strip_prefix("vapid t=").unwrap();
        let (jwt, k) = rest.split_once(", k=").unwrap();
        assert_eq!(b64(k), vapid_public(&secret).unwrap());
        let (signing_input, sig) = jwt.rsplit_once('.').unwrap();
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&b64(k)).unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&b64(sig)).unwrap();
        key.verify(signing_input.as_bytes(), &sig).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&b64(signing_input.split_once('.').unwrap().1)).unwrap();
        assert_eq!(claims["aud"], "https://push.example.net");
        assert_eq!(claims["exp"], 99);
    }

    #[test]
    fn sealed_notifications_open_only_with_their_key_and_id() {
        let key = [3u8; 32];
        let sealed = seal_notification(&key, "sub", b"{}").unwrap();
        assert_eq!(open_notification(&key, &sealed).unwrap(), b"{}");
        assert!(open_notification(&[4u8; 32], &sealed).is_err());
        let moved = SealedNotification {
            id: "other".into(),
            ..sealed
        };
        assert!(open_notification(&key, &moved).is_err());
    }

    #[test]
    fn both_sides_agree() {
        let secret = generate_secret();
        let public = public_key(&secret).unwrap();
        let (ct, key) = encapsulate(&public, "sub-1").unwrap();
        assert_eq!(decapsulate(&secret, &ct, "sub-1").unwrap(), key);
        assert_ne!(decapsulate(&secret, &ct, "sub-2").unwrap(), key);
        assert_ne!(decapsulate(&generate_secret(), &ct, "sub-1").unwrap(), key);
    }
}
