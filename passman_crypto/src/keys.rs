//! Keys kept in the vault: symmetric keys (a disk key, say) and key pairs
//! (Secure Boot signing keys, say), used by the browser through the wasm
//! exports in `lib.rs`.
//!
//! A key pair is kept as PKCS#8 (its private key) and SubjectPublicKeyInfo
//! (its public key), both DER, optionally with an X.509 certificate. Classical
//! algorithms are offered for what still needs them (UEFI Secure Boot takes
//! RSA), and post-quantum ones (ML-DSA, SLH-DSA) for everything else.

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use der::{Decode as _, Encode as _, asn1::ObjectIdentifier};
use hmac::{KeyInit as _, Mac as _};
use pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, PrivateKeyInfoRef};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use signature::{Keypair as _, SignatureEncoding as _, Signer as _};
use spki::{EncodePublicKey as _, SubjectPublicKeyInfoRef};
use std::time::Duration;
use x509_cert::{
    Certificate,
    builder::{Builder as _, CertificateBuilder, profile::BuilderProfile},
    certificate::TbsCertificate,
    ext::{
        Extension, ToExtension as _,
        pkix::{
            AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
        },
    },
    name::Name,
    serial_number::SerialNumber,
    time::Validity,
};

// ── Symmetric keys ───────────────────────────────────────────────────────────

/// The size of a [`symmetric_key_id`].
pub const KEY_ID_SIZE: usize = 16;

/// Names a symmetric key without revealing it: the first 16 bytes of
/// HMAC-SHA3-256(key, "rm4a key-id v1"). It's what the RM4A disk header
/// stores to say which key unlocks it (see docs/boot-release.md).
pub fn symmetric_key_id(key: &[u8]) -> [u8; KEY_ID_SIZE] {
    let mut mac = hmac::SimpleHmac::<sha3::Sha3_256>::new_from_slice(key)
        .expect("HMAC takes keys of any length");
    mac.update(b"rm4a key-id v1");
    let tag = mac.finalize().into_bytes();
    tag[..KEY_ID_SIZE].try_into().expect("16 of 32 bytes")
}

// ── Key pairs ────────────────────────────────────────────────────────────────

/// The kinds of key pair the vault can make, import and sign with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    EcdsaP384,
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_128s,
    SlhDsaSha2_256s,
}

const ALGORITHMS: &[(Algorithm, &str)] = &[
    (Algorithm::Rsa2048, "rsa-2048"),
    (Algorithm::Rsa3072, "rsa-3072"),
    (Algorithm::Rsa4096, "rsa-4096"),
    (Algorithm::EcdsaP256, "ecdsa-p256"),
    (Algorithm::EcdsaP384, "ecdsa-p384"),
    (Algorithm::Ed25519, "ed25519"),
    (Algorithm::MlDsa44, "ml-dsa-44"),
    (Algorithm::MlDsa65, "ml-dsa-65"),
    (Algorithm::MlDsa87, "ml-dsa-87"),
    (Algorithm::SlhDsaSha2_128s, "slh-dsa-sha2-128s"),
    (Algorithm::SlhDsaSha2_256s, "slh-dsa-sha2-256s"),
];

impl Algorithm {
    pub fn name(self) -> &'static str {
        ALGORITHMS
            .iter()
            .find(|(a, _)| *a == self)
            .map(|(_, n)| *n)
            .expect("every algorithm is named")
    }

    pub fn from_name(name: &str) -> Result<Self> {
        ALGORITHMS
            .iter()
            .find(|(_, n)| *n == name)
            .map(|(a, _)| *a)
            .ok_or_else(|| anyhow!("unknown key algorithm {name:?}"))
    }

    /// Whether it resists a quantum computer.
    pub fn post_quantum(self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsaSha2_128s
                | Self::SlhDsaSha2_256s
        )
    }
}

type RsaSigner = rsa::pkcs1v15::SigningKey<Sha256>;

/// A private key of one of the [`Algorithm`]s.
enum PrivateKey {
    Rsa(Box<rsa::PrivateKey>),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
    MlDsa44(Box<ml_dsa::SigningKey<ml_dsa::MlDsa44>>),
    MlDsa65(Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<ml_dsa::MlDsa87>>),
    SlhDsa128s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_128s>>),
    SlhDsa256s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>),
}

/// The system's random numbers (`crypto.getRandomValues` in the browser).
fn rng() -> rand_core::UnwrapErr<getrandom_04::SysRng> {
    rand_core::UnwrapErr(getrandom_04::SysRng)
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom_04::fill(&mut out).expect("the system's random number generator failed");
    out
}

const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
const OID_SLH_DSA_SHA2_128S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.20");
const OID_SLH_DSA_SHA2_256S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.24");
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");

// Validate actual modulus bits on every import and verification path.
// No length, hash or padding parameters are negotiated with the file.
pub(crate) fn rsa_bits(key: &impl rsa::traits::PublicKeyParts) -> Result<u32> {
    let bits = key.n().bit_width();
    ensure!(
        matches!(bits, 2048 | 3072 | 4096),
        "Unsupported RSA size ({bits} bits)"
    );
    Ok(bits)
}

impl PrivateKey {
    fn generate(algorithm: Algorithm) -> Result<Self> {
        let rsa = |bits| -> Result<Self> {
            Ok(Self::Rsa(Box::new(
                rsa::PrivateKey::new(&mut rng(), bits).context("RSA key generation failed")?,
            )))
        };
        Ok(match algorithm {
            Algorithm::Rsa2048 => rsa(2048)?,
            Algorithm::Rsa3072 => rsa(3072)?,
            Algorithm::Rsa4096 => rsa(4096)?,
            Algorithm::EcdsaP256 => Self::P256(
                p256::ecdsa::SigningKey::from_slice(&random::<32>())
                    .map_err(|_| anyhow!("P-256 key generation failed"))?,
            ),
            Algorithm::EcdsaP384 => Self::P384(
                p384::ecdsa::SigningKey::from_slice(&random::<48>())
                    .map_err(|_| anyhow!("P-384 key generation failed"))?,
            ),
            Algorithm::Ed25519 => Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(&random())),
            Algorithm::MlDsa44 => Self::MlDsa44(Box::new(ml_dsa::SigningKey::from_seed(
                &hybrid_array::Array(random()),
            ))),
            Algorithm::MlDsa65 => Self::MlDsa65(Box::new(ml_dsa::SigningKey::from_seed(
                &hybrid_array::Array(random()),
            ))),
            Algorithm::MlDsa87 => Self::MlDsa87(Box::new(ml_dsa::SigningKey::from_seed(
                &hybrid_array::Array(random()),
            ))),
            Algorithm::SlhDsaSha2_128s => {
                Self::SlhDsa128s(Box::new(slh_dsa::SigningKey::new(&mut rng())))
            }
            Algorithm::SlhDsaSha2_256s => {
                Self::SlhDsa256s(Box::new(slh_dsa::SigningKey::new(&mut rng())))
            }
        })
    }

    fn algorithm(&self) -> Result<Algorithm> {
        Ok(match self {
            Self::Rsa(key) => match rsa_bits(key.as_ref())? {
                2048 => Algorithm::Rsa2048,
                3072 => Algorithm::Rsa3072,
                4096 => Algorithm::Rsa4096,
                bits => bail!("RSA keys of {bits} bits aren't supported (2048, 3072 or 4096)"),
            },
            Self::P256(_) => Algorithm::EcdsaP256,
            Self::P384(_) => Algorithm::EcdsaP384,
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::MlDsa44(_) => Algorithm::MlDsa44,
            Self::MlDsa65(_) => Algorithm::MlDsa65,
            Self::MlDsa87(_) => Algorithm::MlDsa87,
            Self::SlhDsa128s(_) => Algorithm::SlhDsaSha2_128s,
            Self::SlhDsa256s(_) => Algorithm::SlhDsaSha2_256s,
        })
    }

    /// Reads a PKCS#8 private key (DER).
    fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let info = PrivateKeyInfoRef::try_from(der).context("not a PKCS#8 private key")?;
        let oid = info.algorithm.oid;
        let bad = |what: &str| anyhow!("damaged {what} private key");
        Ok(if oid == OID_RSA {
            let key = rsa::PrivateKey::from_pkcs8_der(der).map_err(|_| bad("RSA"))?;
            rsa_bits(&key)?;
            Self::Rsa(Box::new(key))
        } else if oid == OID_EC {
            let curve = info
                .algorithm
                .parameters_oid()
                .map_err(|_| anyhow!("the EC key doesn't name its curve"))?;
            if curve == OID_P256 {
                Self::P256(p256::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|_| bad("P-256"))?)
            } else if curve == OID_P384 {
                Self::P384(p384::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|_| bad("P-384"))?)
            } else {
                bail!("only P-256 and P-384 EC keys are supported (not {curve})")
            }
        } else if oid == OID_ED25519 {
            Self::Ed25519(
                ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(|_| bad("Ed25519"))?,
            )
        } else if oid == OID_ML_DSA_44 {
            Self::MlDsa44(Box::new(
                ml_dsa::SigningKey::try_from(info).map_err(|_| bad("ML-DSA-44"))?,
            ))
        } else if oid == OID_ML_DSA_65 {
            Self::MlDsa65(Box::new(
                ml_dsa::SigningKey::try_from(info).map_err(|_| bad("ML-DSA-65"))?,
            ))
        } else if oid == OID_ML_DSA_87 {
            Self::MlDsa87(Box::new(
                ml_dsa::SigningKey::try_from(info).map_err(|_| bad("ML-DSA-87"))?,
            ))
        } else if oid == OID_SLH_DSA_SHA2_128S {
            Self::SlhDsa128s(Box::new(
                slh_dsa::SigningKey::try_from(info).map_err(|_| bad("SLH-DSA"))?,
            ))
        } else if oid == OID_SLH_DSA_SHA2_256S {
            Self::SlhDsa256s(Box::new(
                slh_dsa::SigningKey::try_from(info).map_err(|_| bad("SLH-DSA"))?,
            ))
        } else {
            bail!("keys of type {oid} aren't supported")
        })
    }

    fn to_pkcs8(&self) -> Result<Vec<u8>> {
        let doc = match self {
            Self::Rsa(key) => key.to_pkcs8_der(),
            Self::P256(key) => key.to_pkcs8_der(),
            Self::P384(key) => key.to_pkcs8_der(),
            Self::Ed25519(key) => key.to_pkcs8_der(),
            Self::MlDsa44(key) => key.to_pkcs8_der(),
            Self::MlDsa65(key) => key.to_pkcs8_der(),
            Self::MlDsa87(key) => key.to_pkcs8_der(),
            Self::SlhDsa128s(key) => key.to_pkcs8_der(),
            Self::SlhDsa256s(key) => key.to_pkcs8_der(),
        }
        .map_err(|e| anyhow!("encoding the private key failed: {e}"))?;
        Ok(doc.as_bytes().to_vec())
    }

    fn public_key_spki(&self) -> Result<Vec<u8>> {
        let doc = match self {
            Self::Rsa(key) => key.to_public_key().to_public_key_der(),
            Self::P256(key) => key.verifying_key().to_public_key_der(),
            Self::P384(key) => key.verifying_key().to_public_key_der(),
            Self::Ed25519(key) => key.verifying_key().to_public_key_der(),
            Self::MlDsa44(key) => key.verifying_key().to_public_key_der(),
            Self::MlDsa65(key) => key.verifying_key().to_public_key_der(),
            Self::MlDsa87(key) => key.verifying_key().to_public_key_der(),
            Self::SlhDsa128s(key) => key.verifying_key().to_public_key_der(),
            Self::SlhDsa256s(key) => key.verifying_key().to_public_key_der(),
        }
        .map_err(|e| anyhow!("encoding the public key failed: {e}"))?;
        Ok(doc.as_bytes().to_vec())
    }

    /// Signs `data` the usual way for the algorithm: RSA PKCS#1 v1.5 with
    /// SHA-256, ECDSA with SHA-256 (P-256) or SHA-384 (P-384) as DER,
    /// Ed25519, ML-DSA and SLH-DSA as themselves (pure, no context).
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let failed = |e: signature::Error| anyhow!("signing failed: {e}");
        Ok(match self {
            Self::Rsa(key) => RsaSigner::new((**key).clone())
                .try_sign(data)
                .map_err(failed)?
                .to_vec(),
            Self::P256(key) => {
                let sig: p256::ecdsa::Signature = key.try_sign(data).map_err(failed)?;
                sig.to_der().as_bytes().to_vec()
            }
            Self::P384(key) => {
                let sig: p384::ecdsa::Signature = key.try_sign(data).map_err(failed)?;
                sig.to_der().as_bytes().to_vec()
            }
            Self::Ed25519(key) => key.try_sign(data).map_err(failed)?.to_vec(),
            Self::MlDsa44(key) => key.try_sign(data).map_err(failed)?.encode().to_vec(),
            Self::MlDsa65(key) => key.try_sign(data).map_err(failed)?.encode().to_vec(),
            Self::MlDsa87(key) => key.try_sign(data).map_err(failed)?.encode().to_vec(),
            Self::SlhDsa128s(key) => key.try_sign(data).map_err(failed)?.to_vec(),
            Self::SlhDsa256s(key) => key.try_sign(data).map_err(failed)?.to_vec(),
        })
    }

    /// A self-signed CA certificate for this key, as Secure Boot's PK, KEK
    /// and db keys have.
    /// `now` is the time since the Unix epoch (the caller's clock:
    /// WebAssembly has none of its own).
    fn self_signed_certificate(
        &self,
        common_name: &str,
        days: u32,
        now: Duration,
    ) -> Result<Vec<u8>> {
        ensure!(
            !common_name.is_empty() && common_name.len() <= 64,
            "the certificate's name must be 1 to 64 characters"
        );
        ensure!(
            (1..=36500).contains(&days),
            "the validity must be 1 to 36500 days"
        );
        // RFC 4514 syntax: escape what's special in it
        let mut escaped = String::with_capacity(common_name.len());
        for (i, ch) in common_name.chars().enumerate() {
            let special = matches!(ch, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=')
                || (i == 0 && (ch == '#' || ch == ' '))
                || (i == common_name.chars().count() - 1 && ch == ' ');
            ensure!(
                !ch.is_control(),
                "the certificate's name can't contain control characters"
            );
            if special {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        let subject: Name = format!("CN={escaped}")
            .parse()
            .map_err(|e| anyhow!("bad certificate name: {e}"))?;
        // a positive 64-bit serial number
        let mut serial = random::<8>();
        serial[0] &= 0x7f;
        serial[0] |= 0x01;
        let serial = SerialNumber::new(&serial).map_err(|e| anyhow!("{e}"))?;
        let validity = Validity::new(
            x509_time(now)?,
            x509_time(now + Duration::from_secs(u64::from(days) * 86_400))?,
        );
        let spki = spki::SubjectPublicKeyInfoOwned::from_der(&self.public_key_spki()?)
            .map_err(|e| anyhow!("{e}"))?;
        let profile = SelfSignedCa { subject };
        let builder =
            CertificateBuilder::new(profile, serial, validity, spki).map_err(|e| anyhow!("{e}"))?;
        let failed = |e: x509_cert::builder::Error| anyhow!("making the certificate failed: {e}");
        let certificate = match self {
            Self::Rsa(key) => builder
                .build::<_, rsa::pkcs1v15::Signature>(&RsaSigner::new((**key).clone()))
                .map_err(failed)?,
            Self::P256(key) => builder
                .build::<_, p256::ecdsa::DerSignature>(key)
                .map_err(failed)?,
            Self::P384(key) => builder
                .build::<_, p384::ecdsa::DerSignature>(key)
                .map_err(failed)?,
            Self::Ed25519(key) => builder
                .build::<_, ed25519_dalek::Signature>(key)
                .map_err(failed)?,
            Self::MlDsa44(key) => builder
                .build::<_, ml_dsa::Signature<_>>(&**key)
                .map_err(failed)?,
            Self::MlDsa65(key) => builder
                .build::<_, ml_dsa::Signature<_>>(&**key)
                .map_err(failed)?,
            Self::MlDsa87(key) => builder
                .build::<_, ml_dsa::Signature<_>>(&**key)
                .map_err(failed)?,
            Self::SlhDsa128s(key) => builder
                .build::<_, slh_dsa::Signature<_>>(&**key)
                .map_err(failed)?,
            Self::SlhDsa256s(key) => builder
                .build::<_, slh_dsa::Signature<_>>(&**key)
                .map_err(failed)?,
        };
        certificate.to_der().map_err(|e| anyhow!("{e}"))
    }
}

/// A self-signed CA certificate, as `sbctl create-keys` and `openssl req
/// -x509` make for Secure Boot: basic constraints CA, key usage for signing
/// and certifying, and key identifiers.
struct SelfSignedCa {
    subject: Name,
}

impl BuilderProfile for SelfSignedCa {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut extensions = Vec::new();
        let ski = SubjectKeyIdentifier::try_from(spk)?;
        extensions.push(
            AuthorityKeyIdentifier {
                key_identifier: Some(ski.0.clone()),
                ..Default::default()
            }
            .to_extension(tbs.subject(), &extensions)?,
        );
        extensions.push(
            BasicConstraints {
                ca: true,
                path_len_constraint: None,
            }
            .to_extension(tbs.subject(), &extensions)?,
        );
        extensions.push(
            KeyUsage(KeyUsages::DigitalSignature | KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                .to_extension(tbs.subject(), &extensions)?,
        );
        extensions.push(ski.to_extension(tbs.subject(), &extensions)?);
        Ok(extensions)
    }
}

/// A key pair as the vault keeps it.
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct KeyPairInfo {
    pub algorithm: &'static str,
    /// PKCS#8, DER.
    #[serde(serialize_with = "b64")]
    pub private_key: Vec<u8>,
    /// SubjectPublicKeyInfo, DER.
    #[serde(serialize_with = "b64")]
    pub public_key: Vec<u8>,
    /// SHA-256 of the public key (hex), as `openssl pkey -pubout -outform
    /// DER | sha256sum` shows it.
    pub fingerprint: String,
    pub post_quantum: bool,
}

fn b64<S: serde::Serializer>(bytes: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&crate::sharing::b64_encode(bytes))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn info(key: &PrivateKey) -> Result<KeyPairInfo> {
    let algorithm = key.algorithm()?;
    let public_key = key.public_key_spki()?;
    Ok(KeyPairInfo {
        algorithm: algorithm.name(),
        private_key: key.to_pkcs8()?,
        fingerprint: hex(&Sha256::digest(&public_key)),
        public_key,
        post_quantum: algorithm.post_quantum(),
    })
}

/// Makes a new key pair.
pub fn generate_key_pair(algorithm: &str) -> Result<KeyPairInfo> {
    info(&PrivateKey::generate(Algorithm::from_name(algorithm)?)?)
}

/// Reads a private key as OpenSSL and others write it: PEM ("PRIVATE KEY",
/// "RSA PRIVATE KEY" or "EC PRIVATE KEY") or PKCS#8 DER. Encrypted keys
/// must be decrypted first (`openssl pkey -in key.pem`).
pub fn import_private_key(data: &[u8]) -> Result<KeyPairInfo> {
    let key = match std::str::from_utf8(data).ok().map(str::trim) {
        Some(text) if text.starts_with("-----BEGIN") => {
            let (label, der) = pem_decode(text)?;
            match label.as_str() {
                "PRIVATE KEY" => PrivateKey::from_pkcs8(&der)?,
                "RSA PRIVATE KEY" => {
                    use pkcs1::DecodeRsaPrivateKey as _;
                    let key = rsa::PrivateKey::from_pkcs1_der(&der)
                        .map_err(|_| anyhow!("damaged RSA private key"))?;
                    PrivateKey::from_pkcs8(key.to_pkcs8_der()?.as_bytes())?
                }
                "EC PRIVATE KEY" => {
                    if let Ok(key) = p256::SecretKey::from_sec1_der(&der) {
                        PrivateKey::P256(key.into())
                    } else if let Ok(key) = p384::SecretKey::from_sec1_der(&der) {
                        PrivateKey::P384(key.into())
                    } else {
                        bail!("only P-256 and P-384 EC keys are supported")
                    }
                }
                "ENCRYPTED PRIVATE KEY" => bail!(
                    "the key is encrypted: decrypt it first (openssl pkey -in key.pem -out plain.pem)"
                ),
                other => bail!("a {other:?} PEM block isn't a private key"),
            }
        }
        _ => PrivateKey::from_pkcs8(data)?,
    };
    info(&key)
}

/// Splits a PEM block into its label and contents.
fn pem_decode(text: &str) -> Result<(String, Vec<u8>)> {
    // only the first block (a key file may carry a certificate after it)
    let begin = text.find("-----BEGIN ").context("not PEM")?;
    let rest = &text[begin + "-----BEGIN ".len()..];
    let label_end = rest.find("-----").context("not PEM")?;
    let label = rest[..label_end].to_string();
    let end_marker = format!("-----END {label}-----");
    let end = rest
        .find(&end_marker)
        .context("the PEM block isn't closed")?;
    let body: String = rest[label_end + 5..end]
        .lines()
        .map(str::trim)
        // RFC 1421 headers (Proc-Type: …), as old encrypted keys have
        .filter(|line| !line.contains(':'))
        .collect();
    if rest[label_end + 5..end].contains("Proc-Type:") {
        bail!("the key is encrypted: decrypt it first (openssl pkey -in key.pem -out plain.pem)");
    }
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .context("the PEM block isn't base64")?;
    Ok((label, der))
}

/// What the vault shows of a certificate.
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    #[serde(serialize_with = "b64")]
    pub der: Vec<u8>,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    /// SHA-256 of the certificate (hex), as `openssl x509 -fingerprint
    /// -sha256` shows it (without colons).
    pub fingerprint: String,
    /// SubjectPublicKeyInfo, DER.
    #[serde(serialize_with = "b64")]
    pub public_key: Vec<u8>,
}

/// Reads an X.509 certificate, PEM or DER.
pub fn certificate_info(data: &[u8]) -> Result<CertificateInfo> {
    let der = match std::str::from_utf8(data).ok().map(str::trim) {
        Some(text) if text.starts_with("-----BEGIN") => {
            let (label, der) = pem_decode(text)?;
            ensure!(
                label == "CERTIFICATE",
                "a {label:?} PEM block isn't a certificate"
            );
            der
        }
        _ => data.to_vec(),
    };
    let cert = Certificate::from_der(&der).context("not an X.509 certificate")?;
    let tbs = cert.tbs_certificate();
    Ok(CertificateInfo {
        subject: tbs.subject().to_string(),
        issuer: tbs.issuer().to_string(),
        serial: hex(tbs.serial_number().as_bytes()),
        not_before: tbs.validity().not_before.to_string(),
        not_after: tbs.validity().not_after.to_string(),
        fingerprint: hex(&Sha256::digest(&der)),
        public_key: tbs.subject_public_key_info().to_der()?,
        der,
    })
}

/// A time in a certificate: UTCTime until 2049, GeneralizedTime from 2050
/// (RFC 5280 section 4.1.2.5).
fn x509_time(since_epoch: Duration) -> Result<x509_cert::time::Time> {
    use der::asn1::{GeneralizedTime, UtcTime};
    use x509_cert::time::Time;
    const YEAR_2050: u64 = 2_524_608_000;
    // whole seconds, as certificates have them
    let since_epoch = Duration::from_secs(since_epoch.as_secs());
    Ok(if since_epoch.as_secs() < YEAR_2050 {
        Time::UtcTime(UtcTime::from_unix_duration(since_epoch).map_err(|e| anyhow!("{e}"))?)
    } else {
        Time::GeneralTime(
            GeneralizedTime::from_unix_duration(since_epoch).map_err(|e| anyhow!("{e}"))?,
        )
    })
}

/// A self-signed certificate (DER) for the key pair `pkcs8`, valid from
/// `now` (since the Unix epoch) for `days`.
pub fn self_signed_certificate(
    pkcs8: &[u8],
    common_name: &str,
    days: u32,
    now: Duration,
) -> Result<Vec<u8>> {
    PrivateKey::from_pkcs8(pkcs8)?.self_signed_certificate(common_name, days, now)
}

/// Signs `data` with the key pair `pkcs8` (see [`PrivateKey::sign`]).
pub fn sign(pkcs8: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    PrivateKey::from_pkcs8(pkcs8)?.sign(data)
}

// ── CMS (PKCS#7) ─────────────────────────────────────────────────────────────

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes: Vec<u8> = len
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend(bytes);
    out
}

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    out.extend(der_len(len));
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn oid(oid: &ObjectIdentifier) -> Vec<u8> {
    oid.to_der().expect("OIDs encode")
}

/// Signs `content` as a detached CMS SignedData (DER) with the key pair
/// `pkcs8` and its `certificate`, without signed attributes: what `openssl
/// smime -sign -binary -noattr -outform DER` makes, and what efitools'
/// `sign-efi-sig-list -i` takes to finish an authenticated UEFI variable
/// update. RSA and ECDSA keys only.
pub fn sign_cms(pkcs8: &[u8], certificate: &[u8], content: &[u8]) -> Result<Vec<u8>> {
    let key = PrivateKey::from_pkcs8(pkcs8)?;
    let cert_der = certificate_info(certificate)?.der;
    let cert = Certificate::from_der(&cert_der)?;
    ensure!(
        cert.tbs_certificate().subject_public_key_info().to_der()? == key.public_key_spki()?,
        "the certificate is for another key"
    );
    let null = [0x05, 0x00];
    let (digest_oid, signature_alg) = match key {
        // rsaEncryption with NULL parameters, as OpenSSL writes it
        PrivateKey::Rsa(_) => (OID_SHA256, tlv(0x30, &[&oid(&OID_RSA), &null])),
        PrivateKey::P256(_) => (OID_SHA256, tlv(0x30, &[&oid(&OID_ECDSA_SHA256)])),
        PrivateKey::P384(_) => (OID_SHA384, tlv(0x30, &[&oid(&OID_ECDSA_SHA384)])),
        _ => bail!("CMS signatures are only made with RSA and ECDSA keys"),
    };
    // without signed attributes the signature is over the content itself
    let signature = key.sign(content)?;
    let digest_alg = tlv(0x30, &[&oid(&digest_oid)]);
    let tbs = cert.tbs_certificate();
    let issuer_and_serial = tlv(
        0x30,
        &[&tbs.issuer().to_der()?, &tbs.serial_number().to_der()?],
    );
    let version = [0x02, 0x01, 0x01];
    let signer_info = tlv(
        0x30,
        &[
            &version,
            &issuer_and_serial,
            &digest_alg,
            &signature_alg,
            &tlv(0x04, &[&signature]),
        ],
    );
    let signed_data = tlv(
        0x30,
        &[
            &version,
            &tlv(0x31, &[&digest_alg]),
            // detached: the content type only
            &tlv(0x30, &[&oid(&OID_DATA)]),
            &tlv(0xa0, &[&cert_der]),
            &tlv(0x31, &[&signer_info]),
        ],
    );
    Ok(tlv(
        0x30,
        &[&oid(&OID_SIGNED_DATA), &tlv(0xa0, &[&signed_data])],
    ))
}

/// Checks a signature made by [`sign`] with the public key `spki` (DER).
pub fn verify(spki_der: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
    use signature::Verifier as _;
    let spki = SubjectPublicKeyInfoRef::try_from(spki_der).context("not a public key")?;
    let oid = spki.algorithm.oid;
    let bad = || anyhow!("the signature doesn't match");
    if oid == OID_RSA {
        use spki::DecodePublicKey as _;
        let key = rsa::PublicKey::from_public_key_der(spki_der)?;
        rsa_bits(&key)?;
        let sig = rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| bad())?;
        rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key)
            .verify(data, &sig)
            .map_err(|_| bad())
    } else if oid == OID_EC {
        use spki::DecodePublicKey as _;
        if let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der) {
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| bad())?;
            key.verify(data, &sig).map_err(|_| bad())
        } else {
            let key = p384::ecdsa::VerifyingKey::from_public_key_der(spki_der)?;
            let sig = p384::ecdsa::Signature::from_der(signature).map_err(|_| bad())?;
            key.verify(data, &sig).map_err(|_| bad())
        }
    } else if oid == OID_ED25519 {
        use spki::DecodePublicKey as _;
        let key = ed25519_dalek::VerifyingKey::from_public_key_der(spki_der)?;
        let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|_| bad())?;
        key.verify(data, &sig).map_err(|_| bad())
    } else if oid == OID_ML_DSA_65 {
        let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::try_from(spki)?;
        let sig = ml_dsa::Signature::try_from(signature).map_err(|_| bad())?;
        key.verify(data, &sig).map_err(|_| bad())
    } else if oid == OID_ML_DSA_44 {
        let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::try_from(spki)?;
        let sig = ml_dsa::Signature::try_from(signature).map_err(|_| bad())?;
        key.verify(data, &sig).map_err(|_| bad())
    } else if oid == OID_ML_DSA_87 {
        let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::try_from(spki)?;
        let sig = ml_dsa::Signature::try_from(signature).map_err(|_| bad())?;
        key.verify(data, &sig).map_err(|_| bad())
    } else if oid == OID_SLH_DSA_SHA2_128S {
        let key = slh_dsa::VerifyingKey::<slh_dsa::Sha2_128s>::try_from(spki)?;
        let sig = slh_dsa::Signature::try_from(signature).map_err(|_| bad())?;
        key.verify(data, &sig).map_err(|_| bad())
    } else if oid == OID_SLH_DSA_SHA2_256S {
        let key = slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(spki)?;
        let sig = slh_dsa::Signature::try_from(signature).map_err(|_| bad())?;
        key.verify(data, &sig).map_err(|_| bad())
    } else {
        bail!("keys of type {oid} aren't supported")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Duration {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
    }

    #[test]
    fn key_id_is_hmac_sha3() {
        // HMAC-SHA3-256 with a 64-byte key of zeros, checked with Python's
        // hmac.new(bytes(64), b"rm4a key-id v1", "sha3_256")
        let id = symmetric_key_id(&[0u8; 64]);
        assert_eq!(id.len(), 16);
        assert_ne!(id, symmetric_key_id(&[1u8; 64]));
    }

    #[test]
    fn every_fast_algorithm_round_trips() {
        for name in [
            "ecdsa-p256",
            "ecdsa-p384",
            "ed25519",
            "ml-dsa-44",
            "ml-dsa-65",
            "ml-dsa-87",
            "slh-dsa-sha2-128s",
        ] {
            let pair = generate_key_pair(name).unwrap();
            assert_eq!(pair.algorithm, name);
            let again = import_private_key(&pair.private_key).unwrap();
            assert_eq!(again.public_key, pair.public_key, "{name}");
            let sig = sign(&pair.private_key, b"hello").unwrap();
            verify(&pair.public_key, b"hello", &sig).unwrap();
            assert!(verify(&pair.public_key, b"hellp", &sig).is_err(), "{name}");
            let cert = self_signed_certificate(&pair.private_key, "Test PK", 365, now()).unwrap();
            let info = certificate_info(&cert).unwrap();
            assert_eq!(info.subject, "CN=Test PK");
            assert_eq!(info.public_key, pair.public_key);
        }
    }

    #[test]
    fn rsa_secure_boot_key() {
        let pair = generate_key_pair("rsa-2048").unwrap();
        assert!(!pair.post_quantum);
        let cert = self_signed_certificate(&pair.private_key, "RM4A test db", 3650, now()).unwrap();
        let sig = sign(&pair.private_key, b"data").unwrap();
        assert_eq!(sig.len(), 256);
        verify(&pair.public_key, b"data", &sig).unwrap();
        let cms = sign_cms(&pair.private_key, &cert, b"signable bundle").unwrap();
        // a SignedData whose signer is the certificate's issuer and serial
        assert_eq!(&cms[..2], &[0x30, 0x82]);
        let info = certificate_info(&cert).unwrap();
        assert!(cms.windows(cert.len()).any(|w| w == cert.as_slice()));
        let bundle_sig = sign(&pair.private_key, b"signable bundle").unwrap();
        assert!(cms.windows(sig.len()).any(|w| w == bundle_sig.as_slice()));
        // lets OpenSSL check them too: `openssl cms -verify -binary -inform
        // DER -in cms.der -content content.bin -CAfile cert.pem -purpose any`
        if let Ok(dir) = std::env::var("PASSMAN_KEYS_TEST_OUT") {
            let dir = std::path::Path::new(&dir);
            std::fs::write(dir.join("cms.der"), &cms).unwrap();
            std::fs::write(dir.join("content.bin"), b"signable bundle").unwrap();
            std::fs::write(dir.join("cert.der"), &cert).unwrap();
            std::fs::write(dir.join("key.der"), &pair.private_key).unwrap();
            for name in ["ml-dsa-65", "slh-dsa-sha2-128s", "ed25519", "ecdsa-p384"] {
                let pair = generate_key_pair(name).unwrap();
                let cert = self_signed_certificate(&pair.private_key, name, 30, now()).unwrap();
                std::fs::write(dir.join(format!("{name}.cert.der")), &cert).unwrap();
                std::fs::write(dir.join(format!("{name}.key.der")), &pair.private_key).unwrap();
                std::fs::write(
                    dir.join(format!("{name}.sig")),
                    sign(&pair.private_key, b"data").unwrap(),
                )
                .unwrap();
            }
        }
        assert_eq!(info.issuer, "CN=RM4A test db");
        // another key's certificate is refused
        let other = generate_key_pair("ecdsa-p256").unwrap();
        assert!(sign_cms(&other.private_key, &cert, b"x").is_err());
    }

    #[test]
    fn imports_openssl_pem() {
        // `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`
        // then `openssl ec -traditional` (SEC1)
        let pair = generate_key_pair("ecdsa-p256").unwrap();
        use base64::Engine as _;
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&pair.private_key)
        );
        let again = import_private_key(pem.as_bytes()).unwrap();
        assert_eq!(again.public_key, pair.public_key);
        let sec1 = p256::ecdsa::SigningKey::from_pkcs8_der(&pair.private_key).unwrap();
        let sec1 = p256::SecretKey::from(sec1).to_sec1_der().unwrap();
        let pem = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&*sec1)
        );
        assert_eq!(
            import_private_key(pem.as_bytes()).unwrap().public_key,
            pair.public_key
        );
        assert!(
            import_private_key(
                b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----"
            )
            .unwrap_err()
            .to_string()
            .contains("encrypted")
        );
    }
}
