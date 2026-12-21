//! Deployment archives. The public envelope contains no account names,
//! environment, release or timestamps. The caller pins the signer from a
//! previously verified personal recovery copy.
use crate::sharing::{self, SIGNATURE_SIZE, WRAPPED_KEY_SIZE};
use anyhow::{Context, Result, ensure};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{
        OsRng,
        rand_core::RngCore,
        stream::{DecryptorBE32, EncryptorBE32},
    },
};
use sha2::{Digest, Sha512};
use std::io::{Read, Write};

const MAGIC: &[u8] = b"Passman deployment v1\0";
const SIGN: &str = "deployment archive SHA512 v1";
const CHUNK: usize = 1024 * 1024;
const PREFIX: usize = 19;

// STREAM authenticates the position and final flag. A short read from a
// pipe is not the end of a chunk. Only EOF ends the stream.
fn fill(input: &mut impl Read, mut buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while !buf.is_empty() {
        let size = input.read(buf)?;
        if size == 0 {
            break;
        }
        n += size;
        buf = &mut buf[size..];
    }
    Ok(n)
}

pub fn seal(
    mut input: impl Read,
    mut out: impl Write,
    recipient: &[u8],
    signer: &[u8],
) -> Result<()> {
    let key = sharing::generate_identity_secret();
    let mut prefix = [0; PREFIX];
    OsRng.fill_bytes(&mut prefix);
    let mut digest = Sha512::new();
    let mut emit = |bytes: &[u8]| -> Result<()> {
        digest.update(bytes);
        out.write_all(bytes)?;
        Ok(())
    };
    emit(MAGIC)?;
    emit(&sharing::wrap_key(recipient, &key, MAGIC)?)?;
    emit(&prefix)?;
    let mut enc = EncryptorBE32::<XChaCha20Poly1305>::new(&key.into(), &prefix.into());
    let mut buf = vec![0; CHUNK];
    loop {
        let n = fill(&mut input, &mut buf)?;
        if n < CHUNK {
            emit(
                &enc.encrypt_last(&buf[..n])
                    .map_err(|_| anyhow::anyhow!("archive encryption failed"))?,
            )?;
            break;
        }
        emit(
            &enc.encrypt_next(&buf[..])
                .map_err(|_| anyhow::anyhow!("archive encryption failed"))?,
        )?;
    }
    out.write_all(&sharing::sign(signer, SIGN, &digest.finalize())?)?;
    out.flush()?;
    Ok(())
}

/// The signer can verify a completed file without access to a decryption key.
pub fn verify(mut input: impl Read, len: u64, signer: &[u8]) -> Result<()> {
    ensure!(
        len >= (MAGIC.len() + WRAPPED_KEY_SIZE + PREFIX + 16 + SIGNATURE_SIZE) as u64,
        "short archive"
    );
    let mut digest = Sha512::new();
    let count = len - SIGNATURE_SIZE as u64;
    let mut buf = vec![0; CHUNK];
    let mut remaining = count;
    while remaining > 0 {
        let n = remaining.min(CHUNK as u64) as usize;
        input.read_exact(&mut buf[..n])?;
        digest.update(&buf[..n]);
        remaining -= n as u64;
    }
    let mut sig = [0; SIGNATURE_SIZE];
    input.read_exact(&mut sig)?;
    ensure!(input.read(&mut [0])? == 0, "trailing bytes");
    sharing::verify(signer, SIGN, &digest.finalize(), &sig)
}

/// Verify before returning any plaintext. Retired recipients remain usable.
pub fn open(data: &[u8], keys: &[u8], signer: &[u8]) -> Result<Vec<u8>> {
    let mut plain = Vec::new();
    open_into(data, data.len() as u64, keys, signer, &mut plain)?;
    Ok(plain)
}

/// The output is provisional until success. Callers must use a private
/// temporary file and publish only after the signature has been checked.
pub fn open_into(
    mut input: impl Read,
    len: u64,
    keys: &[u8],
    signer: &[u8],
    mut output: impl Write,
) -> Result<()> {
    let header_len = MAGIC.len() + WRAPPED_KEY_SIZE + PREFIX;
    ensure!(
        len >= (header_len + SIGNATURE_SIZE + 16) as u64,
        "short archive"
    );
    let mut header = vec![0; header_len];
    input.read_exact(&mut header)?;
    let mut digest = Sha512::new();
    digest.update(&header);
    ensure!(header.starts_with(MAGIC), "unsupported archive");
    let (wrapped, prefix) = header[MAGIC.len()..].split_at(WRAPPED_KEY_SIZE);
    let key = keys
        .chunks_exact(32)
        .find_map(|s| sharing::unwrap_key(s, wrapped, MAGIC).ok())
        .map(zeroize::Zeroizing::new)
        .context("no matching recovery key in this copy")?;
    let mut dec = DecryptorBE32::<XChaCha20Poly1305>::new(&(*key).into(), prefix.into());
    let mut remaining = len - (header_len + SIGNATURE_SIZE) as u64;
    let mut chunk = vec![0; CHUNK + 16];
    while remaining > chunk.len() as u64 {
        input.read_exact(&mut chunk)?;
        digest.update(&chunk);
        output.write_all(
            &dec.decrypt_next(chunk.as_slice())
                .map_err(|_| anyhow::anyhow!("invalid archive chunk"))?,
        )?;
        remaining -= chunk.len() as u64;
    }
    chunk.truncate(remaining as usize);
    input.read_exact(&mut chunk)?;
    digest.update(&chunk);
    let mut sig = [0; SIGNATURE_SIZE];
    input.read_exact(&mut sig)?;
    ensure!(input.read(&mut [0])? == 0, "trailing bytes");
    sharing::verify(signer, SIGN, &digest.finalize(), &sig)?;
    output.write_all(
        &dec.decrypt_last(chunk.as_slice())
            .map_err(|_| anyhow::anyhow!("invalid final chunk"))?,
    )?;
    output.flush()?;
    Ok(())
}

/// Unlock a browser-generated personal recovery copy using its existing KDF.
pub fn unlock(password: &str, salt: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::{
        XNonce,
        aead::{Aead, KeyInit},
    };
    let mut key = zeroize::Zeroizing::new([0; crate::HASH_SIZE]);
    ensure!(
        salt.len() == key.len() && data.len() >= 40,
        "invalid recovery copy"
    );
    crate::derive_into(
        &crate::Argon2Params::new()?.make(),
        password,
        salt,
        &mut key[..],
    )
    .map_err(|_| anyhow::anyhow!("password derivation failed"))?;
    XChaCha20Poly1305::new((&key[..32]).into())
        .decrypt(XNonce::from_slice(&data[..24]), &data[24..])
        .map_err(|_| anyhow::anyhow!("incorrect credentials or damaged recovery copy"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_matches_browser_key_derivation() {
        use chacha20poly1305::{
            XNonce,
            aead::{Aead, KeyInit},
        };
        let salt = [7; crate::HASH_SIZE];
        let key = crate::derive_key("recovery password", &salt).unwrap();
        let nonce = [9; 24];
        let mut data = nonce.to_vec();
        data.extend(
            XChaCha20Poly1305::new((&key[..32]).into())
                .encrypt(XNonce::from_slice(&nonce), &b"recovery copy"[..])
                .unwrap(),
        );
        assert_eq!(
            unlock("recovery password", &salt, &data).unwrap(),
            b"recovery copy"
        );
        assert!(unlock("wrong password", &salt, &data).is_err());
    }

    #[test]
    fn round_trip() {
        let recipient = sharing::identity_bundle(&[2; 32]).unwrap();
        let signer = sharing::identity_bundle(&[4; 32]).unwrap();
        for n in [0, CHUNK, CHUNK + 1] {
            let plain = vec![42; n];
            let mut data = Vec::new();
            seal(&plain[..], &mut data, &recipient, &[4; 32]).unwrap();
            assert_eq!(
                open(&data, &[[1; 32], [2; 32]].concat(), &signer).unwrap(),
                plain
            );
            assert!(open(&data, &[1; 32], &signer).is_err());
            assert!(open(&data, &[2; 32], &recipient).is_err());
            assert!(open(&data[1..], &[2; 32], &signer).is_err());
            data[100] ^= 1;
            assert!(open(&data, &[2; 32], &signer).is_err());
        }
    }
}
