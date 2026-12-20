//! Run from a trusted, separately installed copy. The public key and this
//! verifier must never be selected by an untrusted deployment bundle.
use anyhow::{Context, Result, ensure};
use passman_crypto::sharing;
use sha2::{Digest, Sha512};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use passman_crypto::RELEASE_DOMAIN as DOMAIN;
const MANIFEST: &str = "MANIFEST.json";
const SIGNATURE: &str = "MANIFEST.sig";

fn files(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ty = entry.file_type()?;
        ensure!(
            ty.is_dir() || ty.is_file(),
            "only plain files and directories are allowed"
        );
        let rel = path
            .strip_prefix(root)?
            .to_str()
            .context("invalid filename")?;
        ensure!(!rel.chars().any(char::is_control), "invalid filename");
        if ty.is_dir() {
            files(root, &path, out)?;
        } else if !matches!(rel, MANIFEST | SIGNATURE) {
            let mut file = fs::File::open(&path)?;
            let mut hash = Sha512::new();
            let mut buf = [0; 65536];
            loop {
                let size = file.read(&mut buf)?;
                if size == 0 {
                    break;
                }
                hash.update(&buf[..size]);
            }
            out.insert(rel.into(), format!("{:x}", hash.finalize()));
        }
    }
    Ok(())
}

fn manifest(root: &Path) -> Result<Vec<u8>> {
    let mut entries = BTreeMap::new();
    files(root, root, &mut entries)?;
    ensure!(!entries.is_empty(), "empty release");
    Ok(serde_json::to_vec(&entries)?)
}

fn create(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

fn describe(dir: &Path, bytes: &[u8]) -> Result<()> {
    let entries: BTreeMap<String, String> = serde_json::from_slice(bytes)?;
    let info = fs::read_to_string(dir.join("RELEASE"))?;
    let commit = info
        .lines()
        .find_map(|line| line.strip_prefix("commit="))
        .context("missing commit")?;
    ensure!(
        (7..=40).contains(&commit.len()) && commit.bytes().all(|c| c.is_ascii_hexdigit()),
        "expected a clean release commit (dirty builds cannot be signed)"
    );
    eprintln!(
        "Release {commit}, {} files, manifest SHA-512 {:x}",
        entries.len(),
        Sha512::digest(bytes)
    );
    Ok(())
}

fn sign(private: &Path, dir: &Path) -> Result<()> {
    ensure!(
        private.metadata()?.permissions().mode() & 0o077 == 0,
        "owner seed must be private (chmod 600)"
    );
    ensure!(
        !private.canonicalize()?.starts_with(dir.canonicalize()?),
        "never place a signing key in a release"
    );
    let seed = fs::read(private)?;
    let bytes = manifest(dir)?;
    describe(dir, &bytes)?;
    let sig = sharing::sign(&seed, DOMAIN, &bytes)?;
    create(&dir.join(MANIFEST), &bytes, 0o644)?;
    create(&dir.join(SIGNATURE), &sig, 0o644)?;
    Ok(())
}

fn verify(public: &Path, dir: &Path) -> Result<Vec<u8>> {
    let bytes = manifest(dir)?;
    let signed = fs::read(dir.join(MANIFEST))?;
    if signed != bytes {
        let expected: BTreeMap<String, String> = serde_json::from_slice(&signed)?;
        let actual: BTreeMap<String, String> = serde_json::from_slice(&bytes)?;
        if let Some(name) = expected
            .keys()
            .chain(actual.keys())
            .find(|k| expected.get(*k) != actual.get(*k))
        {
            anyhow::bail!("release file differs: {name:?}");
        }
        anyhow::bail!("noncanonical manifest");
    }
    sharing::verify(
        &fs::read(public)?,
        DOMAIN,
        &bytes,
        &fs::read(dir.join(SIGNATURE))?,
    )?;
    describe(dir, &bytes)?;
    Ok(bytes)
}

fn io_stdout(data: &[u8]) -> Result<()> {
    std::io::stdout().write_all(data)?;
    Ok(())
}

fn main() -> Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    ensure!(
        args.len() == 3,
        "usage: passman-release keygen PRIVATE PUBLIC | prepare DIR OUTPUT | sign PRIVATE DIR | verify PUBLIC DIR"
    );
    let a = Path::new(&args[1]);
    let b = Path::new(&args[2]);
    match args[0].to_str() {
        Some("keygen") => {
            let seed = sharing::generate_identity_secret();
            let public = sharing::identity_bundle(&seed)?;
            create(a, &seed, 0o600)?;
            create(b, &public, 0o644)?;
            println!(
                "Owner fingerprint {}",
                sharing::b64_encode(&sharing::fingerprint(&public))
            );
        }
        Some("prepare") => {
            let bytes = manifest(a)?;
            describe(a, &bytes)?;
            create(b, &bytes, 0o644)?;
        }
        Some("sign") => sign(a, b)?,
        Some("verify") => {
            verify(a, b)?;
        }
        Some("manifest") => io_stdout(&verify(a, b)?)?,
        _ => anyhow::bail!("unknown operation"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete_tree() {
        let temp = tempfile::tempdir().unwrap();
        let seed = temp.path().join("key");
        let public = temp.path().join("public");
        let dir = temp.path().join("bundle");
        fs::create_dir_all(dir.join("dist")).unwrap();
        let index = dir.join("dist/index.html");
        fs::write(&index, b"trusted").unwrap();
        create(&seed, &[3; 32], 0o600).unwrap();
        create(&public, &sharing::identity_bundle(&[3; 32]).unwrap(), 0o644).unwrap();
        fs::write(dir.join("RELEASE"), "commit=0123456-dirty").unwrap();
        assert!(sign(&seed, &dir).is_err());
        fs::write(dir.join("RELEASE"), "commit=0123456").unwrap();
        sign(&seed, &dir).unwrap();
        verify(&public, &dir).unwrap();
        fs::write(&index, b"changed").unwrap();
        assert!(verify(&public, &dir).is_err());
        fs::write(&index, b"trusted").unwrap();
        let extra = dir.join("dist/extra.js");
        fs::write(&extra, b"extra").unwrap();
        assert!(verify(&public, &dir).is_err());
        fs::remove_file(&extra).unwrap();
        std::os::unix::fs::symlink(&index, &extra).unwrap();
        assert!(verify(&public, &dir).is_err());
        fs::remove_file(&extra).unwrap();
        fs::write(&public, sharing::identity_bundle(&[4; 32]).unwrap()).unwrap();
        assert!(verify(&public, &dir).is_err());
    }
}
