//! Local helper invoked by passman-deploy. No private recovery key is
//! supplied to a deployment process. Input is the compressed tar stream.
use crate::routes::infrastructure::{Config, config};
use anyhow::{Context, Result, ensure};
use base64::engine::general_purpose::STANDARD;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use passman_crypto::{
    archive,
    sharing::{self, RecordBody, VersionEnvelope, decode_frames},
};
use serde::Deserialize;
use serde_json::Value;
use std::{fs, io, path::Path};

#[derive(Deserialize)]
struct Binding {
    id: String,
    signer: [u8; 32],
    environment: String,
}

fn load(data: &Path, env: &str) -> Result<Option<(Config, [u8; 32])>> {
    let root = data.join("server_data");
    let path = root.join(".infrastructure");
    let binding: Binding = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(
        binding.environment == env
            && binding.id.len() == 32
            && binding.id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid backup deployment"
    );
    let shared = root.join(".shared");
    let vault = shared.join("vaults").join(&binding.id);
    if !vault.try_exists()? {
        return Ok(None);
    }
    let wire = fs::read(vault.join("current"))?;
    let version: VersionEnvelope = serde_json::from_slice(decode_frames(&wire, 4)?[0])?;
    let bundle = |member: &sharing::Member| -> Result<Vec<u8>> {
        let file = sharing::fingerprint_hex(&member.fingerprint).context("bad fingerprint")?;
        Ok(fs::read(shared.join("identities/bundles").join(file))?)
    };
    let author_bundle = |r: &RecordBody, user: &str| -> Result<Vec<u8>> {
        let member = r
            .member(user)
            .context("unknown archive configuration author")?;
        bundle(member)
    };
    let mut epochs = fs::read_dir(vault.join("records"))?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok())
        .collect::<Vec<_>>();
    epochs.sort_unstable();
    let mut previous: Option<(RecordBody, Vec<u8>)> = None;
    for epoch in epochs {
        let bytes = fs::read(vault.join("records").join(epoch.to_string()))?;
        let raw_body = decode_frames(&bytes, 2)?[0];
        let checked = if let Some((r, raw)) = &previous {
            let claimed: sharing::RecordEnvelope = serde_json::from_slice(raw_body)?;
            sharing::verify_record(Some((r, raw)), &bytes, &author_bundle(r, &claimed.author)?)?
        } else {
            sharing::verify_anchor_record(&bytes, &bundle(&sharing::anchor_signer(raw_body)?)?)?
        };
        ensure!(epoch == checked.seq, "invalid record position");
        previous = Some((checked, bytes));
    }
    let (record, _) = previous.context("missing membership records")?;
    sharing::verify_version(&record, &wire, &author_bundle(&record, &version.author)?)?;
    ensure!(
        version.v == 2 && record.vault_id == binding.id,
        "wrong infrastructure vault"
    );
    let settings = config(&wire).map_err(|_| anyhow::anyhow!("invalid backup settings"))?;
    if settings.recipient.is_empty() {
        return Ok(None);
    }
    Ok(Some((settings, binding.signer)))
}

pub fn run(args: &[String]) -> Result<()> {
    if args == ["version"] {
        println!("passman-archive-1");
        return Ok(());
    }
    ensure!(
        args.len() >= 3,
        "expected operation, data directory, environment"
    );
    let keys = load(Path::new(&args[1]), &args[2])?;
    if args[0] == "mode" {
        println!("{}", if keys.is_some() { "encrypted" } else { "local" });
        return Ok(());
    }
    let (settings, signer) = keys.context("no active backup recipient")?;
    match args[0].as_str() {
        "upload" => {
            if settings.upload {
                println!("{}", serde_json::to_string(&settings)?);
            }
            Ok(())
        }
        "seal" => archive::seal(
            io::stdin().lock(),
            io::stdout().lock(),
            &URL_SAFE_NO_PAD.decode(settings.recipient)?,
            &signer,
        ),
        "verify" => {
            let len = args.get(3).context("missing archive size")?.parse()?;
            archive::verify(io::stdin().lock(), len, &sharing::identity_bundle(&signer)?)
        }
        _ => anyhow::bail!("unknown archive operation"),
    }
}

/// Offline only. The wrapper prompts on the terminal and provides a private
/// temporary stdout file. Never pass the password as a command argument.
pub fn recover(args: &[String]) -> Result<()> {
    use std::io::{Read, Seek};
    ensure!(
        args.len() == 2,
        "expected personal recovery copy and encrypted archive"
    );
    let auth: [String; 2] = serde_json::from_reader(io::stdin().take(65536))?;
    let file = fs::File::open(&args[0])?;
    ensure!(
        file.metadata()?.len() <= 20 * 1024 * 1024,
        "oversize personal backup"
    );
    let wrapper: Value = serde_json::from_reader(io::BufReader::new(file))?;
    let snapshot = unlock_snapshot(&wrapper, &auth)?;
    let mut file = fs::File::open(&args[1])?;
    let len = file.metadata()?.len();
    for item in snapshot["shared"].as_array().context("no recovery vault")? {
        let ring = &item["vault"]["infrastructure"]["keyring"];
        let Some(signer) = ring["signer"].as_str() else {
            continue;
        };
        let public = URL_SAFE_NO_PAD.decode(signer)?;
        file.rewind()?;
        if archive::verify(&mut file, len, &public).is_err() {
            continue;
        }
        let mut keys = Vec::new();
        for k in ring["secrets"]
            .as_array()
            .context("missing keyring")?
            .iter()
            .chain(ring.get("pending"))
        {
            let seed = URL_SAFE_NO_PAD.decode(k.as_str().context("missing key")?)?;
            ensure!(seed.len() == 32, "invalid recovery key");
            keys.extend(seed);
        }
        file.rewind()?;
        return archive::open_into(file, len, &keys, &public, io::stdout().lock());
    }
    anyhow::bail!("no matching archive signature in this recovery copy")
}

fn unlock_snapshot(wrapper: &Value, auth: &[String; 2]) -> Result<Value> {
    ensure!(
        wrapper["format"] == "passman-backup" && wrapper["version"] == 1,
        "unsupported personal backup"
    );
    let password = match wrapper["mode"].as_str() {
        Some("password") => auth[1].clone(),
        Some("account") => {
            serde_json::to_string(&["passman-backup-account-v1", &auth[0], &auth[1]])?
        }
        _ => anyhow::bail!("unknown backup mode"),
    };
    let suite = wrapper["kdf"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .context("Invalid KDF or newer version of Passman")?;
    let plain = archive::unlock(
        suite,
        &password,
        &STANDARD.decode(wrapper["salt"].as_str().context("missing salt")?)?,
        &STANDARD.decode(wrapper["data"].as_str().context("missing data")?)?,
    )?;
    let snapshot: Value = serde_json::from_slice(&plain)?;
    ensure!(
        snapshot["format"] == "passman-snapshot"
            && snapshot["version"] == 1
            && snapshot["mode"] == wrapper["mode"],
        "bad snapshot"
    );
    ensure!(
        snapshot["kdf"] == wrapper["kdf"],
        "Invalid backup: mismatched KDF"
    );
    Ok(snapshot)
}

#[test]
fn recovery_copy_checks_both_kdf_ids() {
    use serde_json::json;
    let salt = [7; 64];
    let auth = ["alice".to_string(), "pw".to_string()];
    let key = passman_crypto::file_key("pw", &salt, 1).unwrap();
    let copy = |outer, inner| {
        let doc = json!({"format":"passman-snapshot","version":1,"mode":"password","kdf":inner});
        let encrypted =
            passman_crypto::xchacha20_encrypt(&key[..32], &serde_json::to_vec(&doc).unwrap())
                .unwrap();
        json!({"format":"passman-backup","version":1,"mode":"password","salt":STANDARD.encode(salt),"data":STANDARD.encode(encrypted),"kdf":outer})
    };
    assert_eq!(unlock_snapshot(&copy(1, 1), &auth).unwrap()["kdf"], 1);
    assert!(
        unlock_snapshot(&copy(1, 2), &auth)
            .unwrap_err()
            .to_string()
            .contains("mismatched KDF")
    );
    assert!(
        unlock_snapshot(&copy(2, 2), &auth)
            .unwrap_err()
            .to_string()
            .contains("newer version")
    );
}

#[test]
fn frozen_snapshots() {
    let account: Value =
        serde_json::from_str(include_str!("../tests/fixtures/v1/account.json")).unwrap();
    let auth = ["username", "password"].map(|field| account[field].as_str().unwrap().to_string());
    for file in ["password", "account", "offline", "recovery"] {
        let wrapper: Value =
            serde_json::from_slice(&fs::read(format!("tests/fixtures/v1/{file}.passman")).unwrap())
                .unwrap();
        let snapshot = unlock_snapshot(&wrapper, &auth).unwrap();
        assert_eq!(snapshot["vault"], account["vault"]);
        if file == "recovery" {
            assert_eq!(
                snapshot["shared"][0]["vault"]["infrastructure"]["keyring"]["signer"],
                URL_SAFE_NO_PAD.encode(include_bytes!("../tests/fixtures/v1/alice.bundle"))
            );
        }
    }
}
