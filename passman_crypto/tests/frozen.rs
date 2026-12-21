use passman_crypto::{auth_key_hash, derive_account_keys, sharing::*, xchacha20_decrypt};
use serde_json::Value;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../tests/fixtures/v1/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

#[test]
fn personal() {
    let account: Value = serde_json::from_slice(&fixture("account.json")).unwrap();
    let keys = derive_account_keys(
        account["username"].as_str().unwrap(),
        account["password"].as_str().unwrap(),
        1,
    )
    .unwrap();
    assert_eq!(b64_encode(&auth_key_hash(&keys.auth_key)), account["hash"]);
    let plain = xchacha20_decrypt(&keys.encryption_key[..32], &fixture("personal.pmbl")).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&plain).unwrap(),
        account["vault"]
    );
}

#[test]
fn shared() {
    let a = fixture("alice.bundle");
    let b = fixture("bob.bundle");
    assert_eq!(identity_bundle(&fixture("alice.secret")).unwrap(), a);
    assert_eq!(identity_bundle(&fixture("bob.secret")).unwrap(), b);
    let first = fixture("record0");
    let original = verify_record(None, &first, &a).unwrap();
    let next = fixture("record1");
    let record = verify_record(Some((&original, &first)), &next, &a).unwrap();
    assert_eq!(verify_anchor_record(&next, &a).unwrap(), record);
    let epoch = unwrap_key(
        &fixture("bob.secret"),
        &b64_decode_pub(&record.keys["bob"]).unwrap(),
        &epoch_key_context(&record.vault_id, 1, "bob"),
    )
    .unwrap();
    for v in [1, 2] {
        let wire = fixture(&format!("version{v}"));
        let body = verify_version(&record, &wire, &b).unwrap();
        assert_eq!(body.v, v);
        assert_eq!(
            verify_archive(&record, &archive_of_version(&wire).unwrap(), &b).unwrap(),
            body
        );
        let frames = decode_frames(&wire, 4).unwrap();
        let tables = if v == 1 {
            frames[2]
        } else {
            decode_frames(frames[2], 2).unwrap()[1]
        };
        let plain = xchacha20_decrypt(&epoch_subkey(&epoch, "tables"), tables).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&plain).unwrap()["name"],
            "Infra"
        );
        assert_eq!(
            xchacha20_decrypt(&epoch_subkey(&epoch, "history"), frames[3]).unwrap(),
            b"[]"
        );
    }
    assert_eq!(
        verify_leave(&record, &fixture("leave"), &b).unwrap().member,
        "bob"
    );
}

#[test]
fn future_envelopes() {
    let a = fixture("alice.bundle");
    let b = fixture("bob.bundle");
    let first = fixture("record0");
    let original = verify_record(None, &first, &a).unwrap();
    let next = fixture("record1");
    let record = verify_record(Some((&original, &first)), &next, &a).unwrap();
    for (name, domain, secret, count) in [
        ("record1", "record", "alice.secret", 2),
        ("version2", "version", "bob.secret", 4),
        ("leave", "leave", "bob.secret", 2),
    ] {
        let wire = fixture(name);
        let mut frames = decode_frames(&wire, count).unwrap();
        let mut body: Value = serde_json::from_slice(frames[0]).unwrap();
        body["v"] = if domain == "version" { 3 } else { 2 }.into();
        body["future"] = true.into();
        let bytes = serde_json::to_vec(&body).unwrap();
        let signature = sign(&fixture(secret), domain, &bytes).unwrap();
        frames[0] = &bytes;
        frames[1] = &signature;
        let error = |wire: &[u8]| match domain {
            "record" => verify_record(Some((&original, &first)), wire, &a).unwrap_err(),
            "version" => verify_version(&record, wire, &b).unwrap_err(),
            _ => verify_leave(&record, wire, &b).unwrap_err(),
        };
        let valid = encode_frames(&frames);
        assert!(error(&valid).is::<NeedsUpdate>());
        if domain == "record" {
            assert!(
                verify_anchor_record(&valid, &[])
                    .unwrap_err()
                    .is::<NeedsUpdate>()
            );
        }
        let mut broken = signature.clone();
        broken[0] ^= 1;
        frames[1] = &broken;
        assert!(!error(&encode_frames(&frames)).is::<NeedsUpdate>());
        body["vaultId"] = "other".into();
        let bytes = serde_json::to_vec(&body).unwrap();
        let signature = sign(&fixture(secret), domain, &bytes).unwrap();
        frames[0] = &bytes;
        frames[1] = &signature;
        assert!(!error(&encode_frames(&frames)).is::<NeedsUpdate>());
    }
    let mut future = b.clone();
    future[0] = 2;
    assert_ne!(fingerprint(&b), fingerprint(&future));
    assert!(check_bundle(&future).unwrap_err().is::<NeedsUpdate>());
}
