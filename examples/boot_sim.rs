//! A simulated machine for boot key release: a software TPM and what RM4A's
//! initramfs client (`rm4a-unlock`) does, against a passman_ts_rs server.
//! For trying the protocol (and the browser tests) without the hardware;
//! also a reference for the real client. See docs/boot-release.md.
//!
//! ```sh
//! # make a machine (its TPM and device key) and print its enrollment
//! cargo run --example boot_sim -- enroll --state sim.json --id my-machine
//! # boot: ask for the disk key and wait for the owner's answer
//! cargo run --example boot_sim -- boot --state sim.json \
//!     --server https://pm.example.com --vk my-machine-vk.pub --key-id <hex>
//! ```
//!
//! `boot` prints the outcome as JSON (with the released keys in hex: this is
//! a simulator) and exits 0 if the keys were released, 2 if refused.
//! `--change-pcr N` measures something new into PCR N first, as a changed
//! boot image would.

use anyhow::{Context, anyhow, bail};
use passman_crypto::boot::{
    Enrollment, HybridSigner, PcrValues, ReleaseResponse, client, sim::SoftwareTpm,
};
use passman_crypto::keys::hex;
use passman_crypto::sharing::{b64_decode_pub, b64_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

/// The PCRs quoted: RM4A's enforced ones and PCR 1 (reported only).
const QUOTED: [u8; 6] = [0, 1, 2, 4, 7, 11];

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct State {
    machine_id: String,
    /// The TPM's attestation key (P-256 scalar, hex).
    ak: String,
    /// The device key's secret (base64url); on a real machine it's sealed
    /// to the TPM.
    dk: String,
    pcrs: BTreeMap<u8, String>,
}

fn unhex(text: &str) -> anyhow::Result<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|i| {
            text.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
                .ok_or_else(|| anyhow!("bad hex"))
        })
        .collect()
}

fn tpm_of(state: &State) -> anyhow::Result<SoftwareTpm> {
    let mut pcrs = BTreeMap::new();
    for (index, value) in &state.pcrs {
        let bytes: [u8; 32] = unhex(value)?
            .try_into()
            .map_err(|_| anyhow!("bad PCR value"))?;
        pcrs.insert(*index, bytes);
    }
    SoftwareTpm::from_parts(&unhex(&state.ak)?, pcrs, 1)
}

struct Args {
    command: String,
    options: BTreeMap<String, String>,
}

fn parse_args() -> anyhow::Result<Args> {
    let mut args = std::env::args().skip(1);
    let command = args
        .next()
        .ok_or_else(|| anyhow!("usage: boot_sim enroll|boot …"))?;
    let mut options = BTreeMap::new();
    while let Some(flag) = args.next() {
        let name = flag
            .strip_prefix("--")
            .ok_or_else(|| anyhow!("unexpected {flag}"))?;
        let value = args
            .next()
            .ok_or_else(|| anyhow!("--{name} needs a value"))?;
        options.insert(name.to_string(), value);
    }
    Ok(Args { command, options })
}

fn option<'a>(args: &'a Args, name: &str) -> anyhow::Result<&'a str> {
    args.options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| anyhow!("--{name} is required"))
}

fn enroll(args: &Args) -> anyhow::Result<()> {
    let path = PathBuf::from(option(args, "state")?);
    let state = if path.exists() {
        serde_json::from_slice(&std::fs::read(&path)?)?
    } else {
        let id = option(args, "id")?;
        let tpm = SoftwareTpm::new(id.as_bytes());
        let state = State {
            machine_id: id.to_string(),
            ak: hex(&tpm.ak_secret()),
            dk: b64_encode(&HybridSigner::generate_secret()),
            pcrs: tpm.pcrs.iter().map(|(i, v)| (*i, hex(v))).collect(),
        };
        std::fs::write(&path, serde_json::to_vec_pretty(&state)?)?;
        state
    };
    let tpm = tpm_of(&state)?;
    let dk = HybridSigner::from_secret(&b64_decode_pub(&state.dk)?)?;
    let enrollment = Enrollment {
        v: 1,
        machine_id: state.machine_id.clone(),
        ak_public_key: b64_encode(&tpm.ak_public_der()),
        dk_public_key: b64_encode(&dk.public_key()),
        ek_certificates: Vec::new(),
        pcrs: PcrValues {
            bank: "sha256".into(),
            values: state.pcrs.clone(),
        },
    };
    println!("{}", serde_json::to_string_pretty(&enrollment)?);
    Ok(())
}

/// An HTTP client: TLS 1.3 with X25519MLKEM768 first, like the server's.
fn http_client() -> awc::Client {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    awc::Client::builder()
        .connector(awc::Connector::new().rustls_0_23(Arc::new(config)))
        .timeout(Duration::from_secs(70))
        .finish()
}

async fn post(client: &awc::Client, url: &str, body: &Value) -> anyhow::Result<(u16, Value)> {
    let mut response = client
        .post(url)
        .send_json(body)
        .await
        .map_err(|e| anyhow!("{url}: {e}"))?;
    let status = response.status().as_u16();
    let body = response
        .json::<Value>()
        .limit(1 << 20)
        .await
        .unwrap_or(Value::Null);
    Ok((status, body))
}

async fn boot(args: &Args) -> anyhow::Result<bool> {
    let path = PathBuf::from(option(args, "state")?);
    let mut state: State = serde_json::from_slice(&std::fs::read(&path)?)?;
    if let Some(index) = args.options.get("change-pcr") {
        let index: u8 = index.parse()?;
        let old = state.pcrs.get(&index).cloned().unwrap_or_default();
        let new = hex(&passman_crypto::keys::symmetric_key_id(old.as_bytes()));
        state.pcrs.insert(index, format!("{new}{new}"));
    }
    let server = option(args, "server")?.trim_end_matches('/').to_string();
    let vk = std::fs::read(option(args, "vk")?).context("--vk: the release key's public key")?;
    let key_ids: Vec<[u8; 16]> = option(args, "key-id")?
        .split(',')
        .map(|id| {
            unhex(id)?
                .try_into()
                .map_err(|_| anyhow!("a key id is 16 bytes"))
        })
        .collect::<anyhow::Result<_>>()?;
    let tpm = tpm_of(&state)?;
    let dk = b64_decode_pub(&state.dk)?;
    let client = http_client();

    let (status, body) = post(
        &client,
        &format!("{server}/boot/v1/challenge"),
        &json!({ "machineId": state.machine_id }),
    )
    .await?;
    if status != 200 {
        bail!("challenge refused ({status}): {body}");
    }
    let nonce = b64_decode_pub(body["nonce"].as_str().ok_or_else(|| anyhow!("no nonce"))?)?;
    let (secret, request) = passman_crypto::boot::sim::request(
        &tpm,
        &dk,
        &state.machine_id,
        &nonce,
        &QUOTED,
        &key_ids,
    )?;
    let (status, body) = post(
        &client,
        &format!("{server}/boot/v1/request"),
        &serde_json::to_value(&request)?,
    )
    .await?;
    if status != 202 {
        println!(
            "{}",
            json!({ "status": "refused", "code": status, "error": body })
        );
        return Ok(false);
    }
    eprintln!("waiting for the owner's answer…");
    loop {
        // the server keeps the request through a restart (a deploy, a
        // backup), so a dropped connection or a 5xx means ask again shortly
        let url = format!("{server}/boot/v1/result/{}?wait=55", request.nonce);
        let body: Value = match client.get(url).send().await {
            Ok(mut response) if !response.status().is_server_error() => {
                match response.json().limit(1 << 20).await {
                    Ok(body) => body,
                    Err(e) => {
                        eprintln!("result: {e}; asking again in 5 s");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                }
            }
            Ok(response) => {
                eprintln!("result: {}; asking again in 5 s", response.status());
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            Err(e) => {
                eprintln!("result: {e}; asking again in 5 s");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        match body["status"].as_str() {
            Some("pending") => continue,
            Some("approved") => {
                let answer: ReleaseResponse = serde_json::from_value(body["response"].clone())?;
                let keys = client::open_response(&vk, &secret, &request, &answer)?;
                let keys: Vec<Value> = keys
                    .iter()
                    .map(|(id, key)| json!({ "keyId": hex(id), "key": hex(key) }))
                    .collect();
                println!("{}", json!({ "status": "approved", "keys": keys }));
                return Ok(true);
            }
            _ => {
                println!("{body}");
                return Ok(false);
            }
        }
    }
}

#[actix_web::main]
async fn main() -> anyhow::Result<()> {
    let args = parse_args()?;
    match args.command.as_str() {
        "enroll" => enroll(&args),
        "boot" => {
            if !boot(&args).await? {
                std::process::exit(2);
            }
            Ok(())
        }
        other => bail!("unknown command {other}"),
    }
}
