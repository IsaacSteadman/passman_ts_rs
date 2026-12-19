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
//! boot image would. Every `boot` is a new boot of the machine (its TPM's
//! reset count goes up) unless `--same-boot 1` is given: the client starting
//! again in a boot that has already asked.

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
    /// The TPM's reset count: one more every boot.
    #[serde(default)]
    reset_count: u32,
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

fn tpm_of(state: &State, clock: u64) -> anyhow::Result<SoftwareTpm> {
    let mut pcrs = BTreeMap::new();
    for (index, value) in &state.pcrs {
        let bytes: [u8; 32] = unhex(value)?
            .try_into()
            .map_err(|_| anyhow!("bad PCR value"))?;
        pcrs.insert(*index, bytes);
    }
    SoftwareTpm::from_parts(&unhex(&state.ak)?, pcrs, state.reset_count, clock)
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
            reset_count: 0,
        };
        std::fs::write(&path, serde_json::to_vec_pretty(&state)?)?;
        state
    };
    let tpm = tpm_of(&state, 0)?;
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
    // a connection lost in the body is like one lost before it: try again
    let body = response
        .body()
        .limit(1 << 20)
        .await
        .map_err(|e| anyhow!("{url}: {e}"))?;
    let body = match serde_json::from_slice::<Value>(&body) {
        Ok(body) => body,
        // (a success always has a JSON body)
        Err(e) if (200..300).contains(&status) => bail!("{url}: {e}"),
        // (an error page from a proxy, say)
        Err(_) => Value::Null,
    };
    Ok((status, body))
}

/// How long to wait before trying again after a dropped connection or a
/// server error (a restart: a deploy, a backup).
const RETRY: Duration = Duration::from_secs(5);

/// What a step of the exchange came to.
enum Step {
    /// The server's answer.
    Answer(u16, Value),
    /// No answer (no connection, a 5xx, a 429): try again shortly.
    Retry(String),
}

async fn step(client: &awc::Client, url: &str, body: &Value) -> Step {
    match post(client, url, body).await {
        Ok((status, _)) if status >= 500 || status == 429 => Step::Retry(format!("{status}")),
        Ok((status, body)) => Step::Answer(status, body),
        Err(e) => Step::Retry(format!("{e}")),
    }
}

/// Prints an outcome that released nothing.
fn not_released(body: Value) -> bool {
    println!("{body}");
    false
}

async fn boot(args: &Args) -> anyhow::Result<bool> {
    let path = PathBuf::from(option(args, "state")?);
    let mut state: State = serde_json::from_slice(&std::fs::read(&path)?)?;
    // every run is a new boot (the TPM's reset count goes up), unless it's
    // the client starting again in the same boot
    if !args.options.contains_key("same-boot") {
        state.reset_count += 1;
        std::fs::write(&path, serde_json::to_vec_pretty(&state)?)?;
    }
    if let Some(index) = args.options.get("change-pcr") {
        let index: u8 = index.parse()?;
        let old = state.pcrs.get(&index).cloned().unwrap_or_default();
        let new = hex(&passman_crypto::keys::symmetric_key_id(old.as_bytes()));
        state.pcrs.insert(index, format!("{new}{new}"));
    }

    let vk = std::fs::read(option(args, "vk")?).context("--vk: the release key's public key")?;
    let key_ids: Vec<[u8; 16]> = option(args, "key-id")?
        .split(',')
        .map(|id| {
            unhex(id)?
                .try_into()
                .map_err(|_| anyhow!("a key id is 16 bytes"))
        })
        .collect::<anyhow::Result<_>>()?;
    let dk = b64_decode_pub(&state.dk)?;
    if let Some(addr) = args.options.get("listen") {
        let listener = passman_crypto::direct::listen(addr.parse()?)?;
        eprintln!("listening {}", listener.local_addr()?);
        let tpm = tpm_of(&state, 5000)?;
        let keys = passman_crypto::direct::exchange(listener.accept()?.0, &vk, |nonce| {
            passman_crypto::boot::sim::request(
                &tpm,
                &dk,
                &state.machine_id,
                nonce,
                &QUOTED,
                &key_ids,
            )
        })?;
        let keys: Vec<Value> = keys
            .iter()
            .map(|(id, key)| json!({"keyId":hex(id),"key":hex(key)}))
            .collect();
        println!("{}", json!({"status":"approved","keys":keys}));
        return Ok(true);
    }
    let server = option(args, "server")?.trim_end_matches('/').to_string();
    let client = http_client();

    // ask for the key, and ask again whenever the server has lost the
    // request (the machine was offline too long, or the server was reset)
    loop {
        // (a real TPM's clock counts the milliseconds it has been on; the
        // server measures the boot's 72 hours with it)
        let clock = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as u64;
        let tpm = tpm_of(&state, clock)?;
        let (status, body) = match step(
            &client,
            &format!("{server}/boot/v1/challenge"),
            &json!({ "machineId": state.machine_id }),
        )
        .await
        {
            Step::Answer(status, body) => (status, body),
            Step::Retry(why) => {
                eprintln!("challenge: {why}; trying again in 5 s");
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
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
        let (status, body) = match step(
            &client,
            &format!("{server}/boot/v1/request"),
            &serde_json::to_value(&request)?,
        )
        .await
        {
            Step::Answer(status, body) => (status, body),
            Step::Retry(why) => {
                eprintln!("request: {why}; asking again in 5 s");
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        if status != 202 {
            // (410: too long after this boot began; only a reboot helps)
            return Ok(not_released(
                json!({ "status": "refused", "code": status, "error": body }),
            ));
        }
        let mut challenge = body["challenge"]
            .as_str()
            .ok_or_else(|| anyhow!("no challenge"))?
            .to_string();
        eprintln!("waiting for the owner's answer…");

        // check in until there's an answer: each check-in signs the latest
        // challenge with the request's own key, and keeps it alive
        let url = format!("{server}/boot/v1/check-in?wait=55");
        let body = loop {
            let signature = client::sign_check_in(&secret, &request, &b64_decode_pub(&challenge)?)?;
            let check_in = json!({
                "nonce": request.nonce,
                "challenge": challenge,
                "signature": b64_encode(&signature),
            });
            match step(&client, &url, &check_in).await {
                Step::Answer(200, body) => {
                    if let Some(next) = body["challenge"].as_str() {
                        challenge = next.to_string();
                    }
                    if body["status"] != "pending" {
                        break Some(body);
                    }
                }
                // a newer challenge (the server restarted): sign that
                Step::Answer(409, body) if body["challenge"].is_string() => {
                    challenge = body["challenge"].as_str().unwrap_or_default().to_string();
                }
                // the request is gone: ask again
                Step::Answer(404, _) => break None,
                Step::Answer(status, body) => {
                    return Ok(not_released(
                        json!({ "status": "refused", "code": status, "error": body }),
                    ));
                }
                Step::Retry(why) => {
                    eprintln!("check-in: {why}; trying again in 5 s");
                    tokio::time::sleep(RETRY).await;
                }
            }
        };
        let Some(mut body) = body else {
            eprintln!("the server has no request now; asking again");
            continue;
        };
        // (the outcome, without the next check-in's challenge)
        if let Some(fields) = body.as_object_mut() {
            fields.remove("challenge");
        }
        match body["status"].as_str() {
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
            // (expired: 72 hours after the boot's first request; asking
            // again would get a 410)
            _ => return Ok(not_released(body)),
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
