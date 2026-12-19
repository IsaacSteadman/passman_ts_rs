//! Boot key release for machines like RM4A's (see docs/boot-release.md).
//!
//! A machine's initramfs asks for its disk key: it gets a nonce
//! (`challenge`), then sends a request signed by its device key with a TPM
//! quote bound to the nonce and its one-time keys (`request`), then checks
//! in while it waits for the answer (`check_in`), signing each check-in with
//! the request's one-time check-in key. The server checks the request against
//! the machine's registration and tells the owner (push notification, and
//! the list of requests in the app). The owner's browser checks the request
//! again against the copy in their vault and, if they approve, encrypts the
//! disk key to the one-time key and signs the answer with the vault's release
//! key; the server checks that signature and hands the answer over.
//!
//! The server never sees a disk key or a release key: it can refuse or
//! delay a boot, never unlock a disk.
//!
//! A request lasts while its machine checks in: one that hasn't for
//! `CHECK_IN_WINDOW` is deleted. A machine that comes back asks again and
//! gets the rest of its boot's `BOOT_WINDOW`, measured from the boot's first
//! request by the TPM's own clock (the TPM's reset count, which changes at
//! every boot, says which boot it is).
//!
//! Registrations, each machine's audit log and its boot are kept in
//! `server_data/.boot/machines/<machine id>.json`. Requests are kept apart,
//! in `<requests dir>/<machine id>.request.json` (deployments put that beside the
//! data, so deploys don't copy it and backups leave it out): they survive a
//! restart, and if lost, the machine just asks again. Nonces are only kept
//! in memory.

use crate::shared_vaults::{create_private_dir, sync_parent, write_atomic};
use passman_crypto::boot::{
    Attestation, CHALLENGE_SIZE, MachinePolicy, ReleaseRequest, ReleaseResponse, check_request,
    valid_machine_id, verify_check_in, verify_response,
};
use passman_crypto::sharing::{b64_decode_pub, b64_encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, watch};

/// How long a nonce can be used.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);
/// How long after its boot's first request a machine can be given its keys.
pub const BOOT_WINDOW: Duration = Duration::from_secs(72 * 60 * 60);
/// A request is deleted once its machine hasn't checked in for this long (a
/// waiting machine checks in at least every 55 seconds).
pub const CHECK_IN_WINDOW: Duration = Duration::from_secs(2 * 60);
/// How long an answer stays available to the machine.
pub const ANSWERED_TTL: Duration = Duration::from_secs(5 * 60);
/// The owner is told when a machine comes back in the same boot, but at most
/// this often.
pub const RETURN_NOTICE_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// Unused nonces per machine; past this, the oldest of the address holding
/// the most is dropped (so one address can't crowd out the machine's own).
const MAX_CHALLENGES_PER_MACHINE: usize = 32;
const MAX_CHALLENGES: usize = 8192;
pub const MAX_MACHINES_PER_USER: usize = 16;
const MAX_MACHINES: usize = 4096;
const MAX_AUDIT_ENTRIES: usize = 200;
const MAX_REASON_CHARS: usize = 200;

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("the system's random number generator failed");
    bytes
}

// (Releases before boot sessions read these files too, when rolled back to:
// new fields must be optional and AuditEvent must keep its variants.)
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AuditEvent {
    Registered,
    Updated,
    /// A request passed the checks and is waiting for the owner.
    Request,
    /// A request or check-in failed the checks (forged, replayed, or for
    /// another key), or came too long after the boot started.
    Refused,
    Approved,
    Denied,
    /// Not answered in time, replaced by a newer request, or the machine
    /// stopped checking in.
    Expired,
    /// The machine fetched the approved answer.
    Delivered,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub time: u64,
    pub event: AuditEvent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Machine {
    pub owner: String,
    pub policy: MachinePolicy,
    pub created_at: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub audit: VecDeque<AuditEntry>,
    /// The boot of its latest request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<BootSession>,
}

/// One boot of a machine, as its TPM reports it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BootSession {
    /// The TPM's reset count (it changes at every boot; obfuscated by the
    /// TPM for some attestation keys, so only compared for equality).
    pub reset_count: u32,
    /// The TPM's clock (milliseconds it has been powered) in the boot's
    /// first request.
    pub first_clock: u64,
    /// When that request came (Unix time, ms).
    pub first_seen: u64,
    /// When the owner was last told about this boot (Unix time, ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notified_at: Option<u64>,
}

/// What the owner sees of a registration.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineInfo {
    pub policy: MachinePolicy,
    pub created_at: u64,
    pub updated_at: u64,
}

struct Challenge {
    machine_id: String,
    ip: Option<String>,
    issued: Instant,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum Outcome {
    Pending,
    Approved { response: ReleaseResponse },
    Denied { reason: String },
    Expired,
}

struct Pending {
    machine_id: String,
    owner: String,
    request: ReleaseRequest,
    attestation: Attestation,
    ip: Option<String>,
    received_at: u64,
    /// Until the owner answers, when the boot's window ends; after, when
    /// the answer is forgotten.
    deadline: Instant,
    /// SHA-256 of the notification's deny token (only the notification has
    /// the token, so a copy of the files can't deny anything).
    deny_token_hash: [u8; 32],
    delivered: bool,
    outcome: watch::Sender<Outcome>,
    /// The latest check-in (or when the server loaded the request).
    checked_in: Instant,
    /// What the next check-in must sign.
    challenge: [u8; CHALLENGE_SIZE],
    /// When the boot first asked (Unix time, ms).
    boot_started: u64,
    /// The machine asked before in this boot, and came back.
    returning: bool,
}

impl Pending {
    /// Still waiting on the owner, or on the machine to collect the answer.
    fn open(&self) -> bool {
        match &*self.outcome.borrow() {
            Outcome::Pending => true,
            Outcome::Approved { .. } => !self.delivered,
            _ => false,
        }
    }
}

/// A request as kept on disk.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredRequest {
    nonce: String,
    request: ReleaseRequest,
    attestation: Attestation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    received_at: u64,
    /// `Pending::deadline` as Unix time in milliseconds.
    deadline: u64,
    deny_token_hash: String,
    #[serde(default)]
    delivered: bool,
    outcome: Outcome,
    boot_started: u64,
    #[serde(default)]
    returning: bool,
}

/// A machine's request file. Its own suffix, so the server only ever
/// removes its own files from the requests directory (whatever it's set to).
const REQUEST_SUFFIX: &str = ".request.json";

fn request_file_name(machine_id: &str) -> String {
    format!("{machine_id}{REQUEST_SUFFIX}")
}

/// The fields of the release before requests were kept apart (they were in
/// the machine's file): such a file is written again without them.
#[derive(Deserialize)]
struct LegacyFields {
    #[serde(default)]
    requests: Option<serde::de::IgnoredAny>,
}

/// `deadline` as Unix time in milliseconds.
fn deadline_millis(deadline: Instant, now: Instant, now_ms: u64) -> u64 {
    let left = deadline.saturating_duration_since(now).as_millis();
    now_ms.saturating_add(u64::try_from(left).unwrap_or(u64::MAX))
}

/// A stored deadline as an `Instant`, at most `cap` away (in case the clock
/// was wrong when it was written).
fn deadline_instant(deadline_ms: u64, now: Instant, now_ms: u64, cap: Duration) -> Instant {
    now + Duration::from_millis(deadline_ms.saturating_sub(now_ms)).min(cap)
}

/// A request as the owner sees it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestInfo {
    pub machine_id: String,
    pub nonce: String,
    pub received_at: u64,
    pub ip: Option<String>,
    pub expires_in_secs: u64,
    /// Seconds since the machine last checked in.
    pub checked_in_secs_ago: u64,
    /// When this boot first asked (Unix time, ms).
    pub boot_started: u64,
    /// The machine asked before in this boot and came back.
    pub returning: bool,
    #[serde(flatten)]
    pub outcome: Outcome,
    pub request: ReleaseRequest,
    /// The server's checks; the browser checks again against the vault.
    pub attestation: Attestation,
}

/// What the owner is told about a new request (see `crate::push`).
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct BootNotification {
    #[serde(rename = "type")]
    pub type_: &'static str,
    pub owner: String,
    pub machine_id: String,
    pub nonce: String,
    pub time: u64,
    pub ip: Option<String>,
    pub matched_set: Option<String>,
    /// The machine asked before in this boot and came back.
    pub returning: bool,
    /// When this boot first asked (Unix time, ms).
    pub boot_started: u64,
    /// Lets the notification deny the request without unlocking the vault.
    pub deny_token: String,
}

/// A request the server took.
pub struct Accepted {
    pub notification: BootNotification,
    /// Whether to send the notification (a machine back in the same boot is
    /// announced at most every `RETURN_NOTICE_INTERVAL`).
    pub notify: bool,
    /// What the first check-in signs (base64url).
    pub challenge: String,
}

/// What a check-in gets.
#[derive(Debug, PartialEq)]
pub enum CheckIn {
    /// The answer so far, and what the next check-in signs.
    Answer { outcome: Outcome, challenge: String },
    /// It signed an old challenge (the server restarted, or another
    /// check-in used it): sign this one.
    Stale { challenge: String },
}

#[derive(Debug, PartialEq)]
pub enum BootError {
    NotFound,
    /// Someone else's machine id.
    Taken,
    TooMany,
    Invalid(String),
    /// The request or check-in failed the checks.
    Refused(String),
    /// The machine's boot started more than `BOOT_WINDOW` ago.
    TooLate(String),
    /// Already answered or expired.
    Closed,
    Io(String),
}

struct Inner {
    machines: HashMap<String, Machine>,
    challenges: HashMap<String, Challenge>,
    /// By nonce; at most one per machine.
    requests: HashMap<String, Pending>,
}

pub struct BootRegistry {
    dir: PathBuf,
    requests_dir: PathBuf,
    inner: Mutex<Inner>,
}

fn audit(
    machine: &mut Machine,
    event: AuditEvent,
    ip: Option<&str>,
    nonce: Option<&str>,
    detail: Option<String>,
) {
    if machine.audit.len() >= MAX_AUDIT_ENTRIES {
        machine.audit.pop_front();
    }
    machine.audit.push_back(AuditEntry {
        time: now_millis(),
        event,
        ip: ip.map(str::to_string),
        nonce: nonce.map(str::to_string),
        detail,
    });
}

fn clean_reason(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_CHARS)
        .collect()
}

fn hours_minutes(d: Duration) -> String {
    let minutes = d.as_secs() / 60;
    format!("{} h {} min", minutes / 60, minutes % 60)
}

/// Removes a file (and makes that durable); a missing one is fine.
async fn remove_file(path: &Path) -> std::io::Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => sync_parent(path).await,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

impl Inner {
    /// Drops used-up nonces, expires requests whose boot window ended,
    /// deletes ones whose machine stopped checking in and forgets old
    /// answers; returns the machines whose files changed.
    fn sweep(&mut self, now: Instant) -> Vec<String> {
        self.challenges
            .retain(|_, c| now.duration_since(c.issued) < CHALLENGE_TTL);
        let mut changed = Vec::new();
        let mut gone = Vec::new();
        for (nonce, pending) in self.requests.iter_mut() {
            let silent = now.saturating_duration_since(pending.checked_in) >= CHECK_IN_WINDOW;
            let answered = *pending.outcome.borrow() != Outcome::Pending;
            if silent || (answered && now >= pending.deadline) {
                if pending.open()
                    && let Some(machine) = self.machines.get_mut(&pending.machine_id)
                {
                    audit(
                        machine,
                        AuditEvent::Expired,
                        None,
                        Some(nonce),
                        Some(if silent {
                            format!(
                                "the machine stopped checking in ({} s without)",
                                CHECK_IN_WINDOW.as_secs()
                            )
                        } else {
                            format!(
                                "the machine didn't collect the answer within {} min",
                                ANSWERED_TTL.as_secs() / 60
                            )
                        }),
                    );
                }
                gone.push(nonce.clone());
                changed.push(pending.machine_id.clone());
            } else if now >= pending.deadline {
                pending.outcome.send_replace(Outcome::Expired);
                pending.deadline = now + ANSWERED_TTL;
                if let Some(machine) = self.machines.get_mut(&pending.machine_id) {
                    audit(
                        machine,
                        AuditEvent::Expired,
                        None,
                        Some(nonce),
                        Some(format!(
                            "not answered within {} h of the boot's first request",
                            BOOT_WINDOW.as_secs() / 3600
                        )),
                    );
                }
                changed.push(pending.machine_id.clone());
            }
        }
        for nonce in gone {
            self.requests.remove(&nonce);
        }
        changed.sort();
        changed.dedup();
        changed
    }
}

impl BootRegistry {
    pub(crate) async fn freeze(&self) -> impl Drop + '_ {
        self.inner.lock().await
    }

    /// Registrations from `dir`; requests from `requests_dir`.
    pub async fn load(dir: &Path, requests_dir: &Path) -> anyhow::Result<Self> {
        create_private_dir(dir).await?;
        let dir = dir.join("machines");
        create_private_dir(&dir).await?;
        let mut machines = HashMap::new();
        let mut rewrite = Vec::new();
        let mut entries = tokio::fs::read_dir(&dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
                continue;
            };
            if !valid_machine_id(id) {
                continue;
            }
            let data = tokio::fs::read(entry.path()).await?;
            let machine: Machine = serde_json::from_slice(&data)
                .map_err(|e| anyhow::anyhow!("{:?}: {e}", entry.path()))?;
            if serde_json::from_slice::<LegacyFields>(&data).is_ok_and(|l| l.requests.is_some()) {
                rewrite.push(id.to_string());
            }
            machines.insert(id.to_string(), machine);
        }

        create_private_dir(requests_dir).await?;
        let (now, now_ms) = (Instant::now(), now_millis());
        let mut requests = HashMap::new();
        let mut entries = tokio::fs::read_dir(requests_dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            // (only its own files are the server's to read or remove)
            if !entry.file_type().await?.is_file() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let unfinished = name
                .strip_prefix('.')
                .and_then(|n| n.strip_suffix(".tmp"))
                .and_then(|n| n.strip_suffix(REQUEST_SUFFIX))
                .is_some_and(valid_machine_id);
            if unfinished {
                remove_file(&path).await?;
                continue;
            }
            let Some(id) = name
                .strip_suffix(REQUEST_SUFFIX)
                .filter(|id| valid_machine_id(id))
            else {
                continue;
            };
            let loaded = match machines.get(id).map(|m| (id, m)) {
                // a request is only worth keeping if it can be read: a lost
                // one costs the machine one more request
                Some((id, machine)) => match tokio::fs::read(&path)
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|data| {
                        serde_json::from_slice::<StoredRequest>(&data).map_err(anyhow::Error::from)
                    })
                    .and_then(|stored| {
                        anyhow::ensure!(stored.request.machine_id == id, "for another machine");
                        let hash = b64_decode_pub(&stored.deny_token_hash)
                            .ok()
                            .and_then(|h| <[u8; 32]>::try_from(h).ok())
                            .ok_or_else(|| anyhow::anyhow!("bad deny token hash"))?;
                        Ok((stored, hash))
                    }) {
                    Ok(found) => Some((id, machine, found)),
                    Err(e) => {
                        eprintln!("Dropped the boot request of {id}, which can't be read: {e}");
                        None
                    }
                },
                // a machine that was removed
                None => None,
            };
            let Some((id, machine, (stored, deny_token_hash))) = loaded else {
                remove_file(&path).await?;
                continue;
            };
            let cap = if stored.outcome == Outcome::Pending {
                BOOT_WINDOW
            } else {
                ANSWERED_TTL
            };
            requests.insert(
                stored.nonce,
                Pending {
                    machine_id: id.to_string(),
                    owner: machine.owner.clone(),
                    request: stored.request,
                    attestation: stored.attestation,
                    ip: stored.ip,
                    received_at: stored.received_at,
                    deadline: deadline_instant(stored.deadline, now, now_ms, cap),
                    deny_token_hash,
                    delivered: stored.delivered,
                    outcome: watch::channel(stored.outcome).0,
                    // the machine gets a full window to check in again
                    checked_in: now,
                    challenge: random_bytes(),
                    boot_started: stored.boot_started,
                    returning: stored.returning,
                },
            );
        }
        let registry = Self {
            dir,
            requests_dir: requests_dir.to_path_buf(),
            inner: Mutex::new(Inner {
                machines,
                challenges: HashMap::new(),
                requests,
            }),
        };
        {
            let inner = registry.inner.lock().await;
            for id in rewrite {
                registry
                    .save(&inner, &id)
                    .await
                    .map_err(|_| anyhow::anyhow!("couldn't write {id}'s file again"))?;
            }
        }
        Ok(registry)
    }

    /// Writes a machine's files: its registration first (with the boot a
    /// request is counted against: a request on disk always has its boot
    /// there, whenever the writes stop), then its request (or its absence).
    async fn save(&self, inner: &Inner, machine_id: &str) -> Result<(), BootError> {
        let machine = inner.machines.get(machine_id);
        let path = self.dir.join(format!("{machine_id}.json"));
        let result = match machine {
            Some(machine) => match serde_json::to_vec(machine) {
                Ok(data) => write_atomic(&path, &data).await,
                Err(e) => Err(std::io::Error::other(e)),
            },
            // (a removed machine must stay removed after a power cut)
            None => remove_file(&path).await,
        };
        let request_path = self.requests_dir.join(request_file_name(machine_id));
        let request = machine.and_then(|_| {
            inner
                .requests
                .iter()
                .find(|(_, p)| p.machine_id == machine_id)
        });
        let result = match (result, request) {
            (Err(e), _) => Err(e),
            (Ok(()), Some((nonce, p))) => {
                let stored = StoredRequest {
                    nonce: nonce.clone(),
                    request: p.request.clone(),
                    attestation: p.attestation.clone(),
                    ip: p.ip.clone(),
                    received_at: p.received_at,
                    deadline: deadline_millis(p.deadline, Instant::now(), now_millis()),
                    deny_token_hash: b64_encode(&p.deny_token_hash),
                    delivered: p.delivered,
                    outcome: p.outcome.borrow().clone(),
                    boot_started: p.boot_started,
                    returning: p.returning,
                };
                match serde_json::to_vec(&stored) {
                    Ok(data) => write_atomic(&request_path, &data).await,
                    Err(e) => Err(std::io::Error::other(e)),
                }
            }
            (Ok(()), None) => remove_file(&request_path).await,
        };
        result.map_err(|e| {
            eprintln!(
                "Error occured attempting to save a boot machine\n  e={e:?}\n  machine={machine_id}"
            );
            BootError::Io("failed to save".into())
        })
    }

    async fn save_all(&self, inner: &Inner, machine_ids: Vec<String>) {
        for id in machine_ids {
            let _ = self.save(inner, &id).await;
        }
    }

    /// Expires what's due; for a periodic task.
    pub async fn sweep(&self) {
        self.sweep_at(Instant::now()).await;
    }

    pub async fn sweep_at(&self, now: Instant) {
        let mut inner = self.inner.lock().await;
        let changed = inner.sweep(now);
        self.save_all(&inner, changed).await;
    }

    pub async fn machines(&self, owner: &str) -> Vec<MachineInfo> {
        let inner = self.inner.lock().await;
        let mut list: Vec<MachineInfo> = inner
            .machines
            .values()
            .filter(|m| m.owner == owner)
            .map(|m| MachineInfo {
                policy: m.policy.clone(),
                created_at: m.created_at,
                updated_at: m.updated_at,
            })
            .collect();
        list.sort_by(|a, b| a.policy.machine_id.cmp(&b.policy.machine_id));
        list
    }

    pub async fn audit_log(
        &self,
        owner: &str,
        machine_id: &str,
    ) -> Result<Vec<AuditEntry>, BootError> {
        let inner = self.inner.lock().await;
        match inner.machines.get(machine_id) {
            Some(m) if m.owner == owner => Ok(m.audit.iter().cloned().collect()),
            _ => Err(BootError::NotFound),
        }
    }

    /// Registers a machine, or updates the owner's registration of it.
    pub async fn register(&self, owner: &str, policy: MachinePolicy) -> Result<(), BootError> {
        policy
            .check()
            .map_err(|e| BootError::Invalid(e.to_string()))?;
        let mut inner = self.inner.lock().await;
        let now = now_millis();
        let id = policy.machine_id.clone();
        let owned = inner.machines.values().filter(|m| m.owner == owner).count();
        let total = inner.machines.len();
        match inner.machines.get_mut(&id) {
            Some(machine) if machine.owner != owner => return Err(BootError::Taken),
            Some(machine) => {
                machine.policy = policy;
                machine.updated_at = now;
                audit(machine, AuditEvent::Updated, None, None, None);
            }
            None => {
                if owned >= MAX_MACHINES_PER_USER || total >= MAX_MACHINES {
                    return Err(BootError::TooMany);
                }
                let mut machine = Machine {
                    owner: owner.to_string(),
                    policy,
                    created_at: now,
                    updated_at: now,
                    audit: VecDeque::new(),
                    boot: None,
                };
                audit(&mut machine, AuditEvent::Registered, None, None, None);
                inner.machines.insert(id.clone(), machine);
            }
        }
        self.save(&inner, &id).await
    }

    pub async fn unregister(&self, owner: &str, machine_id: &str) -> Result<(), BootError> {
        let mut inner = self.inner.lock().await;
        match inner.machines.get(machine_id) {
            Some(m) if m.owner == owner => {}
            _ => return Err(BootError::NotFound),
        }
        inner.machines.remove(machine_id);
        inner.challenges.retain(|_, c| c.machine_id != machine_id);
        // (kept in memory for a while, so a waiting machine hears why)
        let now = Instant::now();
        for pending in inner.requests.values_mut() {
            if pending.machine_id == machine_id && *pending.outcome.borrow() == Outcome::Pending {
                pending.outcome.send_replace(Outcome::Denied {
                    reason: "the machine was removed".into(),
                });
                pending.deadline = now + ANSWERED_TTL;
            }
        }
        self.save(&inner, machine_id).await
    }

    /// A new nonce for `machine_id`.
    pub async fn challenge(
        &self,
        machine_id: &str,
        ip: Option<String>,
    ) -> Result<String, BootError> {
        let mut inner = self.inner.lock().await;
        let now = Instant::now();
        let changed = inner.sweep(now);
        self.save_all(&inner, changed).await;
        if !inner.machines.contains_key(machine_id) {
            return Err(BootError::NotFound);
        }
        let mine: Vec<(&String, &Challenge)> = inner
            .challenges
            .iter()
            .filter(|(_, c)| c.machine_id == machine_id)
            .collect();
        if mine.len() >= MAX_CHALLENGES_PER_MACHINE {
            // the oldest nonce of the address with the most
            let mut per_ip: HashMap<&Option<String>, usize> = HashMap::new();
            for (_, c) in &mine {
                *per_ip.entry(&c.ip).or_default() += 1;
            }
            let busiest = per_ip
                .into_iter()
                .max_by_key(|(_, n)| *n)
                .map(|(ip, _)| ip.clone());
            let victim = mine
                .iter()
                .filter(|(_, c)| Some(&c.ip) == busiest.as_ref())
                .min_by_key(|(_, c)| c.issued)
                .map(|(nonce, _)| (*nonce).clone());
            if let Some(victim) = victim {
                inner.challenges.remove(&victim);
            }
        }
        if inner.challenges.len() >= MAX_CHALLENGES {
            let oldest = inner
                .challenges
                .iter()
                .min_by_key(|(_, c)| c.issued)
                .map(|(nonce, _)| nonce.clone());
            if let Some(oldest) = oldest {
                inner.challenges.remove(&oldest);
            }
        }
        let nonce = b64_encode(&random_bytes::<32>());
        inner.challenges.insert(
            nonce.clone(),
            Challenge {
                machine_id: machine_id.to_string(),
                ip,
                issued: now,
            },
        );
        Ok(nonce)
    }

    /// Checks a machine's request and, if it passes, holds it for the owner
    /// (replacing any other request of the machine's).
    pub async fn request(
        &self,
        request: ReleaseRequest,
        ip: Option<String>,
    ) -> Result<Accepted, BootError> {
        let mut inner = self.inner.lock().await;
        let now = Instant::now();
        let changed = inner.sweep(now);
        self.save_all(&inner, changed).await;
        let machine_id = request.machine_id.clone();
        // the nonce is used up whatever happens next
        let challenge = inner.challenges.remove(&request.nonce);
        let Some(machine) = inner.machines.get_mut(&machine_id) else {
            return Err(BootError::NotFound);
        };
        let ip_ref = ip.as_deref();
        let error = match challenge {
            None => Some("unknown or expired nonce".to_string()),
            Some(c) if c.machine_id != machine_id => {
                Some("the nonce is for another machine".to_string())
            }
            Some(_) => None,
        };
        let checked = match error {
            Some(reason) => Err(reason),
            None => check_request(&machine.policy, &request).map_err(|e| e.to_string()),
        };
        let attestation = match checked {
            Ok(a) => a,
            Err(reason) => {
                audit(
                    machine,
                    AuditEvent::Refused,
                    ip_ref,
                    Some(&request.nonce),
                    Some(reason.clone()),
                );
                self.save(&inner, &machine_id).await?;
                return Err(BootError::Refused(reason));
            }
        };
        let nonce = request.nonce.clone();
        let now_ms = now_millis();

        // which boot it is: the TPM's reset count changes at every boot, and
        // its clock counts the time the machine has been on (the server's
        // clock isn't involved). Only equality of reset counts means
        // anything: a TPM obfuscates them for keys outside its endorsement
        // hierarchy (the same way for a key), and clearing it starts them
        // over, so a clock that went back is a new boot too.
        let (mut boot, returning) = match &machine.boot {
            Some(boot)
                if boot.reset_count == attestation.reset_count
                    && attestation.clock >= boot.first_clock =>
            {
                (boot.clone(), true)
            }
            _ => (
                BootSession {
                    reset_count: attestation.reset_count,
                    first_clock: attestation.clock,
                    first_seen: now_ms,
                    notified_at: None,
                },
                false,
            ),
        };
        let elapsed = Duration::from_millis(attestation.clock.saturating_sub(boot.first_clock));
        if elapsed >= BOOT_WINDOW {
            let reason = format!(
                "this boot first asked {} ago, more than {} h: restart the machine to ask again",
                hours_minutes(elapsed),
                BOOT_WINDOW.as_secs() / 3600
            );
            audit(
                machine,
                AuditEvent::Refused,
                ip_ref,
                Some(&nonce),
                Some(reason.clone()),
            );
            self.save(&inner, &machine_id).await?;
            return Err(BootError::TooLate(reason));
        }
        let pcrs = match &attestation.matched_set {
            Some(set) => format!("PCRs match \"{set}\""),
            None => "PCRs match no approved set".to_string(),
        };
        audit(
            machine,
            AuditEvent::Request,
            ip_ref,
            Some(&nonce),
            Some(if returning {
                format!(
                    "{pcrs}; back in the same boot, {} after its first request",
                    hours_minutes(elapsed)
                )
            } else {
                pcrs
            }),
        );
        // the owner is told about a new boot, and about a machine back in
        // the same boot at most every `RETURN_NOTICE_INTERVAL` (kept with
        // the boot, so a restart of the server doesn't tell them again)
        let notify = !returning
            || boot.notified_at.is_none_or(|last| {
                now_ms < last || Duration::from_millis(now_ms - last) >= RETURN_NOTICE_INTERVAL
            });
        if notify {
            boot.notified_at = Some(now_ms);
        }
        machine.boot = Some(boot.clone());
        let owner = machine.owner.clone();
        // a request signed for an older nonce (from an earlier boot, held up
        // on its way) can't replace this one
        inner.challenges.retain(|_, c| c.machine_id != machine_id);

        // a machine waits on one request at a time: others are over
        let others: Vec<String> = inner
            .requests
            .iter()
            .filter(|(_, p)| p.machine_id == machine_id)
            .map(|(n, _)| n.clone())
            .collect();
        for other in others {
            if let Some(pending) = inner.requests.remove(&other) {
                let open = pending.open();
                // (tells a check-in waiting on it)
                pending.outcome.send_replace(Outcome::Expired);
                if open && let Some(machine) = inner.machines.get_mut(&machine_id) {
                    audit(
                        machine,
                        AuditEvent::Expired,
                        None,
                        Some(&other),
                        Some("replaced by a newer request".into()),
                    );
                }
            }
        }

        let deny_token = random_bytes::<32>();
        let notification = BootNotification {
            type_: "boot-request",
            owner: owner.clone(),
            machine_id: machine_id.clone(),
            nonce: nonce.clone(),
            time: now_ms,
            ip: ip.clone(),
            matched_set: attestation.matched_set.clone(),
            returning,
            boot_started: boot.first_seen,
            deny_token: b64_encode(&deny_token),
        };
        let challenge = random_bytes::<CHALLENGE_SIZE>();
        inner.requests.insert(
            nonce,
            Pending {
                machine_id: machine_id.clone(),
                owner,
                request,
                attestation,
                ip,
                received_at: now_ms,
                deadline: now + (BOOT_WINDOW - elapsed),
                deny_token_hash: Sha256::digest(deny_token).into(),
                delivered: false,
                outcome: watch::channel(Outcome::Pending).0,
                checked_in: now,
                challenge,
                boot_started: boot.first_seen,
                returning,
            },
        );
        self.save(&inner, &machine_id).await?;
        Ok(Accepted {
            notification,
            notify,
            challenge: b64_encode(&challenge),
        })
    }

    /// The owner's requests: waiting ones, and recently answered ones.
    pub async fn requests(&self, owner: &str) -> Vec<RequestInfo> {
        let mut inner = self.inner.lock().await;
        let now = Instant::now();
        let changed = inner.sweep(now);
        self.save_all(&inner, changed).await;
        let mut list: Vec<RequestInfo> = inner
            .requests
            .iter()
            .filter(|(_, p)| p.owner == owner)
            .map(|(nonce, p)| RequestInfo {
                machine_id: p.machine_id.clone(),
                nonce: nonce.clone(),
                received_at: p.received_at,
                ip: p.ip.clone(),
                expires_in_secs: p.deadline.saturating_duration_since(now).as_secs(),
                checked_in_secs_ago: now.saturating_duration_since(p.checked_in).as_secs(),
                boot_started: p.boot_started,
                returning: p.returning,
                outcome: p.outcome.borrow().clone(),
                request: p.request.clone(),
                attestation: p.attestation.clone(),
            })
            .collect();
        list.sort_by_key(|r| std::cmp::Reverse(r.received_at));
        list
    }

    /// Passes on the owner's answer, after checking it's signed by the
    /// machine's release key and is for this request.
    pub async fn approve(
        &self,
        owner: &str,
        nonce: &str,
        response: ReleaseResponse,
    ) -> Result<(), BootError> {
        let mut inner = self.inner.lock().await;
        let now = Instant::now();
        let changed = inner.sweep(now);
        self.save_all(&inner, changed).await;
        let Inner {
            machines, requests, ..
        } = &mut *inner;
        let Some(pending) = requests.get_mut(nonce).filter(|p| p.owner == owner) else {
            return Err(BootError::NotFound);
        };
        if *pending.outcome.borrow() != Outcome::Pending {
            return Err(BootError::Closed);
        }
        let Some(machine) = machines.get_mut(&pending.machine_id) else {
            return Err(BootError::NotFound);
        };
        let vk = b64_decode_pub(&machine.policy.vk_public_key)
            .map_err(|e| BootError::Invalid(e.to_string()))?;
        verify_response(&vk, &pending.request, &response)
            .map_err(|e| BootError::Invalid(e.to_string()))?;
        pending.outcome.send_replace(Outcome::Approved { response });
        pending.deadline = now + ANSWERED_TTL;
        audit(machine, AuditEvent::Approved, None, Some(nonce), None);
        let machine_id = pending.machine_id.clone();
        self.save(&inner, &machine_id).await
    }

    fn deny_pending(
        inner: &mut Inner,
        nonce: &str,
        reason: String,
        via: &str,
        now: Instant,
    ) -> Result<String, BootError> {
        let Inner {
            machines, requests, ..
        } = inner;
        let pending = requests.get_mut(nonce).ok_or(BootError::NotFound)?;
        if *pending.outcome.borrow() != Outcome::Pending {
            return Err(BootError::Closed);
        }
        pending.outcome.send_replace(Outcome::Denied {
            reason: reason.clone(),
        });
        pending.deadline = now + ANSWERED_TTL;
        if let Some(machine) = machines.get_mut(&pending.machine_id) {
            let detail = if reason.is_empty() {
                via.to_string()
            } else {
                format!("{via}: {reason}")
            };
            audit(machine, AuditEvent::Denied, None, Some(nonce), Some(detail));
        }
        Ok(pending.machine_id.clone())
    }

    pub async fn deny(&self, owner: &str, nonce: &str, reason: &str) -> Result<(), BootError> {
        let mut inner = self.inner.lock().await;
        let now = Instant::now();
        let changed = inner.sweep(now);
        self.save_all(&inner, changed).await;
        if !inner.requests.get(nonce).is_some_and(|p| p.owner == owner) {
            return Err(BootError::NotFound);
        }
        let machine_id =
            Self::deny_pending(&mut inner, nonce, clean_reason(reason), "by the owner", now)?;
        self.save(&inner, &machine_id).await
    }

    /// Denies the request a notification's deny token is for.
    pub async fn deny_with_token(&self, token: &str) -> Result<(), BootError> {
        let token: [u8; 32] = b64_decode_pub(token)
            .ok()
            .and_then(|t| t.try_into().ok())
            .ok_or(BootError::NotFound)?;
        let token_hash: [u8; 32] = Sha256::digest(token).into();
        let mut inner = self.inner.lock().await;
        let now = Instant::now();
        let changed = inner.sweep(now);
        self.save_all(&inner, changed).await;
        let mut found = None;
        for (nonce, pending) in &inner.requests {
            if bool::from(pending.deny_token_hash.ct_eq(&token_hash)) {
                found = Some(nonce.clone());
            }
        }
        let nonce = found.ok_or(BootError::NotFound)?;
        let machine_id = Self::deny_pending(
            &mut inner,
            &nonce,
            String::new(),
            "from a notification",
            now,
        )?;
        self.save(&inner, &machine_id).await
    }

    /// A machine checking in while it waits: `signature` is its check-in
    /// key's signature of `challenge` (both base64url). If it's the latest
    /// challenge, the request stays, and the answer comes back once there
    /// is one or after `wait`. `NotFound` means the request is gone (the
    /// machine should ask again).
    pub async fn check_in(
        &self,
        nonce: &str,
        challenge: &str,
        signature: &str,
        wait: Duration,
        ip: Option<String>,
    ) -> Result<CheckIn, BootError> {
        let (mut receiver, wait, next) = {
            let mut inner = self.inner.lock().await;
            let now = Instant::now();
            let changed = inner.sweep(now);
            self.save_all(&inner, changed).await;
            let pending = inner.requests.get(nonce).ok_or(BootError::NotFound)?;
            let signed = b64_decode_pub(challenge)
                .ok()
                .filter(|c| c.len() == CHALLENGE_SIZE)
                .zip(b64_decode_pub(signature).ok())
                .filter(|(c, s)| verify_check_in(&pending.request, c, s).is_ok())
                .map(|(c, _)| c);
            let Some(signed) = signed else {
                let machine_id = pending.machine_id.clone();
                let reason = "a check-in not signed by the request's check-in key";
                if let Some(machine) = inner.machines.get_mut(&machine_id) {
                    audit(
                        machine,
                        AuditEvent::Refused,
                        ip.as_deref(),
                        Some(nonce),
                        Some(reason.into()),
                    );
                }
                self.save(&inner, &machine_id).await?;
                return Err(BootError::Refused(reason.into()));
            };
            let pending = inner.requests.get_mut(nonce).ok_or(BootError::NotFound)?;
            if !bool::from(signed.ct_eq(&pending.challenge)) {
                return Ok(CheckIn::Stale {
                    challenge: b64_encode(&pending.challenge),
                });
            }
            pending.checked_in = now;
            pending.challenge = random_bytes();
            let wait = if *pending.outcome.borrow() == Outcome::Pending {
                wait.min(pending.deadline.saturating_duration_since(now))
            } else {
                Duration::ZERO
            };
            (
                pending.outcome.subscribe(),
                wait,
                b64_encode(&pending.challenge),
            )
        };
        let _ = tokio::time::timeout(wait, receiver.wait_for(|o| *o != Outcome::Pending)).await;
        let outcome = receiver.borrow().clone();
        let mut inner = self.inner.lock().await;
        let Inner {
            machines, requests, ..
        } = &mut *inner;
        // (replaced by a newer request while it waited: that one is what the
        // machine waits on now)
        let Some(pending) = requests.get_mut(nonce) else {
            return Err(BootError::NotFound);
        };
        if matches!(outcome, Outcome::Approved { .. }) && !pending.delivered {
            pending.delivered = true;
            let machine_id = pending.machine_id.clone();
            if let Some(machine) = machines.get_mut(&machine_id) {
                audit(
                    machine,
                    AuditEvent::Delivered,
                    ip.as_deref(),
                    Some(nonce),
                    None,
                );
            }
            let _ = self.save(&inner, &machine_id).await;
        }
        Ok(CheckIn::Answer {
            outcome,
            challenge: next,
        })
    }
}
