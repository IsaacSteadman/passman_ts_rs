//! Boot key release for machines like RM4A's (see docs/boot-release.md).
//!
//! A machine's initramfs asks for its disk key: it gets a nonce
//! (`challenge`), then sends a request signed by its device key with a TPM
//! quote bound to the nonce and its one-time key (`request`), then waits for
//! the answer (`result`). The server checks the request against the machine's
//! registration and tells the owner (push notification, and the list of
//! requests in the app). The owner's browser checks the request again
//! against the copy in their vault and, if they approve, encrypts the disk
//! key to the one-time key and signs the answer with the vault's release
//! key; the server checks that signature and hands the answer over.
//!
//! The server never sees a disk key or a release key: it can refuse or
//! delay a boot, never unlock a disk.
//!
//! Registrations, each machine's audit log and its requests are kept in
//! `server_data/.boot/machines/<machine id>.json`, so a restart (a deploy,
//! a backup) doesn't cut off a machine that's waiting; nonces only in memory
//! (a machine that loses one asks for another).

use crate::shared_vaults::{create_private_dir, sync_parent, write_atomic};
use passman_crypto::boot::{
    Attestation, MachinePolicy, ReleaseRequest, ReleaseResponse, check_request, valid_machine_id,
    verify_response,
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
/// How long the owner has to answer a request: a machine that has powered
/// on can be given its keys for up to 72 hours.
pub const REQUEST_TTL: Duration = Duration::from_secs(72 * 60 * 60);
/// How long an answer stays available to the machine.
pub const ANSWERED_TTL: Duration = Duration::from_secs(5 * 60);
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

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AuditEvent {
    Registered,
    Updated,
    /// A request passed the checks and is waiting for the owner.
    Request,
    /// A request failed the checks (forged, replayed, or for another key).
    Refused,
    Approved,
    Denied,
    /// Not answered in time, or replaced by a newer request.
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
    /// Until the owner answers, when it expires; after, when it's forgotten.
    deadline: Instant,
    /// SHA-256 of the notification's deny token (only the notification has
    /// the token, so a copy of the data can't deny anything).
    deny_token_hash: [u8; 32],
    delivered: bool,
    outcome: watch::Sender<Outcome>,
}

/// A request as kept in its machine's file.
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
}

/// A machine's file. Releases before requests were kept read it as a
/// `Machine` (which ignores `requests`), so rolling back still works.
#[derive(Serialize)]
struct MachineFile<'a> {
    #[serde(flatten)]
    machine: &'a Machine,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    requests: Vec<StoredRequest>,
}

/// A machine file's requests (its registration is read as a `Machine`:
/// serde's flatten can't read the PCR maps' number keys). Read one by one:
/// one that can't be read is dropped (its machine asks again) rather than
/// keeping the server from starting.
#[derive(Deserialize)]
struct LoadedRequests {
    #[serde(default)]
    requests: Vec<serde_json::Value>,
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
    /// Lets the notification deny the request without unlocking the vault.
    pub deny_token: String,
}

#[derive(Debug, PartialEq)]
pub enum BootError {
    NotFound,
    /// Someone else's machine id.
    Taken,
    TooMany,
    Invalid(String),
    /// The request failed the checks.
    Refused(String),
    /// Already answered or expired.
    Closed,
    Io(String),
}

struct Inner {
    machines: HashMap<String, Machine>,
    challenges: HashMap<String, Challenge>,
    requests: HashMap<String, Pending>,
}

pub struct BootRegistry {
    dir: PathBuf,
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

impl Inner {
    /// Drops used-up nonces, expires unanswered requests and forgets old
    /// answers; returns the machines whose file changed.
    fn sweep(&mut self, now: Instant) -> Vec<String> {
        self.challenges
            .retain(|_, c| now.duration_since(c.issued) < CHALLENGE_TTL);
        let mut changed = Vec::new();
        let mut forget = Vec::new();
        for (nonce, pending) in self.requests.iter_mut() {
            if now < pending.deadline {
                continue;
            }
            if *pending.outcome.borrow() == Outcome::Pending {
                pending.outcome.send_replace(Outcome::Expired);
                pending.deadline = now + ANSWERED_TTL;
                if let Some(machine) = self.machines.get_mut(&pending.machine_id) {
                    audit(
                        machine,
                        AuditEvent::Expired,
                        None,
                        Some(nonce),
                        Some("not answered in time".into()),
                    );
                    changed.push(pending.machine_id.clone());
                }
            } else {
                forget.push(nonce.clone());
                changed.push(pending.machine_id.clone());
            }
        }
        for nonce in forget {
            self.requests.remove(&nonce);
        }
        changed.sort();
        changed.dedup();
        changed
    }
}

impl BootRegistry {
    pub async fn load(dir: &Path) -> anyhow::Result<Self> {
        create_private_dir(dir).await?;
        let dir = dir.join("machines");
        create_private_dir(&dir).await?;
        let mut machines = HashMap::new();
        let mut requests = HashMap::new();
        let (now, now_ms) = (Instant::now(), now_millis());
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
            let read_error = |e: serde_json::Error| anyhow::anyhow!("{:?}: {e}", entry.path());
            let machine: Machine = serde_json::from_slice(&data).map_err(read_error)?;
            let loaded: LoadedRequests = serde_json::from_slice(&data).map_err(read_error)?;
            for value in loaded.requests {
                let stored: StoredRequest = match serde_json::from_value(value) {
                    Ok(stored) => stored,
                    Err(e) => {
                        eprintln!("Dropped a boot request of {id} that can't be read: {e}");
                        continue;
                    }
                };
                let Some(deny_token_hash) = b64_decode_pub(&stored.deny_token_hash)
                    .ok()
                    .and_then(|h| <[u8; 32]>::try_from(h).ok())
                else {
                    eprintln!("Dropped a boot request of {id} that can't be read: bad token hash");
                    continue;
                };
                let cap = if stored.outcome == Outcome::Pending {
                    REQUEST_TTL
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
                    },
                );
            }
            machines.insert(id.to_string(), machine);
        }
        Ok(Self {
            dir,
            inner: Mutex::new(Inner {
                machines,
                challenges: HashMap::new(),
                requests,
            }),
        })
    }

    async fn save(&self, inner: &Inner, machine_id: &str) -> Result<(), BootError> {
        let path = self.dir.join(format!("{machine_id}.json"));
        let result = match inner.machines.get(machine_id) {
            Some(machine) => {
                let (now, now_ms) = (Instant::now(), now_millis());
                let mut requests: Vec<StoredRequest> = inner
                    .requests
                    .iter()
                    .filter(|(_, p)| p.machine_id == machine_id)
                    .map(|(nonce, p)| StoredRequest {
                        nonce: nonce.clone(),
                        request: p.request.clone(),
                        attestation: p.attestation.clone(),
                        ip: p.ip.clone(),
                        received_at: p.received_at,
                        deadline: deadline_millis(p.deadline, now, now_ms),
                        deny_token_hash: b64_encode(&p.deny_token_hash),
                        delivered: p.delivered,
                        outcome: p.outcome.borrow().clone(),
                    })
                    .collect();
                requests.sort_by(|a, b| (a.received_at, &a.nonce).cmp(&(b.received_at, &b.nonce)));
                let data = serde_json::to_vec(&MachineFile { machine, requests })
                    .map_err(|e| BootError::Io(e.to_string()))?;
                write_atomic(&path, &data).await
            }
            // (a removed machine must stay removed after a power cut)
            None => match tokio::fs::remove_file(&path).await {
                Ok(()) => sync_parent(&path).await,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                other => other,
            },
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
        let mut inner = self.inner.lock().await;
        let changed = inner.sweep(Instant::now());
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
        let now = Instant::now();
        let mut inner = self.inner.lock().await;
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
    /// (replacing any earlier one from the machine still waiting), and
    /// returns what to tell them.
    pub async fn request(
        &self,
        request: ReleaseRequest,
        ip: Option<String>,
    ) -> Result<BootNotification, BootError> {
        let now = Instant::now();
        let mut inner = self.inner.lock().await;
        let changed = inner.sweep(now);
        self.save_all(&inner, changed).await;
        let machine_id = request.machine_id.clone();
        // the nonce is used up whatever happens next
        let challenge = inner.challenges.remove(&request.nonce);
        let Some(machine) = inner.machines.get_mut(&machine_id) else {
            return Err(BootError::NotFound);
        };
        let ip_ref = ip.as_deref();
        let refuse = |machine: &mut Machine, reason: String| {
            audit(
                machine,
                AuditEvent::Refused,
                ip_ref,
                Some(&request.nonce),
                Some(reason.clone()),
            );
            BootError::Refused(reason)
        };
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
                let e = refuse(machine, reason);
                self.save(&inner, &machine_id).await?;
                return Err(e);
            }
        };
        let nonce = request.nonce.clone();
        audit(
            machine,
            AuditEvent::Request,
            ip_ref,
            Some(&nonce),
            Some(match &attestation.matched_set {
                Some(set) => format!("PCRs match \"{set}\""),
                None => "PCRs match no approved set".to_string(),
            }),
        );
        let owner = machine.owner.clone();
        // a machine boots once at a time: earlier unanswered requests are stale
        let mut superseded = Vec::new();
        for (other, pending) in inner.requests.iter_mut() {
            if pending.machine_id == machine_id && *pending.outcome.borrow() == Outcome::Pending {
                pending.outcome.send_replace(Outcome::Expired);
                pending.deadline = now + ANSWERED_TTL;
                superseded.push(other.clone());
            }
        }
        if let Some(machine) = inner.machines.get_mut(&machine_id) {
            for other in superseded {
                audit(
                    machine,
                    AuditEvent::Expired,
                    None,
                    Some(&other),
                    Some("replaced by a newer request".into()),
                );
            }
        }
        let deny_token = random_bytes::<32>();
        let received_at = now_millis();
        let notification = BootNotification {
            type_: "boot-request",
            owner: owner.clone(),
            machine_id: machine_id.clone(),
            nonce: nonce.clone(),
            time: received_at,
            ip: ip.clone(),
            matched_set: attestation.matched_set.clone(),
            deny_token: b64_encode(&deny_token),
        };
        inner.requests.insert(
            nonce,
            Pending {
                machine_id: machine_id.clone(),
                owner,
                request,
                attestation,
                ip,
                received_at,
                deadline: now + REQUEST_TTL,
                deny_token_hash: Sha256::digest(deny_token).into(),
                delivered: false,
                outcome: watch::channel(Outcome::Pending).0,
            },
        );
        self.save(&inner, &machine_id).await?;
        Ok(notification)
    }

    /// The owner's requests: waiting ones, and recently answered ones.
    pub async fn requests(&self, owner: &str) -> Vec<RequestInfo> {
        let now = Instant::now();
        let mut inner = self.inner.lock().await;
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
        let now = Instant::now();
        let mut inner = self.inner.lock().await;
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
        let now = Instant::now();
        let mut inner = self.inner.lock().await;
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
        let now = Instant::now();
        let mut inner = self.inner.lock().await;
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

    /// The answer to the request with this nonce, waiting up to `wait` for
    /// the owner. `None` if there's no such request. `ip` is the asker's.
    pub async fn result(&self, nonce: &str, wait: Duration, ip: Option<String>) -> Option<Outcome> {
        let (mut receiver, wait) = {
            let now = Instant::now();
            let mut inner = self.inner.lock().await;
            let changed = inner.sweep(now);
            self.save_all(&inner, changed).await;
            let pending = inner.requests.get(nonce)?;
            let wait = wait.min(pending.deadline.saturating_duration_since(now));
            (pending.outcome.subscribe(), wait)
        };
        let _ = tokio::time::timeout(wait, receiver.wait_for(|o| *o != Outcome::Pending)).await;
        let mut outcome = receiver.borrow().clone();
        let mut inner = self.inner.lock().await;
        if outcome == Outcome::Pending {
            // it may have expired meanwhile
            let changed = inner.sweep(Instant::now());
            self.save_all(&inner, changed).await;
            outcome = inner.requests.get(nonce)?.outcome.borrow().clone();
        }
        if matches!(outcome, Outcome::Approved { .. }) {
            let Inner {
                machines, requests, ..
            } = &mut *inner;
            if let Some(pending) = requests.get_mut(nonce)
                && !pending.delivered
            {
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
        }
        Some(outcome)
    }
}
