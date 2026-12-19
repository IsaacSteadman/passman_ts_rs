// Deployment binding is provisioned locally, never inferred from a vault name.
// The server sees the first inner frame only. Its signature is checked as
// part of the shared version before any of these authorization checks.
use super::{
    base::AppState,
    shared_vaults::{UserParams, authenticate},
};
use crate::{rate_limit::ServerPassRejected, shared_vaults::VaultState};
use actix_web::{HttpRequest, HttpResponse, get, web};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use passman_crypto::sharing::{RecordBody, VersionBody, decode_frames};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

#[derive(Deserialize)]
struct Enrollment {
    id: String,
    expires: u64,
    digest: Vec<u8>,
    signer: [u8; 32],
}

async fn binding(app: &AppState) -> Result<Option<Enrollment>, HttpResponse> {
    let path = app.server_data_dir.join(".infrastructure");
    match tokio::fs::read(path).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| HttpResponse::InternalServerError().finish()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(HttpResponse::InternalServerError().finish()),
    }
}

impl Enrollment {
    fn pending(&self, app: &AppState) -> bool {
        self.expires
            > SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
            && app.shared_vaults.lookup(&self.id).is_none()
    }
}

#[get("/infrastructure/enrollment")]
pub async fn status(
    app: web::Data<AppState>,
    query: web::Query<UserParams>,
    req: HttpRequest,
) -> HttpResponse {
    if let Err(e) = authenticate(&app, &req, &query).await {
        return e;
    }
    let entry = match binding(&app).await {
        Ok(o) => o,
        Err(e) => return e,
    };
    let pending = entry.filter(|b| b.pending(&app));
    let signer = pending
        .as_ref()
        .and_then(|b| passman_crypto::sharing::identity_bundle(&b.signer).ok())
        .map(|s| URL_SAFE_NO_PAD.encode(s));
    HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .json(serde_json::json!({"pending":pending.is_some(), "signer":signer}))
}

fn denied() -> HttpResponse {
    HttpResponse::Forbidden().json(serde_json::json!({"type":"E_INFRA","message":"Infrastructure enrollment or configuration change refused."}))
}

#[derive(Deserialize, serde::Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Config {
    #[serde(default)]
    pub recipient: String,
    #[serde(default)]
    pub upload: bool,
    interval_hours: u8,
    cloud: String,
    tenant: String,
    drive: String,
    folder: String,
    writer_id: String,
    writer_secret: String,
}
pub(crate) fn config(wire: &[u8]) -> Result<Config, HttpResponse> {
    let outer = decode_frames(wire, 4).map_err(|_| denied())?;
    let parts = decode_frames(outer[2], 2).map_err(|_| denied())?;
    let c: Config = serde_json::from_slice(parts[0]).map_err(|_| denied())?;
    if c.upload
        && [
            &c.recipient,
            &c.tenant,
            &c.drive,
            &c.folder,
            &c.writer_id,
            &c.writer_secret,
        ]
        .iter()
        .any(|s| s.is_empty())
    {
        return Err(denied());
    }
    if !c.recipient.is_empty() {
        let bundle = URL_SAFE_NO_PAD.decode(&c.recipient).map_err(|_| denied())?;
        passman_crypto::sharing::check_bundle(&bundle).map_err(|_| denied())?;
    }
    if !(1..=6).contains(&c.interval_hours)
        || parts[1].len() < 40
        || parts[0].len() > 16384
        || !matches!(
            c.cloud.as_str(),
            "commercial" | "gcc-high" | "dod" | "china"
        )
    {
        return Err(denied());
    }
    Ok(c)
}

pub async fn authorize_create(
    app: &AppState,
    req: &HttpRequest,
    record: &RecordBody,
    version: &VersionBody,
    wire: &[u8],
) -> Result<(), HttpResponse> {
    let entry = binding(app).await?;
    let reserved = entry.filter(|e| e.id == record.vault_id);
    if version.v == 1 {
        return if reserved.is_some() {
            Err(denied())
        } else {
            Ok(())
        };
    }
    let token = req
        .headers()
        .get("x-passman-enrollment")
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    let digest = Sha256::digest(token);
    if !reserved.is_some_and(|e| e.pending(app) && e.digest.ct_eq(&digest[..]).into()) {
        let mut response = denied();
        response.extensions_mut().insert(ServerPassRejected);
        return Err(response);
    }
    if record.members.len() != 1 || !record.members[0].manage || !record.members[0].write {
        return Err(denied());
    }
    config(wire)?;
    Ok(())
}

pub async fn authorize_change(
    app: &AppState,
    state: &VaultState,
    record: &RecordBody,
    version: &VersionBody,
    wire: &[u8],
) -> Result<(), HttpResponse> {
    if version.v != state.version.v {
        return Err(denied());
    }
    if version.v == 1 {
        return Ok(());
    }
    if !binding(app).await?.is_some_and(|b| b.id == record.vault_id)
        || !record
            .members
            .iter()
            .any(|m| m.write && m.manage && !state.meta.leaving.contains_key(&m.username))
        || record.members.iter().any(|m| m.manage && !m.write)
    {
        return Err(denied());
    }
    let new = config(wire)?;
    let author = state.record.member(&version.author).ok_or_else(denied)?;
    {
        let old_wire = tokio::fs::read(app.shared_vaults.current_path(&record.vault_id))
            .await
            .map_err(|_| denied())?;
        let mut old = config(&old_wire)?;
        old.interval_hours = new.interval_hours;
        if (!author.manage && old != new) || (!old.recipient.is_empty() && new.recipient.is_empty())
        {
            return Err(denied());
        }
    }
    Ok(())
}

pub(crate) async fn interval(app: &AppState) -> Option<u8> {
    let Some(entry) = binding(app).await.ok()? else {
        return Some(6);
    };
    let Some((lock, _)) = app.shared_vaults.lookup(&entry.id) else {
        return Some(6);
    };
    let _state = lock.read().await;
    let wire = tokio::fs::read(app.shared_vaults.current_path(&entry.id))
        .await
        .ok()?;
    Some(config(&wire).ok()?.interval_hours)
}

#[derive(serde::Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Progress {
    state: String,
    updated: u64,
    verified: Option<u64>,
    failed_since: Option<u64>,
}

async fn progress() -> anyhow::Result<Progress> {
    let Some(dir) = std::env::var_os("PASSMAN_CAPTURE_DIR") else {
        return Ok(Progress::default());
    };
    let path = std::path::PathBuf::from(dir).join("backup-status.json");
    match tokio::fs::read(path).await {
        Ok(data) => Ok(serde_json::from_slice(&data)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Progress::default()),
        Err(e) => Err(e.into()),
    }
}

pub(crate) async fn report(app: &AppState, dir: &std::path::Path, code: u8) -> anyhow::Result<()> {
    let state = match code {
        1 => "collecting",
        2 => "uploading",
        3 => "uploaded",
        4 => "integrity verified",
        5 => "failed",
        6 => "local only",
        _ => anyhow::bail!("unknown backup status"),
    };
    let mut p = progress().await?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let notify = code == 5 && p.failed_since.is_none();
    if code == 5 {
        p.failed_since.get_or_insert(now);
    }
    if code == 4 {
        p.verified = Some(now);
    }
    if matches!(code, 4 | 6) {
        p.failed_since = None;
    }
    p.updated = now;
    p.state = state.to_owned();
    crate::shared_vaults::write_atomic(&dir.join("backup-status.json"), &serde_json::to_vec(&p)?)
        .await?;
    if notify
        && let Ok(Some(b)) = binding(app).await
        && let Some((lock, _)) = app.shared_vaults.lookup(&b.id)
    {
        let users = {
            let vault = lock.read().await;
            vault
                .record
                .members
                .iter()
                .filter(|m| vault.is_member(&m.username))
                .map(|m| m.username.clone())
                .collect::<Vec<_>>()
        };
        for user in users {
            app.push
                .notify(&user, None, &serde_json::json!({"type":"backup-failed"}))
                .await;
        }
    }
    Ok(())
}

#[get("/infrastructure/backup-status")]
pub async fn backup_status(
    app: web::Data<AppState>,
    query: web::Query<UserParams>,
    req: HttpRequest,
) -> HttpResponse {
    if let Err(e) = authenticate(&app, &req, &query).await {
        return e;
    }
    let Ok(Some(b)) = binding(&app).await else {
        return denied();
    };
    let Some((_, summary)) = app.shared_vaults.lookup(&b.id) else {
        return denied();
    };
    if summary.member(&query.username).is_none() {
        return denied();
    }
    match progress().await {
        Ok(p) => HttpResponse::Ok()
            .insert_header(("Cache-Control", "no-store"))
            .json(p),
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}
