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

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Config {
    #[serde(default)]
    pub recipient: String,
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
