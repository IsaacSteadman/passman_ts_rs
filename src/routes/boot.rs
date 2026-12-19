//! Routes for boot key release (see `crate::boot` and docs/boot-release.md).
//!
//! The machine's routes (`challenge`, `request`, `check-in`) need no
//! account: the machine proves itself with its device key and TPM quote (and
//! its check-ins with the request's check-in key), and gets nothing it can
//! use without the owner's answer. Failed attempts count against the
//! client's address like a wrong password. The owner's routes take the same
//! credentials as their vault's.

use crate::{
    boot::{BootError, CheckIn, MAX_MACHINES_PER_USER},
    rate_limit::{ServerPassRejected, client_ip},
    routes::{
        base::AppState,
        shared_vaults::{UserParams, authenticate},
    },
};
use actix_web::{
    HttpRequest, HttpResponse, Responder, delete, error::JsonPayloadError, get, http::StatusCode,
    post, put, web,
};
use passman_crypto::boot::{MachinePolicy, ReleaseRequest, ReleaseResponse, valid_machine_id};
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;

/// The largest body: a request is about 7 KB, a registration with all its
/// PCR sets about 30 KB.
const MAX_JSON: usize = 64 * 1024;
/// The longest a machine's `result` call waits (under the proxy's timeout).
const MAX_WAIT_SECS: u64 = 55;

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/boot/v1")
            .app_data(
                web::JsonConfig::default()
                    .limit(MAX_JSON)
                    .error_handler(json_error),
            )
            .service(challenge)
            .service(request)
            .service(check_in)
            .service(deny_with_token)
            .service(list_machines)
            .service(put_machine)
            .service(delete_machine)
            .service(audit)
            .service(list_requests)
            .service(approve)
            .service(deny),
    );
}

fn json_error(e: JsonPayloadError, _req: &HttpRequest) -> actix_web::Error {
    let message = match &e {
        JsonPayloadError::Overflow { .. } | JsonPayloadError::OverflowKnownLength { .. } => {
            "the body is too large".to_string()
        }
        other => format!("{other}"),
    };
    actix_web::error::InternalError::from_response(
        e,
        HttpResponse::BadRequest().json(json!({ "type": "E_INVALID", "message": message })),
    )
    .into()
}

fn error(status: StatusCode, type_: &str, message: &str) -> HttpResponse {
    HttpResponse::build(status).json(json!({ "type": type_, "message": message }))
}

/// A failed attempt by an unauthenticated client: counted against its
/// address (`rate_limit::middleware`).
fn rejected(mut response: HttpResponse) -> HttpResponse {
    response.extensions_mut().insert(ServerPassRejected);
    response
}

fn boot_error(e: BootError) -> HttpResponse {
    match e {
        BootError::NotFound => error(StatusCode::NOT_FOUND, "E_NOT_FOUND", "not found"),
        BootError::Taken => error(
            StatusCode::CONFLICT,
            "E_TAKEN",
            "another account has registered a machine with this id",
        ),
        BootError::TooMany => error(
            StatusCode::BAD_REQUEST,
            "E_TOO_MANY",
            &format!("an account may register at most {MAX_MACHINES_PER_USER} machines"),
        ),
        BootError::Invalid(m) => error(StatusCode::BAD_REQUEST, "E_INVALID", &m),
        BootError::Refused(m) => rejected(error(StatusCode::BAD_REQUEST, "E_REFUSED", &m)),
        // (a real machine, just too long after it booted: not a failed attempt)
        BootError::TooLate(m) => error(StatusCode::GONE, "E_TOO_LATE", &m),
        BootError::Closed => error(
            StatusCode::CONFLICT,
            "E_CLOSED",
            "the request was already answered or has expired",
        ),
        BootError::Io(m) => error(StatusCode::INTERNAL_SERVER_ERROR, "E_IO", &m),
    }
}

fn ip_string(req: &HttpRequest) -> Option<String> {
    client_ip(req).map(|ip| ip.to_string())
}

// ── The machine's routes ─────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChallengeBody {
    machine_id: String,
}

#[post("/challenge")]
async fn challenge(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    body: web::Json<ChallengeBody>,
) -> impl Responder {
    if !valid_machine_id(&body.machine_id) {
        return error(StatusCode::BAD_REQUEST, "E_INVALID", "bad machine id");
    }
    match app_state
        .boot
        .challenge(&body.machine_id, ip_string(&req))
        .await
    {
        Ok(nonce) => HttpResponse::Ok().json(json!({
            "nonce": nonce,
            "expiresInSecs": crate::boot::CHALLENGE_TTL.as_secs(),
        })),
        // an unknown machine counts as a failed attempt, so ids can't be
        // listed by guessing
        Err(BootError::NotFound) => rejected(boot_error(BootError::NotFound)),
        Err(e) => boot_error(e),
    }
}

#[post("/request")]
async fn request(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    body: web::Json<ReleaseRequest>,
) -> impl Responder {
    let request = body.into_inner();
    if !valid_machine_id(&request.machine_id) {
        return error(StatusCode::BAD_REQUEST, "E_INVALID", "bad machine id");
    }
    let nonce = request.nonce.clone();
    match app_state.boot.request(request, ip_string(&req)).await {
        Ok(accepted) => {
            if accepted.notify {
                let owner = accepted.notification.owner.clone();
                let notification = serde_json::to_value(&accepted.notification).unwrap_or_default();
                app_state.push.notify(&owner, None, &notification).await;
            }
            HttpResponse::Accepted().json(json!({
                "status": "pending",
                "nonce": nonce,
                "challenge": accepted.challenge,
            }))
        }
        Err(BootError::NotFound) => rejected(boot_error(BootError::NotFound)),
        Err(e) => boot_error(e),
    }
}

#[derive(Deserialize)]
struct WaitParams {
    wait: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckInBody {
    nonce: String,
    challenge: String,
    signature: String,
}

/// A waiting machine checking in, with the request's check-in key's
/// signature of the latest challenge (in the body, so nonces stay out of
/// access logs). Gives the owner's answer, `{"status": "pending" |
/// "approved" | "denied" | "expired", …, "challenge": <the next one>}`,
/// waiting up to `wait` seconds (at most 55) while it's pending; 409 with
/// the latest challenge if it signed an older one; 404 if the request is
/// gone (the machine stopped checking in, or the server lost it), and the
/// machine should ask again.
#[post("/check-in")]
async fn check_in(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    query: web::Query<WaitParams>,
    body: web::Json<CheckInBody>,
) -> impl Responder {
    let wait = Duration::from_secs(query.wait.unwrap_or(MAX_WAIT_SECS).min(MAX_WAIT_SECS));
    let body = body.into_inner();
    match app_state
        .boot
        .check_in(
            &body.nonce,
            &body.challenge,
            &body.signature,
            wait,
            ip_string(&req),
        )
        .await
    {
        Ok(CheckIn::Answer {
            outcome,
            challenge: next,
        }) => {
            let mut answer = serde_json::to_value(&outcome).unwrap_or_default();
            answer["challenge"] = next.into();
            HttpResponse::Ok()
                .insert_header(("Cache-Control", "no-store"))
                .json(answer)
        }
        Ok(CheckIn::Stale { challenge: latest }) => HttpResponse::Conflict().json(json!({
            "type": "E_CHALLENGE",
            "message": "sign the latest challenge",
            "challenge": latest,
        })),
        // (the usual way a machine learns its request is gone: not a
        // failed attempt, and nonces can't be guessed anyway)
        Err(BootError::NotFound) => boot_error(BootError::NotFound),
        Err(e) => boot_error(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenBody {
    token: String,
}

/// Denies a request with the token from its notification (no account
/// needed: the notification's action runs without the vault unlocked).
#[post("/deny-token")]
async fn deny_with_token(
    app_state: web::Data<AppState>,
    body: web::Json<TokenBody>,
) -> impl Responder {
    match app_state.boot.deny_with_token(&body.token).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(BootError::NotFound) => rejected(boot_error(BootError::NotFound)),
        Err(e) => boot_error(e),
    }
}

// ── The owner's routes ───────────────────────────────────────────────────────

#[get("/machines")]
async fn list_machines(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    query: web::Query<UserParams>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    HttpResponse::Ok().json(app_state.boot.machines(&query.username).await)
}

#[put("/machines/{id}")]
async fn put_machine(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    path: web::Path<String>,
    query: web::Query<UserParams>,
    body: web::Json<MachinePolicy>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    let policy = body.into_inner();
    if policy.machine_id != *path {
        return error(
            StatusCode::BAD_REQUEST,
            "E_INVALID",
            "the machine id doesn't match the URL",
        );
    }
    match app_state.boot.register(&query.username, policy).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(e) => boot_error(e),
    }
}

#[delete("/machines/{id}")]
async fn delete_machine(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    path: web::Path<String>,
    query: web::Query<UserParams>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    match app_state.boot.unregister(&query.username, &path).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(e) => boot_error(e),
    }
}

#[get("/machines/{id}/audit")]
async fn audit(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    path: web::Path<String>,
    query: web::Query<UserParams>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    match app_state.boot.audit_log(&query.username, &path).await {
        Ok(entries) => HttpResponse::Ok().json(entries),
        Err(e) => boot_error(e),
    }
}

#[get("/requests")]
async fn list_requests(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    query: web::Query<UserParams>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .json(app_state.boot.requests(&query.username).await)
}

#[post("/requests/{nonce}/approve")]
async fn approve(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    path: web::Path<String>,
    query: web::Query<UserParams>,
    body: web::Json<ReleaseResponse>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    match app_state
        .boot
        .approve(&query.username, &path, body.into_inner())
        .await
    {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(e) => boot_error(e),
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DenyBody {
    #[serde(default)]
    reason: String,
}

#[post("/requests/{nonce}/deny")]
async fn deny(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    path: web::Path<String>,
    query: web::Query<UserParams>,
    body: web::Json<DenyBody>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    match app_state
        .boot
        .deny(&query.username, &path, &body.reason)
        .await
    {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(e) => boot_error(e),
    }
}
