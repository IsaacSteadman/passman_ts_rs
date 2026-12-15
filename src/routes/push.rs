//! Routes for push notification subscriptions (see `crate::push`).

use crate::{
    push::{MAX_SUBSCRIPTIONS_PER_USER, NewSubscription, SubscribeError},
    routes::{
        base::AppState,
        shared_vaults::{UserParams, authenticate},
    },
};
use actix_web::{HttpRequest, HttpResponse, Responder, delete, get, http::StatusCode, post, web};
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/push/v1")
            .app_data(web::JsonConfig::default().limit(16 * 1024))
            .service(vapid)
            .service(list)
            .service(subscribe)
            .service(unsubscribe)
            .service(test),
    );
}

fn error(status: StatusCode, type_: &str, message: &str) -> HttpResponse {
    HttpResponse::build(status).json(json!({ "type": type_, "message": message }))
}

/// The key browsers subscribe with, or that push is off on this server.
#[get("/vapid")]
async fn vapid(app_state: web::Data<AppState>) -> impl Responder {
    HttpResponse::Ok().json(json!({
        "enabled": app_state.push.enabled(),
        "publicKey": app_state.push.vapid_public(),
    }))
}

#[get("/subscriptions")]
async fn list(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    query: web::Query<UserParams>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    HttpResponse::Ok().json(app_state.push.list(&query.username).await)
}

#[post("/subscriptions")]
async fn subscribe(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    query: web::Query<UserParams>,
    body: web::Json<NewSubscription>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    if !app_state.push.enabled() {
        return error(
            StatusCode::NOT_FOUND,
            "E_PUSH_DISABLED",
            "push notifications are off on this server",
        );
    }
    match app_state
        .push
        .subscribe(&query.username, body.into_inner())
        .await
    {
        Ok(Ok(subscribed)) => HttpResponse::Ok().json(subscribed),
        Ok(Err(e)) => {
            eprintln!("Error occured attempting to save push subscriptions\n  e={e:?}");
            error(StatusCode::INTERNAL_SERVER_ERROR, "E_IO", "failed to save")
        }
        Err(SubscribeError::Invalid(m)) => error(StatusCode::BAD_REQUEST, "E_INVALID", &m),
        Err(SubscribeError::TooMany) => error(
            StatusCode::BAD_REQUEST,
            "E_TOO_MANY",
            &format!("an account may have at most {MAX_SUBSCRIPTIONS_PER_USER} devices subscribed"),
        ),
    }
}

#[delete("/subscriptions/{id}")]
async fn unsubscribe(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    path: web::Path<String>,
    query: web::Query<UserParams>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    match app_state.push.unsubscribe(&query.username, &path).await {
        Ok(true) => HttpResponse::NoContent().finish(),
        Ok(false) => error(StatusCode::NOT_FOUND, "E_NOT_FOUND", "no such subscription"),
        Err(e) => {
            eprintln!("Error occured attempting to save push subscriptions\n  e={e:?}");
            error(StatusCode::INTERNAL_SERVER_ERROR, "E_IO", "failed to save")
        }
    }
}

/// Sends a test notification to one device.
#[post("/subscriptions/{id}/test")]
async fn test(
    app_state: web::Data<AppState>,
    req: HttpRequest,
    path: web::Path<String>,
    query: web::Query<UserParams>,
) -> impl Responder {
    if let Err(e) = authenticate(&app_state, &req, &query).await {
        return e;
    }
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let notification = json!({ "type": "test", "owner": query.username, "time": time });
    match app_state
        .push
        .notify(&query.username, Some(&path), &notification)
        .await
    {
        0 => error(StatusCode::NOT_FOUND, "E_NOT_FOUND", "no such subscription"),
        _ => HttpResponse::Accepted().finish(),
    }
}
