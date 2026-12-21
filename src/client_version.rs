use crate::{config::ClientKind, routes::base::AppState};
use actix_web::{
    Error, HttpResponse,
    body::{EitherBody, MessageBody},
    dev::{ServiceRequest, ServiceResponse},
    middleware::Next,
    web,
};

// Boot agents have their own protocol and aren't one of the three UI clients.
fn client_api(path: &str) -> bool {
    if matches!(
        path,
        "/boot/v1/challenge" | "/boot/v1/request" | "/boot/v1/check-in"
    ) {
        return false;
    }
    matches!(
        path.split('/').nth(1),
        Some(
            "pass-table"
                | "pass-table-new-pass"
                | "identity"
                | "shared-vaults"
                | "infrastructure"
                | "push"
                | "boot"
        )
    )
}

fn client(req: &ServiceRequest) -> Option<(ClientKind, semver::Version)> {
    let mut headers = req.headers().get_all("Passman-Client");
    let (kind, version) = headers.next()?.to_str().ok()?.split_once('/')?;
    if headers.next().is_some() {
        return None;
    }
    let kind = match kind {
        "web" => ClientKind::Web,
        "extension" => ClientKind::Extension,
        "android" => ClientKind::Android,
        _ => return None,
    };
    Some((kind, version.parse().ok()?))
}

pub async fn gate(
    req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<EitherBody<impl MessageBody>>, Error> {
    let minima = &req
        .app_data::<web::Data<AppState>>()
        .unwrap()
        .minimum_client_versions;
    if !minima.is_empty() && client_api(req.path()) {
        let minimum = match client(&req) {
            Some((kind, version)) => minima
                .get(&kind)
                .filter(|min| version.cmp_precedence(min).is_lt()),
            None => minima.values().max(),
        };
        if let Some(minimum) = minimum {
            let response = HttpResponse::UpgradeRequired().json(serde_json::json!({
                "type": "update-required", "minimum": minimum, "message": "Update Passman to continue."
            }));
            return Ok(req.into_response(response).map_into_right_body());
        }
    }
    Ok(next.call(req).await?.map_into_left_body())
}
