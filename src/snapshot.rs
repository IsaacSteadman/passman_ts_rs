//! Local deployment capture. The socket and the scratch copy live outside
//! versioned data, in the service's private systemd StateDirectory.
use crate::routes::base::AppState;
use actix_web::{
    body::MessageBody,
    dev::{ServiceRequest, ServiceResponse},
    middleware::Next,
    web,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    sync::RwLock,
    time::timeout,
};

static WRITES: RwLock<()> = RwLock::const_new(());

pub async fn gate(
    req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<impl MessageBody>, actix_web::Error> {
    // The boot registry has its own lock. Never hold this one for a
    // machine's 55-second long poll. Reads can stream throughout capture.
    let _guard = if req.method().is_safe() || req.path().starts_with("/boot/v1/") {
        None
    } else {
        Some(WRITES.read().await)
    };
    next.call(req).await
}

async fn capture(app: &AppState, base: &Path, dest: &Path) -> anyhow::Result<()> {
    let _exclusive = timeout(Duration::from_secs(5), WRITES.write()).await?;
    // Drain compensating policy writes from failed creates before flushing.
    app.policies_and_config.flush_for_capture().await?;
    let _boot = app.boot.freeze().await;
    let _push = app.push.freeze().await;
    crate::shared_vaults::create_private_dir(dest).await?;
    let status = tokio::process::Command::new("/usr/bin/cp")
        .args(["-a", "--reflink=auto", "--"])
        .arg(base.join("config.json"))
        .arg(base.join("policies.json"))
        .arg(base.join("server_data"))
        .arg(dest)
        .kill_on_drop(true)
        .status()
        .await?;
    anyhow::ensure!(status.success(), "snapshot copy failed: {status}");
    Ok(())
}

async fn cleanup(path: &Path) -> std::io::Result<()> {
    match tokio::fs::remove_dir_all(path).await {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub async fn start(app: web::Data<AppState>, base: PathBuf, state: PathBuf) -> anyhow::Result<()> {
    let socket = state.join("capture.sock");
    let dest = state.join("capture.tmp");
    cleanup(&dest).await?;
    match tokio::fs::remove_file(&socket).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let listener = UnixListener::bind(socket)?;
    actix_web::rt::spawn(async move {
        loop {
            let (mut client, _) = match listener.accept().await {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("capture socket: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let mut request = [0; 4];
            if !matches!(
                timeout(Duration::from_secs(5), client.read_exact(&mut request)).await,
                Ok(Ok(_))
            ) {
                continue;
            }
            if &request == b"PM03" {
                if let Ok(Ok(code)) = timeout(Duration::from_secs(5), client.read_u8()).await {
                    match crate::routes::infrastructure::report(&app, &state, code).await {
                        Ok(()) => {
                            let _ = client.write_all(b"OK").await;
                        }
                        Err(e) => eprintln!("backup status: {e}"),
                    }
                }
                continue;
            }
            if &request == b"PM00" {
                let hours = crate::routes::infrastructure::interval(&app)
                    .await
                    .unwrap_or_else(|| {
                        eprintln!("cannot read backup interval, using six hours");
                        6
                    });
                let _ = client.write_u8(hours).await;
                continue;
            }
            if &request != b"PM01" {
                continue;
            }
            if let Err(e) = capture(&app, &base, &dest).await {
                eprintln!("capture: {e}");
            } else if client.write_all(b"OK").await.is_ok() {
                // The exclusive guards have dropped. Keep only the copy
                // until tar finishes, the caller dies, or its lease expires.
                let _ = timeout(Duration::from_secs(3600), client.read_u8()).await;
            }
            if let Err(e) = cleanup(&dest).await {
                eprintln!("cannot clean snapshot, disabling capture: {e}");
                return;
            }
        }
    });
    Ok(())
}
