//! Push notifications (Web Push) to users' devices, for now only about boot
//! key release requests.
//!
//! Every message is encrypted twice: with the subscription's notification
//! key (agreed with X-Wing when the device subscribed, see
//! `passman_crypto::push`), then for the browser with RFC 8291 (P-256). So
//! the push service can't read or forge them, even with a quantum computer
//! later. Messages go only to push services in `PushHosts`, over TLS 1.3
//! with X25519MLKEM768 where the push service offers it.
//!
//! Endpoints are capability URLs, so they're never logged; only their host.

use crate::shared_vaults::{create_private_dir, write_atomic};
use anyhow::{Context, anyhow};
use passman_crypto::push::{
    self as push_crypto, AUTH_SECRET_SIZE, P256_PUBLIC_SIZE, PUSH_PUBLIC_SIZE,
};
use passman_crypto::sharing::{b64_decode_pub, b64_encode};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Subscriptions one user may have (one per browser or device).
pub const MAX_SUBSCRIPTIONS_PER_USER: usize = 10;
/// Users with subscriptions.
const MAX_USERS: usize = 10_000;
const MAX_ENDPOINT_LEN: usize = 2048;
const MAX_LABEL_CHARS: usize = 64;
/// How long a push service keeps trying to deliver a message.
const TTL_SECS: u32 = 600;
const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// Push services browsers use; `*.` also matches subdomains.
pub fn default_push_hosts() -> Vec<String> {
    [
        "fcm.googleapis.com",
        "updates.push.services.mozilla.com",
        "*.push.apple.com",
        "*.notify.windows.com",
    ]
    .map(String::from)
    .to_vec()
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Subscription {
    id: String,
    endpoint: String,
    /// The browser's P-256 key (base64url).
    p256dh: String,
    /// The browser's auth secret (base64url).
    auth: String,
    /// The notification key (base64url).
    key: String,
    label: String,
    created_at: u64,
}

/// What a user's subscription list shows.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionInfo {
    pub id: String,
    pub label: String,
    pub host: String,
    pub created_at: u64,
}

/// A device's request to subscribe.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewSubscription {
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    /// The device's X-Wing public key (base64url).
    pub pq_public_key: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscribed {
    pub id: String,
    /// The X-Wing ciphertext the device decapsulates for its notification
    /// key (base64url).
    pub ciphertext: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VapidFile {
    /// The P-256 secret scalar (base64url).
    secret: String,
}

#[derive(Debug, PartialEq)]
pub enum SubscribeError {
    Invalid(String),
    TooMany,
}

pub struct PushService {
    subscriptions_path: PathBuf,
    vapid_secret: [u8; 32],
    vapid_public: [u8; P256_PUBLIC_SIZE],
    /// The VAPID `sub`: who to contact about our messages. Without one,
    /// push is off.
    contact: Option<String>,
    hosts: Vec<String>,
    subscriptions: tokio::sync::Mutex<HashMap<String, Vec<Subscription>>>,
    tls: Arc<rustls::ClientConfig>,
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn random_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the system's random number generator failed");
    b64_encode(&bytes)
}

/// The host of an `https:` URL with no user info or port other than 443.
pub fn endpoint_host(endpoint: &str) -> Option<String> {
    let rest = endpoint.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') || authority.is_empty() {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, "443")) => host,
        Some(_) => return None,
        None => authority,
    };
    let valid = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    (valid && !host.starts_with('.') && !host.ends_with('.')).then(|| host.to_ascii_lowercase())
}

fn host_allowed(hosts: &[String], host: &str) -> bool {
    hosts
        .iter()
        .any(|allowed| match allowed.strip_prefix("*.") {
            Some(domain) => host
                .strip_suffix(domain)
                .is_some_and(|sub| sub.len() > 1 && sub.ends_with('.')),
            None => allowed.eq_ignore_ascii_case(host),
        })
}

fn tls_config() -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        eprintln!("No system root certificates were found; push notifications will fail");
    }
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

impl PushService {
    pub(crate) async fn freeze(&self) -> impl Drop + '_ {
        self.subscriptions.lock().await
    }

    /// Loads the VAPID key (making one the first time) and the
    /// subscriptions from `dir`.
    pub async fn load(
        dir: &Path,
        contact: Option<String>,
        hosts: Vec<String>,
    ) -> anyhow::Result<Self> {
        create_private_dir(dir).await?;
        let vapid_path = dir.join("vapid.json");
        let vapid_secret: [u8; 32] = match tokio::fs::read(&vapid_path).await {
            Ok(data) => {
                let file: VapidFile = serde_json::from_slice(&data).context("vapid.json")?;
                b64_decode_pub(&file.secret)?
                    .try_into()
                    .map_err(|_| anyhow!("vapid.json: bad key"))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let secret = push_crypto::vapid_generate();
                let file = VapidFile {
                    secret: b64_encode(&secret),
                };
                write_atomic(&vapid_path, &serde_json::to_vec(&file)?).await?;
                secret
            }
            Err(e) => return Err(e.into()),
        };
        let subscriptions_path = dir.join("subscriptions.json");
        let subscriptions = match tokio::fs::read(&subscriptions_path).await {
            Ok(data) => serde_json::from_slice(&data).context("subscriptions.json")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            subscriptions_path,
            vapid_public: push_crypto::vapid_public(&vapid_secret)?,
            vapid_secret,
            contact,
            hosts,
            subscriptions: tokio::sync::Mutex::new(subscriptions),
            tls: tls_config()?,
        })
    }

    pub fn enabled(&self) -> bool {
        self.contact.is_some()
    }

    /// The key browsers subscribe with (`applicationServerKey`).
    pub fn vapid_public(&self) -> String {
        b64_encode(&self.vapid_public)
    }

    async fn save(&self, subscriptions: &HashMap<String, Vec<Subscription>>) -> anyhow::Result<()> {
        write_atomic(
            &self.subscriptions_path,
            &serde_json::to_vec(subscriptions)?,
        )
        .await?;
        Ok(())
    }

    pub async fn list(&self, username: &str) -> Vec<SubscriptionInfo> {
        let subscriptions = self.subscriptions.lock().await;
        subscriptions
            .get(username)
            .into_iter()
            .flatten()
            .map(|s| SubscriptionInfo {
                id: s.id.clone(),
                label: s.label.clone(),
                host: endpoint_host(&s.endpoint).unwrap_or_default(),
                created_at: s.created_at,
            })
            .collect()
    }

    /// Adds (or, for an endpoint already subscribed, replaces) a device's
    /// subscription.
    pub async fn subscribe(
        &self,
        username: &str,
        new: NewSubscription,
    ) -> Result<anyhow::Result<Subscribed>, SubscribeError> {
        let invalid = |m: &str| SubscribeError::Invalid(m.to_string());
        if new.endpoint.len() > MAX_ENDPOINT_LEN {
            return Err(invalid("the endpoint is too long"));
        }
        let host = endpoint_host(&new.endpoint).ok_or_else(|| invalid("bad endpoint"))?;
        if !host_allowed(&self.hosts, &host) {
            return Err(SubscribeError::Invalid(format!(
                "this server doesn't send to the push service at {host}"
            )));
        }
        let p256dh = b64_decode_pub(&new.p256dh).map_err(|_| invalid("bad p256dh"))?;
        if !push_crypto::valid_p256_public(&p256dh) {
            return Err(invalid("bad p256dh"));
        }
        let auth = b64_decode_pub(&new.auth).map_err(|_| invalid("bad auth"))?;
        if auth.len() != AUTH_SECRET_SIZE {
            return Err(invalid("bad auth"));
        }
        let pq_public = b64_decode_pub(&new.pq_public_key).map_err(|_| invalid("bad key"))?;
        if pq_public.len() != PUSH_PUBLIC_SIZE {
            return Err(invalid("bad post-quantum key"));
        }
        let label: String = new
            .label
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_LABEL_CHARS)
            .collect();

        let id = random_id();
        let (ciphertext, key) = push_crypto::encapsulate(&pq_public, &id)
            .map_err(|_| invalid("bad post-quantum key"))?;
        let mut subscriptions = self.subscriptions.lock().await;
        if !subscriptions.contains_key(username) && subscriptions.len() >= MAX_USERS {
            return Err(SubscribeError::TooMany);
        }
        let list = subscriptions.entry(username.to_string()).or_default();
        list.retain(|s| s.endpoint != new.endpoint);
        if list.len() >= MAX_SUBSCRIPTIONS_PER_USER {
            return Err(SubscribeError::TooMany);
        }
        list.push(Subscription {
            id: id.clone(),
            endpoint: new.endpoint,
            p256dh: b64_encode(&p256dh),
            auth: b64_encode(&auth),
            key: b64_encode(&key),
            label,
            created_at: now_millis(),
        });
        Ok(self.save(&subscriptions).await.map(|()| Subscribed {
            id,
            ciphertext: b64_encode(&ciphertext),
        }))
    }

    /// Whether it was there.
    pub async fn unsubscribe(&self, username: &str, id: &str) -> anyhow::Result<bool> {
        let mut subscriptions = self.subscriptions.lock().await;
        let Some(list) = subscriptions.get_mut(username) else {
            return Ok(false);
        };
        let before = list.len();
        list.retain(|s| s.id != id);
        let removed = list.len() != before;
        if list.is_empty() {
            subscriptions.remove(username);
        }
        if removed {
            self.save(&subscriptions).await?;
        }
        Ok(removed)
    }

    /// Sends `notification` (JSON) to all of `username`'s devices, or one,
    /// in the background (on the current actix worker). Returns how many it
    /// is being sent to.
    pub async fn notify(
        self: &Arc<Self>,
        username: &str,
        only: Option<&str>,
        notification: &serde_json::Value,
    ) -> usize {
        let Some(contact) = self.contact.clone() else {
            return 0;
        };
        let targets: Vec<Subscription> = {
            let subscriptions = self.subscriptions.lock().await;
            subscriptions
                .get(username)
                .into_iter()
                .flatten()
                .filter(|s| only.is_none_or(|id| s.id == id))
                .cloned()
                .collect()
        };
        let plaintext = notification.to_string();
        let count = targets.len();
        for subscription in targets {
            let this = self.clone();
            let username = username.to_string();
            let contact = contact.clone();
            let plaintext = plaintext.clone();
            actix_web::rt::spawn(async move {
                match this
                    .send(&subscription, &contact, plaintext.as_bytes())
                    .await
                {
                    Ok(Delivery::Sent) => {}
                    Ok(Delivery::Gone) => {
                        // the browser unsubscribed or the subscription expired
                        if let Err(e) = this.unsubscribe(&username, &subscription.id).await {
                            eprintln!(
                                "Error occured attempting to remove a push subscription\n  e={e:?}"
                            );
                        }
                    }
                    Err(e) => eprintln!(
                        "Push to {} failed\n  e={e}",
                        endpoint_host(&subscription.endpoint).unwrap_or_default()
                    ),
                }
            });
        }
        count
    }

    async fn send(
        &self,
        subscription: &Subscription,
        contact: &str,
        plaintext: &[u8],
    ) -> anyhow::Result<Delivery> {
        let key: [u8; 32] = b64_decode_pub(&subscription.key)?
            .try_into()
            .map_err(|_| anyhow!("bad notification key"))?;
        let sealed = push_crypto::seal_notification(&key, &subscription.id, plaintext)?;
        let body = push_crypto::encrypt_web_push(
            &b64_decode_pub(&subscription.p256dh)?,
            &b64_decode_pub(&subscription.auth)?,
            serde_json::to_string(&sealed)?.as_bytes(),
        )?;
        let host = endpoint_host(&subscription.endpoint).ok_or_else(|| anyhow!("bad endpoint"))?;
        if !host_allowed(&self.hosts, &host) {
            anyhow::bail!("the push service is no longer allowed");
        }
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + 12 * 60 * 60;
        let authorization = push_crypto::vapid_authorization(
            &self.vapid_secret,
            &format!("https://{host}"),
            contact,
            expires,
        )?;
        let client = awc::Client::builder()
            .connector(awc::Connector::new().rustls_0_23(self.tls.clone()))
            .timeout(SEND_TIMEOUT)
            .disable_redirects()
            .finish();
        let response = client
            .post(&subscription.endpoint)
            .insert_header(("TTL", TTL_SECS.to_string()))
            .insert_header(("Urgency", "high"))
            .insert_header(("Content-Encoding", "aes128gcm"))
            .insert_header(("Content-Type", "application/octet-stream"))
            .insert_header(("Authorization", authorization))
            .send_body(body)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        match response.status().as_u16() {
            200..=299 => Ok(Delivery::Sent),
            404 | 410 => Ok(Delivery::Gone),
            status => Err(anyhow!("the push service answered {status}")),
        }
    }
}

enum Delivery {
    Sent,
    Gone,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_hosts() {
        assert_eq!(
            endpoint_host("https://fcm.googleapis.com/fcm/send/abc").as_deref(),
            Some("fcm.googleapis.com")
        );
        assert_eq!(
            endpoint_host("https://Web.Push.Apple.com:443/x").as_deref(),
            Some("web.push.apple.com")
        );
        assert_eq!(endpoint_host("http://fcm.googleapis.com/x"), None);
        assert_eq!(endpoint_host("https://fcm.googleapis.com:8443/x"), None);
        assert_eq!(endpoint_host("https://user@fcm.googleapis.com/x"), None);
        assert_eq!(endpoint_host("https://127.0.0.1@evil/x"), None);
        assert_eq!(endpoint_host("https://[::1]/x"), None);
        assert_eq!(endpoint_host("https:///x"), None);
    }

    #[test]
    fn allowed_hosts() {
        let hosts = default_push_hosts();
        assert!(host_allowed(&hosts, "fcm.googleapis.com"));
        assert!(host_allowed(&hosts, "web.push.apple.com"));
        assert!(host_allowed(&hosts, "wns2-by3p.notify.windows.com"));
        assert!(!host_allowed(&hosts, "push.apple.com"));
        assert!(!host_allowed(&hosts, "evilpush.apple.com"));
        assert!(!host_allowed(&hosts, "fcm.googleapis.com.evil.example"));
        assert!(!host_allowed(&hosts, "localhost"));
    }
}
