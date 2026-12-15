//! Login, logout and session checking.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, ensure};
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{AppendHeaders, IntoResponse};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::app::AppState;
use crate::error::ApiError;
use crate::store::TokenHash;

/// The `__Host-` prefix makes browsers enforce Secure, Path=/ and no Domain, so a
/// neighbouring subdomain cannot plant or overwrite the cookie.
const COOKIE_NAME: &str = "__Host-siem";
const MIN_PASSWORD_CHARS: usize = 12;
/// Hashing is slow by design, so input length has to be bounded.
const MAX_PASSWORD_BYTES: usize = 1024;
const MAX_USERNAME_CHARS: usize = 64;

// --- Passwords -----------------------------------------------------------------

/// Argon2id with a random salt and the OWASP-recommended cost (the crate default).
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    ensure!(
        password.chars().count() >= MIN_PASSWORD_CHARS && password.len() <= MAX_PASSWORD_BYTES,
        "the password must have at least {MIN_PASSWORD_CHARS} characters"
    );
    let hash = Argon2::default().hash_password(password.as_bytes()).map_err(|e| anyhow!("hashing: {e}"))?;
    Ok(hash.to_string())
}

pub fn validate_username(name: &str) -> anyhow::Result<()> {
    let valid = (1..=MAX_USERNAME_CHARS).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    ensure!(valid, "usernames may contain a-z, 0-9, '.', '-' and '_', up to {MAX_USERNAME_CHARS} characters");
    Ok(())
}

pub struct Hasher {
    /// Checked when the user does not exist, so that both cases take equally long
    /// and response times do not reveal which usernames are real.
    dummy_hash: String,
    /// Each verification uses about 19 MiB and a CPU core. Unlimited parallel
    /// logins would be an easy way to take the server down.
    slots: Semaphore,
}

impl Hasher {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Hasher { dummy_hash: hash_password("not a real password")?, slots: Semaphore::new(4) })
    }

    pub(crate) async fn verify(&self, password: String, hash: Option<String>) -> anyhow::Result<bool> {
        let _slot = self.slots.acquire().await?;
        let user_exists = hash.is_some();
        let hash = hash.unwrap_or_else(|| self.dummy_hash.clone());
        let matches = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
            let hash = PasswordHash::new(&hash).map_err(|e| anyhow!("stored hash is invalid: {e}"))?;
            Ok(Argon2::default().verify_password(password.as_bytes(), &hash).is_ok())
        })
        .await??;
        Ok(matches && user_exists)
    }
}

// --- Brute force protection ----------------------------------------------------

const WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_PER_ACCOUNT: u32 = 5;
const MAX_PER_IP: u32 = 30;
const MAX_TRACKED: usize = 10_000;

/// Counts login attempts per (address, username) and per address.
///
/// Deliberately not per username alone: then anyone could lock the admin out by
/// failing on purpose.
#[derive(Default)]
pub struct Throttle(Mutex<HashMap<(IpAddr, Option<String>), Attempts>>);

struct Attempts {
    count: u32,
    since: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Allowed,
    /// This attempt is the first one over the limit: worth an audit entry.
    LimitReached,
    /// Already over the limit. Not audited, or the log could be flooded.
    Blocked,
}

impl Throttle {
    /// Counts the attempt *before* the password is checked; otherwise many parallel
    /// requests could all get in before the first failure is recorded.
    pub(crate) fn attempt(&self, ip: IpAddr, username: &str, now: Instant) -> Verdict {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_TRACKED {
            map.retain(|_, a| now.saturating_duration_since(a.since) < WINDOW);
            if map.len() >= MAX_TRACKED {
                return Verdict::Blocked;
            }
        }
        let mut verdict = Verdict::Allowed;
        let keys = [(None, MAX_PER_IP), (Some(username.to_ascii_lowercase()), MAX_PER_ACCOUNT)];
        for (name, limit) in keys {
            let entry = map.entry((ip, name)).or_insert(Attempts { count: 0, since: now });
            if now.saturating_duration_since(entry.since) >= WINDOW {
                *entry = Attempts { count: 0, since: now };
            }
            entry.count = entry.count.saturating_add(1);
            if entry.count == limit + 1 {
                return Verdict::LimitReached;
            }
            if entry.count > limit {
                verdict = Verdict::Blocked;
                break;
            }
        }
        verdict
    }

    pub(crate) fn succeeded(&self, ip: IpAddr, username: &str) {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        map.remove(&(ip, Some(username.to_ascii_lowercase())));
        if let Some(entry) = map.get_mut(&(ip, None)) {
            entry.count = entry.count.saturating_sub(1);
        }
    }
}

// --- Session tokens --------------------------------------------------------------

fn new_token() -> anyhow::Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("no randomness available: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// A fast hash is fine here, unlike for passwords: the token has 256 random bits,
/// so there is nothing to guess.
fn token_hash(token: &str) -> TokenHash {
    Sha256::digest(token.as_bytes()).into()
}

fn token_from(headers: &HeaderMap) -> Option<TokenHash> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|cookie| cookie.trim().strip_prefix(COOKIE_NAME)?.strip_prefix('='))
        .map(token_hash)
}

/// HttpOnly: scripts cannot read it. SameSite=Strict: other sites cannot send it.
fn cookie(value: &str, extra: &str) -> AppendHeaders<[(axum::http::HeaderName, String); 1]> {
    let cookie = format!("{COOKIE_NAME}={value}; Path=/; Secure; HttpOnly; SameSite=Strict{extra}");
    AppendHeaders([(SET_COOKIE, cookie)])
}

/// The logged-in user. A handler that takes this as an argument cannot run
/// without a valid session.
#[derive(Debug, Clone)]
pub struct CurrentUser {
    pub username: String,
    /// Identifies this session among the user's others.
    pub session: TokenHash,
    pub ip: IpAddr,
    /// What this account may do, through its role. Loaded per request, so a role
    /// change takes effect on the user's next request.
    pub permissions: Vec<crate::perm::Permission>,
}

impl CurrentUser {
    pub fn can(&self, permission: crate::perm::Permission) -> bool {
        self.permissions.contains(&permission)
    }

    /// Ok only if the account has the permission; otherwise 403.
    pub fn require(&self, permission: crate::perm::Permission) -> Result<(), ApiError> {
        if self.can(permission) { Ok(()) } else { Err(ApiError::Forbidden) }
    }
}

impl FromRequestParts<Arc<AppState>> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, ApiError> {
        let token = token_from(&parts.headers).ok_or(ApiError::Unauthorized)?;
        let username =
            state.store.session_username(token, Utc::now()).await?.ok_or(ApiError::Unauthorized)?;
        let ClientIp(ip) = ClientIp::from_request_parts(parts, state).await?;
        let permissions = state.store.user_permissions(&username).await?;
        Ok(CurrentUser { username, session: token, ip, permissions })
    }
}

/// Set by the Envoy proxy to the address it accepted the connection from. It
/// replaces whatever the browser sent under that name.
pub const CLIENT_IP_HEADER: &str = "x-siem-client-ip";

/// The address of the person, not of the proxy in front of the API. The login
/// throttle and the audit log use it.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl FromRequestParts<Arc<AppState>> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, ApiError> {
        let ConnectInfo(peer) = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .map_err(|e| anyhow!("no peer address: {e}"))?;
        Ok(ClientIp(client_ip(&state.trusted_proxies, peer.ip(), &parts.headers)))
    }
}

/// The header is believed only on connections from a trusted proxy. From anyone
/// else it would be a way to dodge the login throttle or to fake the audit log.
pub fn client_ip(trusted_proxies: &[IpAddr], peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted_proxies.iter().any(|proxy| proxy.to_canonical() == peer) {
        return peer;
    }
    let forwarded = headers.get(CLIENT_IP_HEADER).and_then(|v| v.to_str().ok());
    match forwarded.and_then(|v| v.trim().parse::<IpAddr>().ok()) {
        Some(ip) => ip.to_canonical(),
        None => {
            tracing::warn!(%peer, "request from the proxy without a valid {CLIENT_IP_HEADER} header");
            peer
        }
    }
}

// --- Handlers --------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
pub struct Me {
    username: String,
    /// What this account may do, so the browser can hide what it cannot use. The API
    /// enforces these regardless of what the browser shows.
    permissions: Vec<crate::perm::Permission>,
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Json(request): Json<LoginRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if validate_username(&request.username).is_err() || request.password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::BadCredentials);
    }
    let audit = async |outcome| {
        state.store.audit(&request.username, &ip.to_string(), "login", outcome, json!({})).await
    };
    match state.throttle.attempt(ip, &request.username, Instant::now()) {
        Verdict::Allowed => {}
        Verdict::LimitReached => {
            tracing::warn!(%ip, username = request.username, "login attempts throttled");
            audit("throttled").await?;
            return Err(ApiError::Throttled);
        }
        Verdict::Blocked => return Err(ApiError::Throttled),
    }

    let user = state.store.find_user(&request.username).await?;
    let hash = user.as_ref().map(|u| u.password_hash.clone());
    let valid = state.hasher.verify(request.password, hash).await?;
    let Some(user) = user.filter(|_| valid) else {
        audit("failure").await?;
        return Err(ApiError::BadCredentials);
    };

    state.throttle.succeeded(ip, &request.username);
    // Audited first: if that fails, there must be no session.
    audit("success").await?;
    let token = new_token()?;
    state.store.create_session(token_hash(&token), user.id, Utc::now()).await.context("creating session")?;
    let permissions = state.store.user_permissions(&user.username).await?;
    Ok((cookie(&token, ""), Json(Me { username: user.username, permissions })))
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
) -> Result<impl IntoResponse, ApiError> {
    state.store.audit(&user.username, &user.ip.to_string(), "logout", "success", json!({})).await?;
    state.store.delete_session(user.session).await?;
    Ok((StatusCode::NO_CONTENT, cookie("", "; Max-Age=0")))
}

pub async fn me(user: CurrentUser) -> Json<Me> {
    Json(Me { username: user.username, permissions: user.permissions })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn throttles_per_account_and_address() {
        let throttle = Throttle::default();
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let now = Instant::now();
        for _ in 0..MAX_PER_ACCOUNT {
            assert_eq!(throttle.attempt(a, "admin", now), Verdict::Allowed);
        }
        assert_eq!(throttle.attempt(a, "Admin", now), Verdict::LimitReached);
        assert_eq!(throttle.attempt(a, "admin", now), Verdict::Blocked);
        assert_eq!(throttle.attempt(b, "admin", now), Verdict::Allowed, "no remote lock-out");
        assert_eq!(throttle.attempt(a, "admin", now + WINDOW), Verdict::Allowed);
    }

    #[test]
    fn throttles_password_spraying() {
        let throttle = Throttle::default();
        let ip = "10.0.0.1".parse().unwrap();
        let now = Instant::now();
        let allowed =
            (0..100).filter(|n| throttle.attempt(ip, &format!("user{n}"), now) == Verdict::Allowed).count();
        assert_eq!(allowed, MAX_PER_IP as usize);
    }

    #[test]
    fn password_and_username_rules() {
        assert!(hash_password("short").is_err());
        assert!(hash_password("long enough pw").unwrap().starts_with("$argon2id$"));
        assert!(validate_username("lucas.h-1").is_ok());
        for bad in ["", "a b", "x\n", "<script>", &"a".repeat(65)] {
            assert!(validate_username(bad).is_err());
        }
    }
}
