//! Router, shared state and the protections that apply to every request.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use siem_clickhouse::ClickHouse;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::timeout::TimeoutLayer;

use crate::account;
use crate::agents::{self, AgentsConfig, Packed};
use crate::alerts;
use crate::audit;
use crate::auth::{self, Hasher, Throttle};
use crate::devices;
use crate::error::ApiError;
use crate::intel;
use crate::search;
use crate::store::Store;
use crate::summary;
use crate::users;

pub struct AppState {
    pub store: Store,
    pub clickhouse: ClickHouse,
    pub hasher: Hasher,
    pub throttle: Throttle,
    /// Proxies whose client address header is believed. See [`crate::auth::ClientIp`].
    pub trusted_proxies: Vec<IpAddr>,
    /// Where the agent installers come from; None turns them off.
    pub agents: Option<AgentsConfig>,
    pub packed: Packed,
}

impl AppState {
    pub fn new(
        store: Store,
        clickhouse: ClickHouse,
        trusted_proxies: Vec<IpAddr>,
        agents: Option<AgentsConfig>,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(AppState {
            store,
            clickhouse,
            hasher: Hasher::new()?,
            throttle: Throttle::default(),
            trusted_proxies,
            agents,
            packed: Packed::default(),
        }))
    }
}

pub fn router(state: Arc<AppState>, web_dir: &Path) -> Router {
    let api = Router::new()
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/account/password", post(account::change_password))
        .route("/account/sessions", get(account::sessions))
        .route("/account/sessions/end-others", post(account::end_other_sessions))
        .route("/audit", get(audit::list))
        .route("/alerts", get(alerts::list))
        .route("/alerts/{id}", get(alerts::detail).post(alerts::change))
        .route("/devices", get(devices::list))
        .route("/intel", get(intel::status))
        .route("/agent", get(agents::info))
        .route("/agent/installer", get(agents::installer))
        .route("/agent/install-token", post(agents::install_token))
        // Token-authenticated installer download for a curl install command. No
        // session: the one-time token in the query is the authorisation.
        .route("/agent/install", get(agents::installer_with_token))
        .route("/agent/certs", get(agents::certs))
        .route("/agent/certs/{serial}/revoke", post(agents::revoke))
        .route("/agent/certs/{serial}/uninstall", post(agents::uninstall))
        .route("/agent/certs/{serial}/kill", post(agents::kill))
        .route("/agent/certs/{serial}/isolate", post(agents::isolate))
        .route("/agent/certs/{serial}/unisolate", post(agents::unisolate))
        .route("/agent/certs/{serial}/update", post(agents::update))
        .route("/agent/certs/{serial}/cancel-command", post(agents::cancel_command))
        .route("/admin", get(users::overview))
        .route("/admin/users", post(users::create_user))
        .route(
            "/admin/users/{username}",
            axum::routing::patch(users::set_permissions).delete(users::delete_user),
        )
        .route("/admin/roles", post(users::create_role))
        .route("/admin/roles/{id}", axum::routing::patch(users::update_role).delete(users::delete_role))
        .route("/events", get(search::search))
        .route("/events/summary", get(summary::summary))
        .route("/events/geo", get(summary::geo))
        .fallback(async || ApiError::NotFound)
        .layer(middleware::from_fn(require_custom_header))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(state);

    // Unknown paths get index.html; the frontend decides what to show.
    let frontend = ServeDir::new(web_dir).fallback(ServeFile::new(web_dir.join("index.html")));

    Router::new()
        .route("/healthz", get(async || "ok"))
        .nest("/api", api)
        .fallback_service(frontend)
        .layer(middleware::from_fn(security_headers))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(30)))
}

/// Second line of defence against cross-site request forgery, after the
/// SameSite=Strict cookie. Another website can make a browser *send* requests to
/// us, but not with a custom header unless we opt in through CORS, and we never do.
async fn require_custom_header(request: Request, next: Next) -> Result<Response, ApiError> {
    let read_only = matches!(*request.method(), Method::GET | Method::HEAD);
    if !read_only && !request.headers().contains_key("x-siem-request") {
        return Err(ApiError::Forbidden);
    }
    Ok(next.run(request).await)
}

async fn security_headers(request: Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    // This page displays text written by attackers. React escapes it; this policy
    // is the safety net if something slips through: no inline scripts, nothing
    // loaded from or sent to other origins. (Inline *styles* are needed by the UI
    // component library.)
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
             object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if is_api {
        // Log data must not stay behind in browser or proxy caches.
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}
