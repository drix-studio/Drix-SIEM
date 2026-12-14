//! Tests the HTTP interface, with ClickHouse replaced by a stub.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use siem_api::app::{AppState, router};
use siem_api::auth::hash_password;
use siem_api::store::Store;
use siem_clickhouse::ClickHouse;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery";
const RANGE: &str = "from=2026-12-14T00:00:00Z&to=2026-12-15T00:00:00Z";

struct Api {
    app: Router,
    store: Store,
    /// SQL statements the stub received.
    queries: Arc<Mutex<Vec<String>>>,
    _dir: tempfile::TempDir,
}

fn row(n: u32) -> Value {
    json!({
        "event_id": format!("0190c6b0-0000-7000-8000-{n:012}"), "timestamp_ms": 1_797_000_000_000_i64 - i64::from(n),
        "ingested_at_ms": 1_797_000_000_000_i64, "sender_ip": "::ffff:192.168.1.1", "transport": "udp",
        "host": "gw", "source_type": "unifi", "event_category": "network", "event_type": "x",
        "severity": "low", "src_ip": "::ffff:1.2.3.4", "src_port": 1, "dst_ip": null, "dst_port": null,
        "user": "", "process": "", "action": "blocked", "outcome": "unknown", "message": "<script>",
        "raw": "r", "parse_status": "parsed", "tags": [], "attributes": { "a": "b" }
    })
}

async fn api() -> Api {
    let queries = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&queries);
    let stub = Router::new().fallback(move |sql: String| {
        log.lock().unwrap().push(sql);
        async { (0..3).map(|n| row(n).to_string() + "\n").collect::<String>() }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, stub).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("pw"), "x").unwrap();
    std::fs::write(dir.path().join("index.html"), "<title>SIEM</title>").unwrap();
    let config = siem_clickhouse::Config {
        url,
        user: "siem_read".into(),
        password_file: dir.path().join("pw"),
        ca_file: None,
    };
    let clickhouse = ClickHouse::new(&config, Duration::from_secs(5)).unwrap();
    let store = Store::in_memory().unwrap();
    store.add_user("ana", &hash_password(PASSWORD).unwrap()).await.unwrap();
    let app = router(AppState::new(store.clone(), clickhouse).unwrap(), dir.path())
        .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 1234))));
    Api { app, store, queries, _dir: dir }
}

impl Api {
    async fn send(&self, request: Request<Body>) -> Response<Body> {
        self.app.clone().oneshot(request).await.unwrap()
    }
    async fn get(&self, path: &str, cookie: &str) -> Response<Body> {
        self.send(Request::get(path).header(header::COOKIE, cookie).body(Body::empty()).unwrap()).await
    }
    async fn login(&self, username: &str, password: &str) -> Response<Body> {
        let body = json!({ "username": username, "password": password }).to_string();
        let request = Request::post("/api/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-siem-request", "1");
        self.send(request.body(Body::from(body)).unwrap()).await
    }
    /// Logs in and returns the cookie to send.
    async fn session(&self) -> String {
        let response = self.login("ana", PASSWORD).await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap().to_owned();
        for attribute in ["__Host-", "; Secure", "; HttpOnly", "; SameSite=Strict", "; Path=/"] {
            assert!(cookie.contains(attribute), "{cookie}");
        }
        cookie.split(';').next().unwrap().to_owned()
    }
}

async fn body(response: Response<Body>) -> Value {
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[tokio::test]
async fn everything_needs_a_session() {
    let api = api().await;
    for path in [format!("/api/events?{RANGE}"), "/api/auth/me".into()] {
        for cookie in ["", "__Host-siem=", "__Host-siem=forged", "other=1"] {
            assert_eq!(api.get(&path, cookie).await.status(), StatusCode::UNAUTHORIZED);
        }
    }
    assert!(api.queries.lock().unwrap().is_empty());
}

#[tokio::test]
async fn login_use_and_logout() {
    let api = api().await;
    let cookie = api.session().await;
    assert_eq!(body(api.get("/api/auth/me", &cookie).await).await, json!({ "username": "ana" }));

    let logout = || Request::post("/api/auth/logout").header(header::COOKIE, &cookie);
    let response = api.send(logout().body(Body::empty()).unwrap()).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "cross-site requests lack the header");
    let response = api.send(logout().header("x-siem-request", "1").body(Body::empty()).unwrap()).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(api.get("/api/auth/me", &cookie).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn wrong_password_and_unknown_user_look_the_same_and_are_audited() {
    let api = api().await;
    let wrong = api.login("ana", "wrong password").await;
    let unknown = api.login("bob", "wrong password").await;
    assert_eq!((wrong.status(), unknown.status()), (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED));
    assert_eq!(body(wrong).await, body(unknown).await);

    let log = api.store.audit_entries(10).await.unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!((log[0].username.as_str(), log[0].outcome.as_str()), ("bob", "failure"));
    assert_eq!(log[0].ip, "10.0.0.7");
}

#[tokio::test]
async fn brute_force_is_throttled_even_with_the_right_password() {
    let api = api().await;
    for _ in 0..5 {
        assert_eq!(api.login("ana", "wrong password").await.status(), StatusCode::UNAUTHORIZED);
    }
    for _ in 0..3 {
        assert_eq!(api.login("ana", PASSWORD).await.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    let log = api.store.audit_entries(50).await.unwrap();
    assert_eq!(log.len(), 6, "only the first throttled attempt is audited");
}

#[tokio::test]
async fn search_pages_converts_and_audits() {
    let api = api().await;
    let cookie = api.session().await;
    let response = api.get(&format!("/api/events?{RANGE}&limit=2&ip=1.2.3.4"), &cookie).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let result = body(response).await;
    assert_eq!(result["events"].as_array().unwrap().len(), 2);
    assert_eq!(result["events"][0]["src_ip"], "1.2.3.4");
    assert_eq!(result["events"][0]["timestamp"], "2026-12-11T14:40:00.000Z");
    let cursor = result["next_cursor"].as_str().unwrap();
    assert_eq!(cursor, "1796999999999_0190c6b0-0000-7000-8000-000000000001");

    let result = body(api.get(&format!("/api/events?{RANGE}&cursor={cursor}"), &cookie).await).await;
    assert_eq!(result["next_cursor"], Value::Null);
    assert!(api.queries.lock().unwrap()[1].contains("cursor_ms"));

    let entry = &api.store.audit_entries(2).await.unwrap()[1];
    assert_eq!(entry.action, "events.search");
    assert!(entry.detail.contains("1.2.3.4"));
}

#[tokio::test]
async fn bad_searches_are_client_errors() {
    let api = api().await;
    let cookie = api.session().await;
    for query in ["", "from=x&to=y", &format!("{RANGE}&ip=999.1.1.1"), &format!("{RANGE}&sevrity=high")] {
        let response = api.get(&format!("/api/events?{query}"), &cookie).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        assert!(body(response).await["error"].is_string());
    }
}

#[tokio::test]
async fn serves_the_frontend_with_security_headers() {
    let api = api().await;
    for path in ["/", "/some/page"] {
        let response = api.get(path, "").await;
        assert_eq!(response.status(), StatusCode::OK);
        let csp = response.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("default-src 'self'") && !csp.contains("script-src"));
    }
    assert_eq!(api.get("/api/nope", "").await.status(), StatusCode::NOT_FOUND);
    assert_ne!(api.get("/../pw", "").await.into_body().collect().await.unwrap().to_bytes(), "x");
}
