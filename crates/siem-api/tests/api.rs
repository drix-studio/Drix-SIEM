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
use sha2::Digest;
use siem_api::app::{AppState, router};
use siem_api::auth::hash_password;
use siem_api::store::{AuditFilter, Store};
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
        "raw": "r", "parse_status": "parsed", "tags": [], "attributes": { "a": "b" },
        "src_country": "NL", "dst_country": "", "src_lists": "cins", "dst_lists": ""
    })
}

const ALERT: &str = "0190c6b0-0000-7000-8000-00000000a1e7";

/// Canned results, chosen by what the query asks for.
fn answer(sql: &str) -> String {
    let rows = if sql.contains("siem.alerts") {
        vec![json!({
            "alert_id": ALERT, "rule_id": "login-brute-force", "rule_name": "Password guessing",
            "severity": "high", "summary": "12 failed logins from 1.2.3.4", "description": "Someone guesses.",
            "entity": { "src_ip": "1.2.3.4" }, "first_seen_ms": 1_797_000_000_000_i64,
            "last_seen_ms": 1_797_000_060_000_i64, "hits": 12, "event_ids": [], "mitre": ["T1110"]
        })]
    } else if sql.contains("agent_command") {
        // Uninstall acknowledgements: none pending by default.
        Vec::<Value>::new()
    } else if sql.contains("agent_version") {
        // Agent-reported versions: none by default.
        Vec::<Value>::new()
    } else if sql.contains("host_hourly") {
        vec![json!({
            "host": "gw", "source_type": "unifi", "address": "192.168.1.1", "transport": "udp",
            "first_seen_ms": 1_797_000_000_000_i64, "last_seen_ms": 1_797_000_000_000_i64,
            "active_hours": 20, "hours": [[1_797_000_000_i64, 4]]
        })]
    } else if sql.contains("AS level") {
        vec![
            json!({ "time": 1_797_000_000_000_i64, "level": 2, "events": 7 }),
            json!({ "time": 1_797_000_000_000_i64, "level": 5, "events": 1 }),
            json!({ "time": 1_797_000_900_000_i64, "level": 2, "events": 3 }),
        ]
    } else if sql.contains("arrayJoin") {
        vec![
            json!({ "facet": "src_ip", "value": "::ffff:1.2.3.4", "note": "", "events": 9, "last_seen": 1_797_000_000_000_i64 }),
            json!({ "facet": "host", "value": "gw", "note": "", "events": 11, "last_seen": 1_797_000_000_000_i64 }),
            json!({ "facet": "listed", "value": "::ffff:1.2.3.4", "note": "cins", "events": 9, "last_seen": 1_797_000_000_000_i64 }),
        ]
    } else if sql.contains("uniqExact") {
        vec![
            json!({ "total": 11, "blocked": 4, "high": 1, "hosts": 1, "unrecognised": 0, "listed": 9, "complete": 0 }),
        ]
    } else {
        (0..3).map(row).collect()
    };
    rows.iter().map(|row| row.to_string() + "\n").collect()
}

async fn api() -> Api {
    api_with(vec![]).await
}

async fn api_with(trusted_proxies: Vec<std::net::IpAddr>) -> Api {
    build(trusted_proxies, None).await
}

/// Requests come from 10.0.0.7.
async fn build(
    trusted_proxies: Vec<std::net::IpAddr>,
    agents: Option<siem_api::agents::AgentsConfig>,
) -> Api {
    let queries = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&queries);
    let stub = Router::new().fallback(move |sql: String| {
        let answer = answer(&sql);
        log.lock().unwrap().push(sql);
        async { answer }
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
    store.add_user("ana", &hash_password(PASSWORD).unwrap(), siem_api::perm::Permission::ALL).await.unwrap();
    let app = router(AppState::new(store.clone(), clickhouse, trusted_proxies, agents).unwrap(), dir.path())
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
    async fn post(&self, path: &str, cookie: &str, body: Value) -> Response<Body> {
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, cookie)
            .header("x-siem-request", "1");
        self.send(request.body(Body::from(body.to_string())).unwrap()).await
    }
    async fn login(&self, username: &str, password: &str) -> Response<Body> {
        self.post("/api/auth/login", "", json!({ "username": username, "password": password })).await
    }
    async fn session_as(&self, username: &str, password: &str) -> String {
        let response = self.login(username, password).await;
        assert_eq!(response.status(), StatusCode::OK, "login {username}");
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap().to_owned();
        cookie.split(';').next().unwrap().to_owned()
    }
    async fn patch(&self, path: &str, cookie: &str, body: Value) -> Response<Body> {
        let request = Request::patch(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, cookie)
            .header("x-siem-request", "1");
        self.send(request.body(Body::from(body.to_string())).unwrap()).await
    }
    async fn delete(&self, path: &str, cookie: &str) -> Response<Body> {
        let request = Request::delete(path).header(header::COOKIE, cookie).header("x-siem-request", "1");
        self.send(request.body(Body::empty()).unwrap()).await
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
    let paths = [
        format!("/api/events?{RANGE}"),
        format!("/api/events/summary?{RANGE}"),
        "/api/auth/me".into(),
        "/api/audit".into(),
        "/api/account/sessions".into(),
    ];
    for path in paths {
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
    let me = body(api.get("/api/auth/me", &cookie).await).await;
    assert_eq!(me["username"], "ana");
    assert_eq!(me["permissions"].as_array().unwrap().len(), 8, "admin has every permission");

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

    let log = api.store.audit_entries(AuditFilter::newest(10)).await.unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!((log[0].username.as_str(), log[0].outcome.as_str()), ("bob", "failure"));
    assert_eq!(log[0].ip, "10.0.0.7");
}

async fn login_from(api: &Api, client_ip: &str) -> StatusCode {
    let request = Request::post("/api/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-siem-request", "1")
        .header("x-siem-client-ip", client_ip);
    let body = json!({ "username": "ana", "password": "wrong password" }).to_string();
    api.send(request.body(Body::from(body)).unwrap()).await.status()
}

#[tokio::test]
async fn the_client_address_header_is_only_believed_from_the_proxy() {
    // Straight from a browser, the header is a forgery: it must neither show up in
    // the audit log nor give each attempt a fresh throttle bucket.
    let direct = api().await;
    for n in 0..6 {
        login_from(&direct, &format!("192.0.2.{n}")).await;
    }
    let log = direct.store.audit_entries(AuditFilter::newest(50)).await.unwrap();
    assert!(log.iter().all(|e| e.ip == "10.0.0.7"));
    assert!(log.iter().any(|e| e.outcome == "throttled"));

    // Behind Envoy, the header is the person's address, and each has its own bucket.
    let proxied = api_with(vec![[10, 0, 0, 7].into()]).await;
    for n in 0..6 {
        assert_eq!(login_from(&proxied, &format!("192.0.2.{n}")).await, StatusCode::UNAUTHORIZED);
    }
    let log = proxied.store.audit_entries(AuditFilter::newest(50)).await.unwrap();
    assert_eq!(log.len(), 6);
    assert!(log.iter().any(|e| e.ip == "192.0.2.5"));
    // A missing or broken header falls back to the proxy's address.
    login_from(&proxied, "not an address").await;
    let log = proxied.store.audit_entries(AuditFilter::newest(1)).await.unwrap();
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
    let log = api.store.audit_entries(AuditFilter::newest(50)).await.unwrap();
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
    assert_eq!(
        (&result["events"][0]["src_country"], &result["events"][0]["src_lists"]),
        (&json!("NL"), &json!("cins"))
    );
    assert_eq!(result["events"][0]["timestamp"], "2026-12-11T14:40:00.000Z");
    let cursor = result["next_cursor"].as_str().unwrap();
    assert_eq!(cursor, "1796999999999_0190c6b0-0000-7000-8000-000000000001");

    let result = body(api.get(&format!("/api/events?{RANGE}&cursor={cursor}"), &cookie).await).await;
    assert_eq!(result["next_cursor"], Value::Null);
    assert!(api.queries.lock().unwrap()[1].contains("cursor_ms"));

    let entry = &api.store.audit_entries(AuditFilter::newest(2)).await.unwrap()[1];
    assert_eq!(entry.action, "events.search");
    assert!(entry.detail.contains("1.2.3.4"));
}

#[tokio::test]
async fn summary_describes_the_same_filters_and_is_audited() {
    let api = api().await;
    let cookie = api.session().await;
    let response = api.get(&format!("/api/events/summary?{RANGE}&port=22"), &cookie).await;
    assert_eq!(response.status(), StatusCode::OK);
    let summary = body(response).await;
    // A day in at most 120 steps.
    assert_eq!(summary["step_ms"], 15 * 60 * 1000);
    assert_eq!(summary["buckets"][0], json!({ "time": 1_797_000_000_000_i64, "counts": [0, 7, 0, 0, 1] }));
    assert_eq!(summary["buckets"].as_array().unwrap().len(), 2);
    assert_eq!(summary["figures"]["blocked"], 4);
    assert_eq!(summary["previous"], Value::Null, "no comparison with a period we have no data for");
    assert_eq!(summary["facets"]["src_ip"][0]["value"], "1.2.3.4");
    assert_eq!(
        summary["facets"]["listed"][0],
        json!({ "value": "1.2.3.4", "note": "cins", "events": 9, "last_seen": 1_797_000_000_000_i64 })
    );
    assert_eq!(summary["figures"]["listed"], 9);
    assert!(api.queries.lock().unwrap().iter().all(|sql| sql.contains("dst_port = {port:UInt16}")));
    assert_eq!(api.store.audit_entries(AuditFilter::newest(1)).await.unwrap()[0].action, "events.summary");

    let paged = api.get(&format!("/api/events/summary?{RANGE}&limit=5"), &cookie).await;
    assert_eq!(paged.status(), StatusCode::BAD_REQUEST);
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

#[tokio::test]
async fn changing_the_password_needs_the_old_one_and_ends_other_sessions() {
    let api = api().await;
    let (here, elsewhere) = (api.session().await, api.session().await);
    let change = async |current: &str, new: &str| {
        api.post("/api/account/password", &here, json!({ "current": current, "new": new })).await
    };
    assert_eq!(change("wrong password", "a brand new password").await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(change(PASSWORD, "short").await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(api.get("/api/auth/me", &elsewhere).await.status(), StatusCode::OK);

    assert_eq!(change(PASSWORD, "a brand new password").await.status(), StatusCode::NO_CONTENT);
    assert_eq!(api.get("/api/auth/me", &here).await.status(), StatusCode::OK);
    assert_eq!(api.get("/api/auth/me", &elsewhere).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(api.login("ana", PASSWORD).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(api.login("ana", "a brand new password").await.status(), StatusCode::OK);

    let log = api.store.audit_entries(AuditFilter::newest(50)).await.unwrap();
    let changes: Vec<_> =
        log.iter().filter(|e| e.action == "password.change").map(|e| e.outcome.as_str()).collect();
    assert_eq!(changes, ["success", "failure"]);
    assert!(log.iter().all(|e| !e.detail.contains("password")), "passwords never reach the log");
}

#[tokio::test]
async fn a_stolen_session_cannot_guess_the_password() {
    let api = api().await;
    let cookie = api.session().await;
    let guess = json!({ "current": "wrong password", "new": "a brand new password" });
    for _ in 0..5 {
        let status = api.post("/api/account/password", &cookie, guess.clone()).await.status();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let blocked = api.post("/api/account/password", &cookie, guess).await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn lists_and_ends_sessions() {
    let api = api().await;
    let (here, elsewhere) = (api.session().await, api.session().await);
    let list = body(api.get("/api/account/sessions", &here).await).await;
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list.iter().filter(|s| s["current"] == true).count(), 1);

    let ended = api.post("/api/account/sessions/end-others", &here, json!({})).await;
    assert_eq!(body(ended).await, json!({ "ended": 1 }));
    assert_eq!(api.get("/api/auth/me", &elsewhere).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(api.get("/api/auth/me", &here).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_audit_log_can_be_filtered_and_paged() {
    let api = api().await;
    api.login("bob", "wrong password").await;
    let cookie = api.session().await;
    let get = async |query: &str| body(api.get(&format!("/api/audit{query}"), &cookie).await).await;

    let failed = get("?user=BOB").await;
    assert_eq!(failed["entries"][0]["outcome"], "failure");
    assert_eq!(failed["entries"][0]["ip"], "10.0.0.7");
    assert_eq!(failed["next_before"], Value::Null);

    // Looking at the log is logged, but not once per page.
    let first = get("?limit=1").await;
    assert_eq!(first["entries"][0]["action"], "audit.view");
    let before = first["next_before"].as_i64().unwrap();
    let second = get(&format!("?limit=1&before={before}")).await;
    assert_eq!(second["entries"][0]["id"].as_i64().unwrap(), before - 1);

    let logins = get("?action=login").await;
    assert_eq!(logins["entries"].as_array().unwrap().len(), 2);
    let bad = api.get("/api/audit?limit=1000", &cookie).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn alerts_are_handled_with_a_history_and_audited() {
    let api = api().await;
    let cookie = api.session().await;
    let list = body(api.get("/api/alerts", &cookie).await).await;
    assert_eq!(list["alerts"][0]["status"], "new");
    assert_eq!(list["alerts"][0]["first_seen"], "2026-12-11T14:40:00.000Z");
    assert_eq!(list["counts"]["new"], 1);

    let path = format!("/api/alerts/{ALERT}");
    for bad in [json!({}), json!({ "status": "done" }), json!({ "note": "x".repeat(4001) })] {
        assert_eq!(api.post(&path, &cookie, bad).await.status(), StatusCode::BAD_REQUEST);
    }
    let changed =
        api.post(&path, &cookie, json!({ "status": "investigating", "note": "Checking the gateway" })).await;
    assert_eq!(changed.status(), StatusCode::OK);
    let changed = body(changed).await;
    assert_eq!(changed["alert"]["status"], "investigating");
    assert_eq!(changed["alert"]["status_by"], "ana");
    assert_eq!(changed["activity"][0]["note"], "Checking the gateway");

    // Closed alerts leave the default (open) list but are still counted.
    api.post(&path, &cookie, json!({ "status": "false_positive" })).await;
    let open = body(api.get("/api/alerts", &cookie).await).await;
    assert_eq!(open["alerts"].as_array().unwrap().len(), 0);
    assert_eq!(open["counts"]["false_positive"], 1);
    let closed = body(api.get("/api/alerts?status=closed", &cookie).await).await;
    assert_eq!(closed["alerts"].as_array().unwrap().len(), 1);
    assert_eq!(api.get("/api/alerts?status=nonsense", &cookie).await.status(), StatusCode::BAD_REQUEST);
    // Without the CSRF header, nothing changes.
    let request = Request::post(&path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(json!({ "status": "new" }).to_string()))
        .unwrap();
    assert_eq!(api.send(request).await.status(), StatusCode::FORBIDDEN);

    let actions: Vec<String> = api
        .store
        .audit_entries(AuditFilter::newest(20))
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.action)
        .collect();
    assert_eq!(actions.iter().filter(|a| *a == "alert.update").count(), 2);
    assert!(actions.contains(&"alerts.view".to_owned()));
}

#[tokio::test]
async fn devices_show_when_they_were_last_heard_from() {
    let api = api().await;
    let cookie = api.session().await;
    let devices = body(api.get("/api/devices", &cookie).await).await;
    let gw = &devices[0];
    assert_eq!((&gw["host"], &gw["status"], &gw["agent"]), (&json!("gw"), &json!("quiet"), &json!(false)));
    assert_eq!(gw["hourly"].as_array().unwrap().len(), 24);
    assert_eq!(api.get("/api/devices", "").await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn installers_contain_the_agent_the_ca_and_a_certified_address() {
    use base64::Engine;
    use std::io::Read;

    let dir = tempfile::tempdir().unwrap();
    for (path, content) in [
        ("linux-x86_64/siem-agent", "agent for x86"),
        ("linux-aarch64/siem-agent", "agent for arm"),
        ("macos/siem-agent", "agent for mac"),
        ("windows-x86_64/siem-agent.exe", "agent for windows"),
    ] {
        let path = dir.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    let key = rcgen::KeyPair::generate().unwrap();
    let names = vec!["collector".to_owned(), "siem.lab".to_owned(), "192.168.1.20".to_owned()];
    let cert = rcgen::CertificateParams::new(names).unwrap().self_signed(&key).unwrap();
    std::fs::write(dir.path().join("collector.crt"), cert.pem()).unwrap();
    std::fs::write(
        dir.path().join("ca.crt"),
        "-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    // An agent CA for sign-in.
    let aca_key = rcgen::KeyPair::generate().unwrap();
    let mut aca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    aca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let aca = aca_params.self_signed(&aca_key).unwrap();
    std::fs::write(dir.path().join("agent-ca.crt"), aca.pem()).unwrap();
    std::fs::write(dir.path().join("agent-ca.key"), aca_key.serialize_pem()).unwrap();
    let config = siem_api::agents::AgentsConfig {
        dir: dir.path().to_owned(),
        ca_file: dir.path().join("ca.crt"),
        collector_cert_file: dir.path().join("collector.crt"),
        port: 6514,
        agent_ca_cert: dir.path().join("agent-ca.crt"),
        agent_ca_key: dir.path().join("agent-ca.key"),
        revocation_file: dir.path().join("agents/revoked"),
    };
    let api = build(vec![], Some(config)).await;
    let cookie = api.session().await;

    let info = body(api.get("/api/agent", &cookie).await).await;
    assert_eq!(info["servers"], json!(["siem.lab", "192.168.1.20"]), "Docker-only names are left out");
    assert_eq!(info["systems"], json!(["linux", "macos", "windows"]));

    let bad = api.get("/api/agent/installer?system=linux&server=evil.example&name=x", &cookie).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST, "only names from the certificate");

    // macOS is offered (its binary is present) and carries the universal payload.
    let mac = api.get("/api/agent/installer?system=macos&server=siem.lab&name=mac-1", &cookie).await;
    assert_eq!(mac.status(), StatusCode::OK);
    assert!(
        mac.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("install-drix-agent-macos.sh")
    );
    let mac_script =
        String::from_utf8(mac.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let mac_sha: String = sha2::Sha256::digest(b"agent for mac").iter().map(|b| format!("{b:02x}")).collect();
    assert!(mac_script.contains("SERVER='siem.lab:6514'"));
    assert!(mac_script.contains(&mac_sha) && !mac_script.contains("{{"));

    let response = api.get("/api/agent/installer?system=linux&server=siem.lab&name=web-01", &cookie).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().contains("install-drix-agent.sh")
    );
    let script =
        String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(script.contains("SERVER='siem.lab:6514'"));
    assert!(script.contains("TESTCA"));
    assert!(!script.contains("{{"), "every placeholder is filled in");
    // The x86 payload unpacks to exactly the agent, and its checksum is in the script.
    let payload = script
        .split("agent_x86_64() {\n    cat <<'PAYLOAD'\n")
        .nth(1)
        .unwrap()
        .split("\nPAYLOAD")
        .next()
        .unwrap();
    let packed = base64::engine::general_purpose::STANDARD.decode(payload.replace('\n', "")).unwrap();
    let mut agent = String::new();
    flate2::read::GzDecoder::new(packed.as_slice()).read_to_string(&mut agent).unwrap();
    assert_eq!(agent, "agent for x86");
    let sha: String = sha2::Sha256::digest(b"agent for x86").iter().map(|b| format!("{b:02x}")).collect();
    assert!(script.contains(&sha));

    let windows = api.get("/api/agent/installer?system=windows&server=192.168.1.20&name=pc-7", &cookie).await;
    assert!(
        windows.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().contains("drix-agent-windows.zip")
    );
    let windows = windows.into_body().collect().await.unwrap().to_bytes();
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(windows.to_vec())).unwrap();
    let mut exe = String::new();
    zip.by_name("drix-agent.exe").unwrap().read_to_string(&mut exe).unwrap();
    assert_eq!(exe, "agent for windows");
    let mut script = Vec::new();
    zip.by_name("install-drix-agent.ps1").unwrap().read_to_end(&mut script).unwrap();
    assert!(script.starts_with("\u{feff}".as_bytes()), "PowerShell needs a byte order mark for UTF-8");
    let script = String::from_utf8(script).unwrap();
    assert!(script.contains("$Server = '192.168.1.20:6514'\r\n"));
    let sha: String = sha2::Sha256::digest(b"agent for windows").iter().map(|b| format!("{b:02x}")).collect();
    assert!(script.contains(&sha) && !script.contains("{{"));

    // The Windows zip carries the device certificate and key as files.
    let mut names: Vec<String> = Vec::new();
    for i in 0..zip.len() {
        {
            let f = zip.by_index(i).unwrap();
            names.push(f.name().unwrap().into_owned());
        }
    }
    assert!(names.contains(&"drix-agent.crt".to_owned()) && names.contains(&"drix-agent.key".to_owned()));

    // Three installers downloaded (Linux, macOS, Windows) -> three certificates.
    let log = api.store.audit_entries(AuditFilter::newest(10)).await.unwrap();
    assert_eq!(log.iter().filter(|e| e.action == "agent.enroll").count(), 3);
    let certs = api.store.agent_certs().await.unwrap();
    assert_eq!(certs.len(), 3);
    assert!(
        certs.iter().any(|c| c.name == "web-01")
            && certs.iter().any(|c| c.name == "mac-1")
            && certs.iter().any(|c| c.name == "pc-7")
    );

    // Revoking one writes it to the revocation file the collector reads.
    let serial = certs.iter().find(|c| c.name == "web-01").unwrap().serial.clone();
    assert_eq!(
        api.post(&format!("/api/agent/certs/{serial}/revoke"), &cookie, json!({})).await.status(),
        StatusCode::NO_CONTENT
    );
    let revoked = std::fs::read_to_string(dir.path().join("agents/revoked")).unwrap();
    assert_eq!(revoked.trim(), serial);
    // A viewer-less check: revoke needs the manage_devices permission (ana is admin, ok).
    assert_eq!(api.get("/api/agent/certs", &cookie).await.status(), StatusCode::OK);

    // Uninstalling an agent queues a signed command for the collector to relay, and
    // revokes the certificate too.
    let mac_serial = certs.iter().find(|c| c.name == "mac-1").unwrap().serial.clone();
    assert_eq!(
        api.post(&format!("/api/agent/certs/{mac_serial}/uninstall"), &cookie, json!({ "reason": "decommissioned" }))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let command_file = std::fs::read_to_string(dir.path().join(format!("agents/commands/{mac_serial}"))).unwrap();
    let command: serde_json::Value = serde_json::from_str(&command_file).unwrap();
    assert_eq!(command["command"], "uninstall");
    assert_eq!(command["serial"], mac_serial);
    // The signature verifies against the SIEM's command key, so an agent would act on
    // it. A different serial in the message must not verify against the same signature.
    let key = siem_api::commands::signing_key(&api.store).await.unwrap();
    let issued_at = command["issued_at"].as_i64().unwrap();
    let sig_hex = command["sig"].as_str().unwrap();
    let sig_bytes: Vec<u8> =
        (0..sig_hex.len()).step_by(2).map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).unwrap()).collect();
    let signature = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
    use ed25519_dalek::Verifier;
    // Format version 2: the empty field is the command's argument (none for uninstall).
    let good = format!("drix-agent-command\n2\nuninstall\n{mac_serial}\n\n{issued_at}");
    assert!(key.verifying_key().verify(good.as_bytes(), &signature).is_ok());
    let wrong = format!("drix-agent-command\n2\nuninstall\n{serial}\n\n{issued_at}");
    assert!(key.verifying_key().verify(wrong.as_bytes(), &signature).is_err());
    // It is revoked as well, and the Devices list shows the pending command and the
    // per-device uninstall key.
    let revoked = std::fs::read_to_string(dir.path().join("agents/revoked")).unwrap();
    assert!(revoked.lines().any(|l| l.trim() == mac_serial));
    let mac = api.store.agent_certs().await.unwrap().into_iter().find(|c| c.name == "mac-1").unwrap();
    assert_eq!(mac.pending_command.as_deref(), Some("uninstall"));
    assert!(mac.uninstall_key.is_some());
    // The reason and requester are recorded, ready to show once the agent confirms.
    assert_eq!(mac.uninstall_reason.as_deref(), Some("decommissioned"));
    assert_eq!(mac.uninstall_requested_by.as_deref(), Some("ana"));
    assert!(mac.uninstall_requested_at.is_some() && mac.uninstall_confirmed_at.is_none());
    // The certificate list reports it as uninstalling (asked, not yet confirmed).
    let listed = body(api.get("/api/agent/certs", &cookie).await).await;
    let mac_row = listed.as_array().unwrap().iter().find(|c| c["name"] == "mac-1").unwrap();
    assert_eq!(mac_row["status"], "uninstalling");
    assert_eq!(mac_row["uninstall_reason"], "decommissioned");

    // Cancelling removes the command file again.
    assert_eq!(
        api.post(&format!("/api/agent/certs/{mac_serial}/cancel-command"), &cookie, json!({})).await.status(),
        StatusCode::NO_CONTENT
    );
    assert!(!dir.path().join(format!("agents/commands/{mac_serial}")).exists());

    // Updating refuses gracefully until the agent has reported which build it runs (the
    // stub reports none), rather than pushing a binary blindly.
    let pc_serial = certs.iter().find(|c| c.name == "pc-7").unwrap().serial.clone();
    assert_eq!(
        api.post(&format!("/api/agent/certs/{pc_serial}/update"), &cookie, json!({})).await.status(),
        StatusCode::BAD_REQUEST
    );

    // A one-time install token downloads the installer with no session, once.
    let minted = body(
        api.post("/api/agent/install-token", &cookie, json!({ "system": "linux", "server": "siem.lab", "name": "curl-1" }))
            .await,
    )
    .await;
    let token = minted["token"].as_str().unwrap().to_owned();
    // No cookie: the token in the URL is the only authorisation.
    let download = api.get(&format!("/api/agent/install?token={token}"), "").await;
    assert_eq!(download.status(), StatusCode::OK);
    let script = String::from_utf8(download.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(script.starts_with("#!/bin/sh") && script.contains("SERVER='siem.lab:6514'"));
    // It works only once, and an unknown token is refused.
    assert_eq!(api.get(&format!("/api/agent/install?token={token}"), "").await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(api.get("/api/agent/install?token=deadbeef", "").await.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn permissions_gate_endpoints_and_management() {
    use siem_api::perm::Permission;
    let api = api().await;
    // ana is admin; make a read-only viewer and an analyst, with per-account
    // permissions. (ReadOnly is created as a preset too, used later in the test.)
    let analyst_perms = [
        Permission::ViewEvents,
        Permission::ViewAlerts,
        Permission::HandleAlerts,
        Permission::ViewDevices,
        Permission::ViewAudit,
    ];
    api.store.create_role("ReadOnly", &[Permission::ViewEvents]).await.unwrap();
    api.store
        .add_user("view", &hash_password("correct horse 2").unwrap(), &[Permission::ViewEvents])
        .await
        .unwrap();
    api.store.add_user("ally", &hash_password("correct horse 3").unwrap(), &analyst_perms).await.unwrap();
    let admin = api.session().await;
    let viewer = api.session_as("view", "correct horse 2").await;
    let analyst = api.session_as("ally", "correct horse 3").await;

    // Viewer may read events, but not alerts, audit, devices or admin.
    assert_eq!(api.get(&format!("/api/events?{RANGE}"), &viewer).await.status(), StatusCode::OK);
    for (path, forbidden) in
        [("/api/alerts", true), ("/api/audit", true), ("/api/devices", true), ("/api/admin", true)]
    {
        let want = if forbidden { StatusCode::FORBIDDEN } else { StatusCode::OK };
        assert_eq!(api.get(path, &viewer).await.status(), want, "viewer {path}");
    }
    // The viewer's own /me lists only the one permission.
    assert_eq!(body(api.get("/api/auth/me", &viewer).await).await["permissions"], json!(["view_events"]));

    // Analyst may view and handle alerts, but not manage users or devices.
    assert_eq!(api.get("/api/alerts", &analyst).await.status(), StatusCode::OK);
    assert_eq!(api.get("/api/admin", &analyst).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(api.get("/api/agent", &analyst).await.status(), StatusCode::FORBIDDEN);

    // Admin manages accounts. Self-lockout guards hold.
    assert_eq!(
        api.post(
            "/api/admin/users",
            &admin,
            json!({ "username": "nnew", "password": "correct horse 4",
                    "permissions": ["view_events", "view_alerts", "view_devices"] })
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        api.patch(
            &format!("/api/admin/users/{}", "view"),
            &admin,
            json!({ "permissions": ["view_events", "view_alerts", "handle_alerts"] })
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        api.patch("/api/admin/users/ana", &admin, json!({ "permissions": ["view_events"] })).await.status(),
        StatusCode::BAD_REQUEST,
        "no changing your own permissions"
    );
    assert_eq!(
        api.delete("/api/admin/users/ana", &admin).await.status(),
        StatusCode::BAD_REQUEST,
        "no deleting yourself"
    );
    assert_eq!(api.delete("/api/admin/users/nnew", &admin).await.status(), StatusCode::NO_CONTENT);

    // A non-admin cannot reach management at all.
    assert_eq!(
        api.post(
            "/api/admin/users",
            &analyst,
            json!({ "username": "x", "password": "correct horse 9", "permissions": ["view_events"] })
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Built-in roles are protected; custom ones can be edited and deleted when unused.
    let admin_role_id =
        api.store.roles().await.unwrap().into_iter().find(|r| r.name == "Administrator").unwrap().id;
    assert_eq!(
        api.delete(&format!("/api/admin/roles/{admin_role_id}"), &admin).await.status(),
        StatusCode::BAD_REQUEST
    );
    let ro_id = api.store.roles().await.unwrap().into_iter().find(|r| r.name == "ReadOnly").unwrap().id;
    // Presets are never "assigned" to anyone, so a custom one deletes freely.
    assert_eq!(
        api.delete(&format!("/api/admin/roles/{ro_id}"), &admin).await.status(),
        StatusCode::NO_CONTENT
    );
}
