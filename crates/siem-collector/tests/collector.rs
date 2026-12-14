//! Runs the whole collector against a fake ClickHouse that can be switched off.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use siem_collector::Collector;
use siem_collector::config::Config;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Up,
    Down,
    /// Stores the batch but reports a failure, like a connection lost at the end.
    StoreThenFail,
    RejectData,
}

/// Imitates the parts of ClickHouse we depend on, including deduplication.
struct Fake {
    mode: Mutex<Mode>,
    rows: Mutex<Vec<Value>>,
    tokens: Mutex<HashSet<String>>,
}

impl Fake {
    async fn start() -> (Arc<Self>, String) {
        let fake =
            Arc::new(Fake { mode: Mutex::new(Mode::Up), rows: Mutex::default(), tokens: Mutex::default() });
        let app = Router::new().fallback(handle).with_state(Arc::clone(&fake));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (fake, url)
    }

    fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn messages(&self) -> Vec<String> {
        self.rows.lock().unwrap().iter().map(|r| r["message"].as_str().unwrap().to_owned()).collect()
    }

    async fn wait_for(&self, count: usize) -> Vec<String> {
        for _ in 0..200 {
            if self.messages().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let messages = self.messages();
        assert_eq!(messages.len(), count, "{messages:?}");
        messages
    }
}

async fn handle(
    State(fake): State<Arc<Fake>>,
    Query(params): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    assert_eq!(headers["X-ClickHouse-User"], "siem_ingest");
    assert_eq!(headers["X-ClickHouse-Key"], "secret");
    let mode = *fake.mode.lock().unwrap();
    let down = || (StatusCode::SERVICE_UNAVAILABLE, "down").into_response();
    if mode == Mode::Down {
        return down();
    }
    let Some((_, token)) = params.iter().find(|(k, _)| k == "insert_deduplication_token") else {
        return "1\n".into_response(); // ping
    };
    if mode == Mode::RejectData {
        let code = [("X-ClickHouse-Exception-Code", "117")];
        return (StatusCode::BAD_REQUEST, code, "INCORRECT_DATA").into_response();
    }
    if fake.tokens.lock().unwrap().insert(token.clone()) {
        fake.rows.lock().unwrap().extend(body.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()));
    }
    if mode == Mode::StoreThenFail { down() } else { StatusCode::OK.into_response() }
}

/// `extra` is inserted at the top level of the TOML file.
fn config(url: &str, dir: &Path, extra: &str) -> Config {
    std::fs::write(dir.join("password"), "secret\n").unwrap();
    let dir = dir.display();
    toml::from_str(&format!(
        r#"
        timezone = "UTC"
        allowed_senders = ["127.0.0.0/8"]
        udp_listen = "127.0.0.1:0"
        tcp_listen = "127.0.0.1:0"
        {extra}
        [batch]
        max_delay_ms = 20
        [spool]
        dir = "{dir}/spool"
        [clickhouse]
        url = "{url}"
        user = "siem_ingest"
        password_file = "{dir}/password"
        "#
    ))
    .unwrap()
}

async fn send_udp(collector: &Collector, line: &str) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(line.as_bytes(), collector.udp.unwrap()).await.unwrap();
}

/// Waits for a counter; fails instead of hanging if it never gets there.
async fn until(mut done: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached within 10 s");
}

fn spooled_files(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("spool")).unwrap().filter(|e| e.as_ref().unwrap().path().is_file()).count()
}

#[tokio::test]
async fn udp_and_tcp_lines_arrive_normalised() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url) = Fake::start().await;
    let collector = Collector::start(config(&url, dir.path(), "")).await.unwrap();

    send_udp(&collector, "CEF:0|Ubiquiti|UniFi Network|9.4.19|201|Threat Detected|7|src=203.0.113.9 msg=u")
        .await;
    fake.wait_for(1).await;
    let mut tcp = TcpStream::connect(collector.tcp.unwrap()).await.unwrap();
    tcp.write_all(b"<13>one\n7 <13>two<13>three").await.unwrap();
    tcp.shutdown().await.unwrap();

    assert_eq!(fake.wait_for(4).await, ["u", "one", "two", "three"]);
    {
        let rows = fake.rows.lock().unwrap();
        assert_eq!(rows[0]["source_type"], "unifi");
        assert_eq!(rows[0]["src_ip"], "::ffff:203.0.113.9");
        assert_eq!(rows[0]["transport"], "udp");
        assert_eq!(rows[1]["transport"], "tcp");
    }
    collector.stop().await;
}

#[tokio::test]
async fn an_outage_is_bridged_by_the_spool_without_loss_or_duplicates() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url) = Fake::start().await;
    let collector = Collector::start(config(&url, dir.path(), "")).await.unwrap();

    // The worst case first: stored, but we are told it failed.
    fake.set(Mode::StoreThenFail);
    send_udp(&collector, "<13>ambiguous").await;
    fake.wait_for(1).await;
    fake.set(Mode::Down);
    for n in 0..5 {
        send_udp(&collector, &format!("<13>during outage {n}")).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    until(|| collector.metrics.spooled.get() == 6).await;
    assert!(spooled_files(dir.path()) >= 2);

    fake.set(Mode::Up);
    let messages = fake.wait_for(6).await;
    assert_eq!(messages[0], "ambiguous");
    assert_eq!(messages.iter().collect::<HashSet<_>>().len(), 6);
    until(|| spooled_files(dir.path()) == 0).await;
    collector.stop().await;
}

#[tokio::test]
async fn events_survive_a_restart_during_an_outage() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url) = Fake::start().await;
    fake.set(Mode::Down);
    let collector = Collector::start(config(&url, dir.path(), "")).await.unwrap();
    send_udp(&collector, "<13>before restart").await;
    until(|| collector.metrics.received.get() == 1).await;
    collector.stop().await; // must flush to disk
    assert_eq!(spooled_files(dir.path()), 1);

    fake.set(Mode::Up);
    let collector = Collector::start(config(&url, dir.path(), "")).await.unwrap();
    assert_eq!(fake.wait_for(1).await, ["before restart"]);
    collector.stop().await;
}

#[tokio::test]
async fn rejected_batches_are_set_aside_and_do_not_block() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url) = Fake::start().await;
    let collector = Collector::start(config(&url, dir.path(), "")).await.unwrap();
    fake.set(Mode::RejectData);
    send_udp(&collector, "<13>poison").await;
    until(|| collector.metrics.dead_lettered.get() == 1).await;
    fake.set(Mode::Up);
    send_udp(&collector, "<13>fine").await;
    assert_eq!(fake.wait_for(1).await, ["fine"]);
    assert_eq!(std::fs::read_dir(dir.path().join("spool/dead")).unwrap().count(), 1);
    collector.stop().await;
}

#[tokio::test]
async fn unknown_senders_and_floods_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url) = Fake::start().await;
    let mut blocked = config(&url, dir.path(), "");
    blocked.allowed_senders = vec!["192.0.2.0/24".parse().unwrap()];
    let collector = Collector::start(blocked).await.unwrap();
    send_udp(&collector, "<13>nope").await;
    until(|| collector.metrics.rejected_senders.get() == 1).await;
    collector.stop().await;
    assert!(fake.messages().is_empty());

    let mut limited = config(&url, dir.path(), "");
    (limited.limits.events_per_second, limited.limits.burst) = (1, 3);
    let collector = Collector::start(limited).await.unwrap();
    for n in 0..20 {
        send_udp(&collector, &format!("<13>{n}")).await;
    }
    until(|| collector.metrics.received.get() == 20).await;
    assert!(collector.metrics.dropped_rate_limited.get() >= 10);
    collector.stop().await;
}

#[tokio::test]
async fn tls_with_client_certificates() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls_pki_types::{PrivateKeyDer, ServerName};
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};

    let dir = tempfile::tempdir().unwrap();
    let key = || KeyPair::generate().unwrap();
    let (ca_key, server_key, client_key) = (key(), key(), key());
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let sign = |name: &str, key: &KeyPair| {
        CertificateParams::new(vec![name.to_owned()]).unwrap().signed_by(key, &issuer).unwrap()
    };
    let server = sign("localhost", &server_key);
    let client = sign("client", &client_key);
    for (name, pem) in
        [("ca.crt", ca.pem()), ("server.crt", server.pem()), ("server.key", server_key.serialize_pem())]
    {
        std::fs::write(dir.path().join(name), pem).unwrap();
    }

    let (fake, url) = Fake::start().await;
    let d = dir.path().display();
    let tls = format!(
        "tls = {{ listen = \"127.0.0.1:0\", cert_file = \"{d}/server.crt\", \
         key_file = \"{d}/server.key\", client_ca_file = \"{d}/ca.crt\" }}"
    );
    let collector = Collector::start(config(&url, dir.path(), &tls)).await.unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let builder = || {
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots.clone())
    };
    let addr = collector.tls.unwrap();
    let send = |config: ClientConfig, text: &'static [u8]| async move {
        let tcp = TcpStream::connect(addr).await?;
        let name = ServerName::try_from("localhost").unwrap();
        let mut stream = TlsConnector::from(Arc::new(config)).connect(name, tcp).await?;
        stream.write_all(text).await?;
        stream.shutdown().await
    };

    // With TLS 1.3 the client may only notice the rejection later, so what counts
    // is that the message is not stored.
    let _ = send(builder().with_no_client_auth(), b"<13>anonymous\n").await;
    let key = PrivateKeyDer::try_from(client_key.serialize_der()).unwrap();
    let with_cert = builder().with_client_auth_cert(vec![client.der().clone()], key).unwrap();
    send(with_cert, b"<13>authenticated\n").await.unwrap();

    assert_eq!(fake.wait_for(1).await, ["authenticated"]);
    assert_eq!(fake.rows.lock().unwrap()[0]["transport"], "tls");
    collector.stop().await;
}
