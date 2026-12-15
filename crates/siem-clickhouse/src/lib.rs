//! A small ClickHouse client over its HTTPS interface.
//!
//! Written by hand instead of using a driver because we need little (insert
//! NDJSON, run a parameterised SELECT) and because the collector relies on
//! details a driver would hide: NDJSON bodies can be written to disk and replayed
//! byte for byte, and each insert carries a deduplication token.

use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use reqwest::{Client, StatusCode, Url};
use rustls_platform_verifier::BuilderVerifierExt;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid ClickHouse configuration: {0}")]
    Config(String),
    /// Never got a complete answer. The request may or may not have been executed.
    #[error("cannot reach ClickHouse: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("ClickHouse returned {status} (code {code:?}): {message}")]
    Server { status: StatusCode, code: Option<u32>, message: String },
    #[error("unexpected response from ClickHouse: {0}")]
    Decode(#[from] serde_json::Error),
}

impl Error {
    /// True if the *data* was rejected, so sending the same bytes again can never
    /// work. Everything else (network, wrong password, missing table, disk full,
    /// overload) can be fixed on the server side, so retrying makes sense.
    ///
    /// Codes: <https://github.com/ClickHouse/ClickHouse/blob/master/src/Common/ErrorCodes.cpp>
    pub fn is_bad_data(&self) -> bool {
        const BAD_DATA: &[u32] = &[
            6,   // CANNOT_PARSE_TEXT
            25,  // CANNOT_PARSE_ESCAPE_SEQUENCE
            26,  // CANNOT_PARSE_QUOTED_STRING
            27,  // CANNOT_PARSE_INPUT_ASSERTION_FAILED
            38,  // CANNOT_PARSE_DATE
            41,  // CANNOT_PARSE_DATETIME
            53,  // TYPE_MISMATCH
            72,  // CANNOT_PARSE_NUMBER
            117, // INCORRECT_DATA
            376, // CANNOT_PARSE_UUID
            441, // CANNOT_PARSE_DOMAIN_VALUE_FROM_STRING
            675, // CANNOT_PARSE_IPV4
            676, // CANNOT_PARSE_IPV6
            691, // UNKNOWN_ELEMENT_OF_ENUM
        ];
        matches!(self, Error::Server { code: Some(code), .. } if BAD_DATA.contains(code))
    }
}

/// Connection settings, embedded in the configuration file of each service. Every
/// service has its own least-privilege ClickHouse user.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub url: String,
    pub user: String,
    /// The password stays in its own file so configuration can be shared freely.
    pub password_file: PathBuf,
    /// PEM file with the CA that signed ClickHouse's certificate. When set, *only*
    /// this CA is trusted. When absent, the system's trust store is used.
    pub ca_file: Option<PathBuf>,
}

#[derive(Clone)]
pub struct ClickHouse {
    client: Client,
    url: Url,
    user: String,
    password: String,
}

impl ClickHouse {
    /// Reads the files named in `config`. Does not connect yet.
    pub fn new(config: &Config, timeout: Duration) -> Result<Self, Error> {
        let url = Url::parse(&config.url).map_err(|e| Error::Config(format!("{}: {e}", config.url)))?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if url.scheme() != "https" && !loopback {
            return Err(Error::Config("url must use https:// (plain http only for localhost)".into()));
        }
        // Editors like to add a newline at the end of a file.
        let password = read(&config.password_file)?.trim_end_matches(['\r', '\n']).to_owned();
        if password.is_empty() {
            return Err(Error::Config(format!("{} is empty", config.password_file.display())));
        }
        let builder = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(timeout)
            // Never forward credentials or logs to wherever a redirect or a
            // HTTP_PROXY variable points.
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        // TLS 1.3 with the post-quantum key exchange only (see siem-tls).
        // ClickHouse is configured to accept nothing else either.
        let kx = siem_tls::KeyExchange::PostQuantum;
        let tls = match &config.ca_file {
            Some(path) => siem_tls::client_config(path, kx),
            None => siem_tls::client_builder(kx)
                .and_then(|b| Ok(b.with_platform_verifier()?.with_no_client_auth())),
        }
        .map_err(|e| Error::Config(format!("TLS: {e:#}")))?;
        let builder = builder.tls_backend_preconfigured(tls);
        Ok(Self { client: builder.build()?, url, user: config.user.clone(), password })
    }

    /// Inserts newline-delimited JSON. `token` identifies this batch: ClickHouse
    /// ignores a second insert with the same token, so a batch can safely be sent
    /// again after a timeout left it unclear whether the first attempt arrived.
    pub async fn insert_ndjson(&self, table: &str, body: Bytes, token: &str) -> Result<(), Error> {
        let query = format!("INSERT INTO {table} FORMAT JSONEachRow");
        let params = [
            ("query", query.as_str()),
            ("insert_deduplication_token", token),
            // Wait until the data is really written before answering.
            ("async_insert", "0"),
            // A field without a column must be an error, not silent data loss.
            ("input_format_skip_unknown_fields", "0"),
        ];
        self.send(&params, body).await.map(drop)
    }

    /// Runs a SELECT and decodes one `T` per row.
    ///
    /// Values go in `params` and are referenced as `{name:Type}` in the SQL.
    /// ClickHouse substitutes them after parsing, so user input can never become
    /// part of the query text. Do not build `sql` from user input.
    pub async fn select<T: DeserializeOwned>(
        &self,
        sql: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<T>, Error> {
        self.select_with(sql, params, &[]).await
    }

    /// [`select`](Self::select) with ClickHouse settings for this query only, for
    /// example `("readonly", "2")`.
    pub async fn select_with<T: DeserializeOwned>(
        &self,
        sql: &str,
        params: &[(&str, String)],
        settings: &[(&str, &str)],
    ) -> Result<Vec<T>, Error> {
        let names: Vec<String> = params.iter().map(|(name, _)| format!("param_{name}")).collect();
        let mut url_params: Vec<(&str, &str)> =
            names.iter().zip(params).map(|(name, (_, value))| (name.as_str(), value.as_str())).collect();
        url_params.extend_from_slice(settings);
        // Buffer the result on the server, so an error halfway through arrives as
        // an HTTP error and not as a truncated "200 OK".
        url_params.push(("wait_end_of_query", "1"));
        let body = self.send(&url_params, Bytes::from(format!("{sql} FORMAT JSONEachRow"))).await?;
        body.split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).map_err(Error::from))
            .collect()
    }

    /// Runs a statement that returns nothing, such as `SYSTEM RELOAD DICTIONARY`.
    pub async fn execute(&self, sql: &str) -> Result<(), Error> {
        self.send(&[], Bytes::from(sql.to_owned())).await.map(drop)
    }

    pub async fn ping(&self) -> Result<(), Error> {
        self.send(&[], Bytes::from_static(b"SELECT 1")).await.map(drop)
    }

    async fn send(&self, params: &[(&str, &str)], body: Bytes) -> Result<Bytes, Error> {
        let mut url = self.url.clone();
        url.query_pairs_mut().extend_pairs(params);
        let response = self
            .client
            .post(url)
            .header("X-ClickHouse-User", &self.user)
            .header("X-ClickHouse-Key", &self.password)
            .body(body)
            .send()
            .await
            // The URL contains query parameters; keep those out of error logs.
            .map_err(reqwest::Error::without_url)?;

        let status = response.status();
        let code =
            response.headers().get("X-ClickHouse-Exception-Code").and_then(|v| v.to_str().ok()?.parse().ok());
        let body = response.bytes().await.map_err(reqwest::Error::without_url)?;
        if status.is_success() && code.is_none() {
            return Ok(body);
        }
        let message: String = String::from_utf8_lossy(&body).chars().take(500).collect();
        Err(Error::Server { status, code, message })
    }
}

fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|e| Error::Config(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect(url: &str) -> Result<ClickHouse, Error> {
        let config = Config {
            url: url.to_owned(),
            user: "u".to_owned(),
            // Any readable, non-empty file will do as a password here.
            password_file: concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml").into(),
            ca_file: None,
        };
        ClickHouse::new(&config, Duration::from_secs(1))
    }

    #[test]
    fn refuses_plain_http_except_on_loopback() {
        assert!(matches!(connect("http://10.0.0.5:8123"), Err(Error::Config(_))));
        assert!(connect("http://127.0.0.1:8123").is_ok());
        assert!(connect("https://clickhouse:8443").is_ok());
    }

    #[test]
    fn only_data_errors_are_permanent() {
        let server = |code| Error::Server {
            status: StatusCode::BAD_REQUEST,
            code: Some(code),
            message: String::new(),
        };
        assert!(server(27).is_bad_data());
        assert!(!server(516).is_bad_data()); // AUTHENTICATION_FAILED
        assert!(!server(60).is_bad_data()); // UNKNOWN_TABLE
        assert!(!server(252).is_bad_data()); // TOO_MANY_PARTS
    }
}
