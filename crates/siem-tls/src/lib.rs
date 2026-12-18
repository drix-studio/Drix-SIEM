//! The one TLS policy for every connection the SIEM makes or accepts.
//!
//! - **TLS 1.3 only.** No older version is offered or accepted.
//! - **Post-quantum key exchange.** The session keys come from X25519MLKEM768,
//!   which combines classical X25519 with ML-KEM-768 (NIST FIPS 203). The keys stay
//!   secret as long as *either* half is unbroken, which protects against "harvest
//!   now, decrypt later": recording traffic today and decrypting it once a large
//!   quantum computer exists.
//! - **Certificates stay classical** (ECDSA P-256). A signature only has to hold
//!   while the handshake runs, so a future quantum computer gains nothing against
//!   recorded traffic. Browsers do not accept post-quantum certificates yet.
//!
//! The Envoy proxy and ClickHouse are configured to match (deploy/envoy/envoy.yaml,
//! deploy/clickhouse/openssl.cnf).

use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, CommonState, ConfigBuilder, NamedGroup, RootCertStore, ServerConfig,
    SupportedProtocolVersion, WantsVerifier,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

pub use rustls;

/// TLS 1.3 and nothing older.
pub static VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The hybrid group every connection should end up with.
pub const POST_QUANTUM_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// Which key exchanges a connection may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchange {
    /// X25519MLKEM768 only: a peer without ML-KEM cannot connect. For links where
    /// both ends are ours.
    PostQuantum,
    /// X25519MLKEM768 whenever the peer has it, plain X25519 otherwise. For
    /// devices we do not control, like switches that send syslog.
    PreferPostQuantum,
}

/// aws-lc-rs with only TLS 1.3 cipher suites and the key exchanges of `kx`.
pub fn provider(kx: KeyExchange) -> Arc<CryptoProvider> {
    let base = aws_lc_rs::default_provider();
    let kx_groups: Vec<&'static dyn SupportedKxGroup> = match kx {
        KeyExchange::PostQuantum => vec![kx_group::X25519MLKEM768],
        KeyExchange::PreferPostQuantum => vec![kx_group::X25519MLKEM768, kx_group::X25519],
    };
    let cipher_suites =
        base.cipher_suites.iter().filter(|s| s.version() == &rustls::version::TLS13).copied().collect();
    Arc::new(CryptoProvider { cipher_suites, kx_groups, ..base })
}

pub fn load_certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<_> = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect)
        .with_context(|| format!("reading certificates from {}", path.display()))?;
    anyhow::ensure!(!certs.is_empty(), "{} contains no certificate", path.display());
    Ok(certs)
}

pub fn load_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).with_context(|| format!("reading private key from {}", path.display()))
}

/// Trusts only the certificates in `path`, not the system's store.
pub fn load_roots(path: &Path) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path)? {
        roots.add(cert).with_context(|| format!("adding a certificate from {}", path.display()))?;
    }
    Ok(roots)
}

/// A server that presents `cert_file`. With `client_ca`, clients must show a
/// certificate signed by that CA.
pub fn server_config(
    cert_file: &Path,
    key_file: &Path,
    client_ca: Option<&Path>,
    kx: KeyExchange,
) -> anyhow::Result<ServerConfig> {
    let provider = provider(kx);
    let builder =
        ServerConfig::builder_with_provider(Arc::clone(&provider)).with_protocol_versions(VERSIONS)?;
    let builder = match client_ca {
        None => builder.with_no_client_auth(),
        Some(path) => {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(load_roots(path)?), provider).build()?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    Ok(builder.with_single_cert(load_certs(cert_file)?, load_key(key_file)?)?)
}

/// The start of a client configuration, for callers that verify servers in
/// their own way. Most want [`client_config`].
pub fn client_builder(kx: KeyExchange) -> anyhow::Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    Ok(ClientConfig::builder_with_provider(provider(kx)).with_protocol_versions(VERSIONS)?)
}

/// A client that accepts only servers whose certificate the CA in `ca_file` signed.
pub fn client_config(ca_file: &Path, kx: KeyExchange) -> anyhow::Result<ClientConfig> {
    Ok(client_builder(kx)?.with_root_certificates(load_roots(ca_file)?).with_no_client_auth())
}

/// A client that also presents its own certificate (agent sign-in / mutual TLS).
pub fn client_config_with_cert(
    ca_file: &Path,
    cert_file: &Path,
    key_file: &Path,
    kx: KeyExchange,
) -> anyhow::Result<ClientConfig> {
    Ok(client_builder(kx)?
        .with_root_certificates(load_roots(ca_file)?)
        .with_client_auth_cert(load_certs(cert_file)?, load_key(key_file)?)?)
}

/// Whether the finished handshake of `connection` used the post-quantum group.
pub fn is_post_quantum(connection: &CommonState) -> bool {
    connection.negotiated_key_exchange_group().is_some_and(|g| g.name() == POST_QUANTUM_GROUP)
}

/// For people: "TLSv1_3, X25519MLKEM768, TLS13_AES_256_GCM_SHA384".
pub fn describe(connection: &CommonState) -> String {
    let unknown = || "?".to_owned();
    [
        connection.protocol_version().map_or_else(unknown, |v| format!("{v:?}")),
        connection.negotiated_key_exchange_group().map_or_else(unknown, |g| format!("{:?}", g.name())),
        connection.negotiated_cipher_suite().map_or_else(unknown, |s| format!("{:?}", s.suite())),
    ]
    .join(", ")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::{ClientConnection, ServerConnection};
    use rustls_pki_types::ServerName;

    struct Pki {
        dir: tempfile::TempDir,
    }

    impl Pki {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(vec![]).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca = ca_params.self_signed(&ca_key).unwrap();
            let issuer = Issuer::new(ca_params, ca_key);
            let key = KeyPair::generate().unwrap();
            let cert =
                CertificateParams::new(vec!["siem.test".into()]).unwrap().signed_by(&key, &issuer).unwrap();
            for (name, pem) in
                [("ca.crt", ca.pem()), ("server.crt", cert.pem()), ("server.key", key.serialize_pem())]
            {
                std::fs::write(dir.path().join(name), pem).unwrap();
            }
            Pki { dir }
        }
        fn path(&self, name: &str) -> std::path::PathBuf {
            self.dir.path().join(name)
        }
        fn server(&self, kx: KeyExchange) -> ServerConfig {
            server_config(&self.path("server.crt"), &self.path("server.key"), None, kx).unwrap()
        }
        fn client(&self, kx: KeyExchange) -> ClientConfig {
            client_config(&self.path("ca.crt"), kx).unwrap()
        }
        /// A client like an older device: TLS 1.2 and 1.3, classical groups only.
        fn classical_client(&self, versions: &[&'static SupportedProtocolVersion]) -> ClientConfig {
            let base = aws_lc_rs::default_provider();
            let classical = CryptoProvider { kx_groups: vec![kx_group::X25519, kx_group::SECP256R1], ..base };
            ClientConfig::builder_with_provider(Arc::new(classical))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(load_roots(&self.path("ca.crt")).unwrap())
                .with_no_client_auth()
        }
    }

    /// Runs a handshake in memory and returns the client's side of it.
    fn handshake(client: ClientConfig, server: ServerConfig) -> Result<ClientConnection, rustls::Error> {
        let name = ServerName::try_from("siem.test").unwrap();
        let mut client = ClientConnection::new(Arc::new(client), name)?;
        let mut server = ServerConnection::new(Arc::new(server))?;
        for _ in 0..10 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(client);
            }
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            server.read_tls(&mut buf.as_slice()).unwrap();
            let processed = server.process_new_packets();
            // The server's alert has to reach the client as well.
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            client.read_tls(&mut buf.as_slice()).unwrap();
            processed?;
            client.process_new_packets()?;
        }
        Err(rustls::Error::General("the handshake did not finish".into()))
    }

    #[test]
    fn our_ends_agree_on_tls13_and_the_post_quantum_group() {
        let pki = Pki::new();
        for (client, server) in [
            (KeyExchange::PostQuantum, KeyExchange::PostQuantum),
            (KeyExchange::PostQuantum, KeyExchange::PreferPostQuantum),
            (KeyExchange::PreferPostQuantum, KeyExchange::PostQuantum),
            (KeyExchange::PreferPostQuantum, KeyExchange::PreferPostQuantum),
        ] {
            let connection = handshake(pki.client(client), pki.server(server)).unwrap();
            assert!(is_post_quantum(&connection), "{client:?} -> {server:?}: {}", describe(&connection));
            assert_eq!(connection.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        }
    }

    #[test]
    fn classical_peers_are_refused_unless_allowed() {
        let pki = Pki::new();
        let tls13 = &[&rustls::version::TLS13][..];
        assert!(handshake(pki.classical_client(tls13), pki.server(KeyExchange::PostQuantum)).is_err());

        let fallback =
            handshake(pki.classical_client(tls13), pki.server(KeyExchange::PreferPostQuantum)).unwrap();
        assert!(!is_post_quantum(&fallback));
        assert_eq!(fallback.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519);
    }

    #[test]
    fn tls12_is_refused_even_with_fallback() {
        let pki = Pki::new();
        let tls12 = &[&rustls::version::TLS12][..];
        for kx in [KeyExchange::PostQuantum, KeyExchange::PreferPostQuantum] {
            assert!(handshake(pki.classical_client(tls12), pki.server(kx)).is_err(), "{kx:?}");
        }
    }

    #[test]
    fn only_tls13_suites_are_offered() {
        for kx in [KeyExchange::PostQuantum, KeyExchange::PreferPostQuantum] {
            assert!(provider(kx).cipher_suites.iter().all(|s| s.version() == &rustls::version::TLS13));
        }
    }
}
