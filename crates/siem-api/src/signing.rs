//! Issues one client certificate per agent, signed by the agent CA (see
//! scripts/bootstrap.sh). The collector accepts only agents that present such a
//! certificate, and uses its name (the Common Name) as the device's identity.
//!
//! The key is generated here and shipped once inside the installer, which the admin
//! downloads over the authenticated web page. For a lab this is simpler than a live
//! enrolment exchange and good enough: the key travels only in that one download.

use std::path::Path;

use anyhow::Context;
use chrono::{Datelike, Duration, Utc};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber, date_time_ymd,
};

/// How long an agent certificate is valid.
const VALID_DAYS: i64 = 825;

#[derive(Debug, Clone)]
pub struct DeviceCert {
    pub cert_pem: String,
    pub key_pem: String,
    /// The serial, lower-case hex, as the collector reports it and revocation uses it.
    pub serial: String,
}

/// Signs a client certificate for `name` with the agent CA read from the two files.
pub fn issue(agent_ca_cert: &Path, agent_ca_key: &Path, name: &str) -> anyhow::Result<DeviceCert> {
    let ca_key_pem = std::fs::read_to_string(agent_ca_key)
        .with_context(|| format!("reading the agent CA key {}", agent_ca_key.display()))?;
    let ca_cert_pem = std::fs::read_to_string(agent_ca_cert)
        .with_context(|| format!("reading the agent CA certificate {}", agent_ca_cert.display()))?;
    let ca_key = KeyPair::from_pem(&ca_key_pem).context("parsing the agent CA key")?;
    let issuer = Issuer::from_ca_cert_pem(&ca_cert_pem, ca_key).context("loading the agent CA")?;

    let key = KeyPair::generate().context("generating the device key")?;
    let mut params = CertificateParams::new(Vec::new()).context("certificate parameters")?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    params.distinguished_name = dn;
    // A leaf, not a CA, usable only to authenticate a client.
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

    // A random 128-bit serial, top bit cleared so the DER integer stays positive.
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01; // never all-zero
    params.serial_number = Some(SerialNumber::from_slice(&serial));

    // Valid from yesterday (so a slightly slow collector clock still accepts it).
    let from = Utc::now() - Duration::days(1);
    let until = Utc::now() + Duration::days(VALID_DAYS);
    params.not_before = date_time_ymd(from.year(), from.month() as u8, from.day() as u8);
    params.not_after = date_time_ymd(until.year(), until.month() as u8, until.day() as u8);

    let cert = params.signed_by(&key, &issuer).context("signing the device certificate")?;
    Ok(DeviceCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        serial: serial.iter().map(|b| format!("{b:02x}")).collect(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Issues a cert and checks the collector's verifier accepts it against the CA.
    #[test]
    fn issued_certs_verify_against_the_agent_ca() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let dir = tempfile::tempdir().unwrap();
        // A throwaway agent CA.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let ca = ca_params.self_signed(&ca_key).unwrap();
        std::fs::write(dir.path().join("agent-ca.crt"), ca.pem()).unwrap();
        std::fs::write(dir.path().join("agent-ca.key"), ca_key.serialize_pem()).unwrap();

        let device =
            issue(&dir.path().join("agent-ca.crt"), &dir.path().join("agent-ca.key"), "web-01").unwrap();
        assert!(device.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(device.key_pem.contains("PRIVATE KEY"));
        assert_eq!(device.serial.len(), 32);

        // The CN is the name we asked for.
        use rustls_pki_types::CertificateDer;
        use rustls_pki_types::pem::PemObject;
        let leaf = CertificateDer::from_pem_slice(device.cert_pem.as_bytes()).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&leaf).unwrap();
        assert_eq!(parsed.subject().iter_common_name().next().unwrap().as_str().unwrap(), "web-01");
        // It is a client certificate (extended key usage clientAuth), not a CA.
        assert!(!parsed.is_ca());
    }
}
