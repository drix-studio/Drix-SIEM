// Reproduce the collector's client-cert verification with an openssl-generated agent CA.
use std::process::Command;
use std::sync::Arc;
use siem_tls::rustls::{ClientConnection, ServerConnection};
use rustls_pki_types::ServerName;
fn main() {
    let dir = std::env::temp_dir().join(format!("mtls{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |f: &str| dir.join(f);
    let sh = |args: &[&str]| { let s = Command::new("openssl").args(args).status().unwrap(); assert!(s.success(), "openssl {args:?}"); };
    // openssl agent CA (PKCS#8 EC P-256), like bootstrap.sh
    sh(&["genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256","-out",p("aca.key").to_str().unwrap()]);
    sh(&["req","-x509","-new","-key",p("aca.key").to_str().unwrap(),"-sha256","-days","100","-out",p("aca.crt").to_str().unwrap(),"-subj","/CN=SIEM agent CA","-addext","basicConstraints=critical,CA:TRUE,pathlen:0","-addext","keyUsage=critical,keyCertSign,cRLSign"]);
    // Issue a leaf with the same code path as the API.
    let device = siem_api::signing::issue(&p("aca.crt"), &p("aca.key"), "lab-server").unwrap();
    std::fs::write(p("leaf.crt"), &device.cert_pem).unwrap();
    std::fs::write(p("leaf.key"), &device.key_pem).unwrap();
    // Server cert (what the collector presents); the client trusts it.
    let server_kp = rcgen::KeyPair::generate().unwrap();
    let mut sp = rcgen::CertificateParams::new(vec!["collector".to_string()]).unwrap();
    sp.distinguished_name.push(rcgen::DnType::CommonName, "collector");
    let server_cert = sp.self_signed(&server_kp).unwrap();
    std::fs::write(p("srv.crt"), server_cert.pem()).unwrap();
    std::fs::write(p("srv.key"), server_kp.serialize_pem()).unwrap();
    // Collector-style server config: require client certs signed by the agent CA.
    let server = siem_tls::server_config(&p("srv.crt"), &p("srv.key"), Some(&p("aca.crt")), siem_tls::KeyExchange::PreferPostQuantum).unwrap();
    // Agent-style client: trust the server, present the leaf.
    let client = siem_tls::client_config_with_cert(&p("srv.crt"), &p("leaf.crt"), &p("leaf.key"), siem_tls::KeyExchange::PostQuantum).unwrap();
    let mut c = ClientConnection::new(Arc::new(client), ServerName::try_from("collector").unwrap()).unwrap();
    let mut s = ServerConnection::new(Arc::new(server)).unwrap();
    for _ in 0..12 {
        if !c.is_handshaking() && !s.is_handshaking() { println!("HANDSHAKE OK (mTLS verified)"); return; }
        let mut buf = Vec::new();
        while c.wants_write() { c.write_tls(&mut buf).unwrap(); }
        s.read_tls(&mut buf.as_slice()).unwrap();
        if let Err(e) = s.process_new_packets() { println!("SERVER REJECTED: {e}"); return; }
        buf.clear();
        while s.wants_write() { s.write_tls(&mut buf).unwrap(); }
        c.read_tls(&mut buf.as_slice()).unwrap();
        if let Err(e) = c.process_new_packets() { println!("CLIENT ERROR: {e}"); return; }
    }
    println!("handshake did not finish");
}
