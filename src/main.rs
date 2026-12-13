use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use colored::Colorize;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_NIST_EC_P521, OID_PKCS1_RSAENCRYPTION,
    OID_SIG_ED25519,
};
use x509_parser::parse_x509_certificate;
use x509_parser::public_key::PublicKey;

const TIMEOUT: Duration = Duration::from_secs(10);

// Accepts any chain: we inspect what the server sends, not whether it is trusted.
#[derive(Debug)]
struct AcceptAll(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

enum Verdict {
    Pass,
    Leaf,
    Fail,
}

struct CertInfo {
    name: String,
    label: String,
    key: String,
    p256: bool,
}

fn describe(der: &[u8]) -> Result<(String, bool), String> {
    let (_, cert) = parse_x509_certificate(der).map_err(|e| e.to_string())?;
    let spki = cert.public_key();
    let alg = &spki.algorithm;
    if alg.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY {
        let curve = alg.parameters.as_ref().and_then(|p| p.as_oid().ok());
        return Ok(match curve {
            Some(c) if c == OID_EC_P256 => ("EC P-256".into(), true),
            Some(c) if c == OID_NIST_EC_P384 => ("EC P-384".into(), false),
            Some(c) if c == OID_NIST_EC_P521 => ("EC P-521".into(), false),
            Some(c) => (format!("EC {c}"), false),
            None => ("EC".into(), false),
        });
    }
    let bits = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => rsa.key_size(),
        _ => spki.subject_public_key.data.len() * 8,
    };
    Ok(match &alg.algorithm {
        a if *a == OID_PKCS1_RSAENCRYPTION => (format!("RSA {bits}"), false),
        a if *a == OID_SIG_ED25519 => ("Ed25519".into(), false),
        a => (a.to_string(), false),
    })
}

fn subject_name(der: &[u8]) -> String {
    let Ok((_, cert)) = parse_x509_certificate(der) else { return "?".into() };
    let subject = cert.subject();
    let pick = subject
        .iter_common_name()
        .chain(subject.iter_organization())
        .next()
        .and_then(|a| a.as_str().ok());
    pick.map(str::to_string).unwrap_or_else(|| subject.to_string())
}

fn is_self_signed(der: &[u8]) -> bool {
    parse_x509_certificate(der)
        .map(|(_, c)| c.subject().as_raw() == c.issuer().as_raw())
        .unwrap_or(false)
}

fn find_same(store: &[CertificateDer<'static>], der: &[u8]) -> Option<CertificateDer<'static>> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    store
        .iter()
        .find(|r| {
            parse_x509_certificate(r)
                .map(|(_, root)| {
                    root.subject().as_raw() == cert.subject().as_raw()
                        && root.public_key().raw == cert.public_key().raw
                })
                .unwrap_or(false)
        })
        .cloned()
}

fn find_issuer(store: &[CertificateDer<'static>], der: &[u8]) -> Option<CertificateDer<'static>> {
    let (_, child) = parse_x509_certificate(der).ok()?;
    store
        .iter()
        .find(|r| {
            parse_x509_certificate(r)
                .map(|(_, root)| {
                    root.subject().as_raw() == child.issuer().as_raw()
                        && child.verify_signature(Some(root.public_key())).is_ok()
                })
                .unwrap_or(false)
        })
        .cloned()
}

fn split_host_port(target: &str) -> (&str, u16) {
    match target.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => match p.parse() {
            Ok(port) => (h, port),
            Err(_) => (target, 443),
        },
        _ => (target, 443),
    }
}

fn fetch_chain(config: Arc<ClientConfig>, target: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let (host, port) = split_host_port(target);
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address found")?;
    let tcp = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(TIMEOUT)).ok();
    tcp.set_write_timeout(Some(TIMEOUT)).ok();

    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).map_err(|e| e.to_string())?;
    }
    tls.flush().ok();
    tls.conn
        .peer_certificates()
        .map(|c| c.iter().map(|d| d.clone().into_owned()).collect())
        .ok_or_else(|| "server sent no certificates".to_string())
}

fn check(
    config: Arc<ClientConfig>,
    store: &[CertificateDer<'static>],
    target: &str,
) -> Result<(Verdict, Vec<CertInfo>), String> {
    let mut chain = fetch_chain(config, target)?;
    let mut sent_root = None;
    if chain.len() > 1 && is_self_signed(chain.last().unwrap()) {
        sent_root = chain.pop();
    }

    // A store anchor with the same name and key as a sent certificate replaces it and everything above it.
    let mut trusted = None;
    for i in (0..chain.len()).rev() {
        if let Some(anchor) = find_same(store, &chain[i]) {
            chain.truncate(i);
            sent_root = None;
            trusted = Some(anchor);
            break;
        }
    }
    if trusted.is_none() && sent_root.is_some() {
        trusted = find_same(store, sent_root.as_ref().unwrap());
    }
    if trusted.is_none() {
        let last = sent_root.as_ref().unwrap_or_else(|| chain.last().unwrap());
        trusted = find_issuer(store, last);
    }

    let mut infos = Vec::new();
    for der in &chain {
        let (key, p256) = describe(der)?;
        infos.push(CertInfo { name: subject_name(der), label: String::new(), key, p256 });
    }
    let root_der = trusted.as_ref().or(sent_root.as_ref());
    match root_der {
        Some(der) => {
            let (key, p256) = describe(der)?;
            let label = if trusted.is_some() { "root" } else { "root, not in system store" };
            infos.push(CertInfo { name: subject_name(der), label: label.into(), key, p256 });
        }
        None => infos.push(CertInfo { name: "?".into(), label: "root, not found in system store".into(), key: "?".into(), p256: false }),
    }

    let leaf = infos[0].p256;
    let others = infos[1..].iter().any(|c| c.p256);
    let verdict = match (leaf, others) {
        (_, true) => Verdict::Fail,
        (true, false) => Verdict::Leaf,
        (false, false) => Verdict::Pass,
    };
    Ok((verdict, infos))
}

fn main() -> ExitCode {
    let mut verbose = 0u8;
    let mut hosts = Vec::new();
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "-v" => verbose = verbose.max(1),
            "-vv" => verbose = 2,
            "-h" | "--help" => {
                hosts.clear();
                break;
            }
            _ => hosts.push(arg),
        }
    }
    if hosts.is_empty() {
        eprintln!("Usage: tls-p256-scan [-v|-vv] <hostname[:port]>...");
        eprintln!("Checks whether the certificate chain (leaf, intermediates and the root from the");
        eprintln!("system store) of each host uses P-256 keys.");
        eprintln!("  PASS  no certificate uses P-256");
        eprintln!("  LEAF  only the domain certificate uses P-256");
        eprintln!("  FAIL  a CA certificate in the chain uses P-256");
        eprintln!("  -v    show the name and key type of each certificate on the same line");
        eprintln!("  -vv   show the same details, one certificate per indented line");
        return ExitCode::from(2);
    }

    let store: Vec<CertificateDer<'static>> = rustls_native_certs::load_native_certs().certs;
    if store.is_empty() {
        eprintln!("warning: no certificates found in the system store");
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = Arc::new(
        ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAll(provider)))
            .with_no_client_auth(),
    );

    let mut worst = 0u8;
    for host in &hosts {
        match check(config.clone(), &store, host) {
            Ok((verdict, infos)) => {
                let tag = match verdict {
                    Verdict::Pass => "PASS".green(),
                    Verdict::Leaf => {
                        worst = worst.max(1);
                        "LEAF".yellow()
                    }
                    Verdict::Fail => {
                        worst = worst.max(2);
                        "FAIL".red()
                    }
                };
                if verbose > 0 {
                    let detail: Vec<String> = infos
                        .iter()
                        .map(|c| {
                            if c.label.is_empty() {
                                format!("{}: {}", c.name, c.key)
                            } else {
                                format!("{} ({}): {}", c.name, c.label, c.key)
                            }
                        })
                        .collect();
                    if verbose > 1 {
                        println!("{tag} {host}");
                        for d in &detail {
                            println!("    {d}");
                        }
                    } else {
                        println!("{tag} {host} [{}]", detail.join(", "));
                    }
                } else {
                    println!("{tag} {host}");
                }
            }
            Err(e) => {
                worst = worst.max(3);
                println!("{} {host}: {e}", "ERROR".red());
            }
        }
    }
    ExitCode::from(worst)
}
