use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, Once};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static CRYPTO_INIT: Once = Once::new();

#[allow(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Constant-time byte slice comparison for auth tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn cert_sha256_hex(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

/// Loads `tls_cert.pem` + `tls_key.pem` from `cert_dir`, or generates a fresh
/// ECDSA self-signed certificate on first run. Returns `(TlsAcceptor, sha256_fingerprint_hex)`.
pub fn load_or_generate_server_tls(cert_dir: &Path) -> Result<(TlsAcceptor, String), String> {
    ensure_crypto_provider();
    fs::create_dir_all(cert_dir).map_err(|e| format!("create cert dir: {e}"))?;

    let cert_path = cert_dir.join("tls_cert.pem");
    let key_path = cert_dir.join("tls_key.pem");

    if !cert_path.exists() || !key_path.exists() {
        let subject_alt_names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
        let certified = rcgen::generate_simple_self_signed(subject_alt_names)
            .map_err(|e| format!("rcgen failed: {e}"))?;
        fs::write(&cert_path, certified.cert.pem()).map_err(|e| format!("write cert: {e}"))?;
        fs::write(&key_path, certified.key_pair.serialize_pem())
            .map_err(|e| format!("write key: {e}"))?;
    }

    let cert_bytes = fs::read(&cert_path).map_err(|e| format!("read cert: {e}"))?;
    let key_bytes = fs::read(&key_path).map_err(|e| format!("read key: {e}"))?;

    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(&cert_bytes[..]))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse cert pem: {e}"))?;
    let first_der = certs
        .first()
        .ok_or_else(|| "no certificate found in tls_cert.pem".to_string())?;
    let fingerprint = cert_sha256_hex(first_der.as_ref());

    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut BufReader::new(&key_bytes[..]))
            .map_err(|e| format!("parse key pem: {e}"))?
            .ok_or_else(|| "no private key found in tls_key.pem".to_string())?;

    let server_cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls13 protocol version: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("rustls server config: {e}"))?;

    Ok((TlsAcceptor::from(Arc::new(server_cfg)), fingerprint))
}

/// Generates an in-memory ephemeral TLS 1.3 acceptor (useful for unit tests).
pub fn ephemeral_server_tls() -> Result<(TlsAcceptor, String), String> {
    ensure_crypto_provider();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
        .map_err(|e| format!("rcgen failed: {e}"))?;
    let cert_der = certified.cert.der().clone();
    let fingerprint = cert_sha256_hex(cert_der.as_ref());
    let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der())
        .map_err(|e| format!("key der: {e}"))?;

    let server_cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls13 protocol version: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| format!("rustls server config: {e}"))?;

    Ok((TlsAcceptor::from(Arc::new(server_cfg)), fingerprint))
}

/// Builds a TLS 1.3 client connector.
/// If `pinned_sha256_hex` is `Some`, the server certificate's SHA-256 must match exactly.
pub fn build_client_tls_connector(pinned_sha256_hex: Option<String>) -> TlsConnector {
    ensure_crypto_provider();
    let normalized_pin = pinned_sha256_hex.map(|s| {
        s.chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_uppercase()
    });
    let verifier = Arc::new(LanCertVerifier {
        pinned_sha256_hex: normalized_pin,
    });
    let client_cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 supported")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(client_cfg))
}

pub fn server_name_localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").expect("valid DNS name")
}

#[derive(Debug)]
struct LanCertVerifier {
    pinned_sha256_hex: Option<String>,
}

impl ServerCertVerifier for LanCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Some(expected) = &self.pinned_sha256_hex {
            let actual = cert_sha256_hex(end_entity.as_ref());
            if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
                return Err(TlsError::General(format!(
                    "certificate fingerprint mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
