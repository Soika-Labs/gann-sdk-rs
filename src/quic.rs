use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rcgen::generate_simple_self_signed;
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Once},
};

use crate::{GannResult, GannSdkError};

const DEFAULT_ALPN: &str = "gann-quic-p2p/1";
const DEFAULT_SERVER_NAME: &str = "gann-peer";
static RUSTLS_PROVIDER_INIT: Once = Once::new();

fn ensure_rustls_provider_installed() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicOffer {
    pub candidates: Vec<String>,
    pub cert_der_b64: String,
    pub fingerprint_sha256: String,
    #[serde(default = "default_alpn")]
    pub alpn: String,
    #[serde(default = "default_server_name")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_pubkey_b64: Option<String>,
}

fn default_alpn() -> String {
    DEFAULT_ALPN.to_string()
}

fn default_server_name() -> String {
    DEFAULT_SERVER_NAME.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicAnswer {
    pub accepted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_pubkey_b64: Option<String>,
}

#[derive(Debug, Clone)]
pub struct QuicPeerServer {
    endpoint: Endpoint,
    cert_der: Vec<u8>,
    fingerprint_sha256: String,
    alpn: String,
    server_name: String,
}

impl QuicPeerServer {
    pub fn local_addr(&self) -> GannResult<SocketAddr> {
        self.endpoint
            .local_addr()
            .map_err(|err| GannSdkError::Quic(err.to_string()))
    }

    pub fn offer(&self, advertised_candidates: Option<Vec<SocketAddr>>) -> QuicOffer {
        let candidates = advertised_candidates
            .unwrap_or_default()
            .into_iter()
            .map(|addr| addr.to_string())
            .collect::<Vec<_>>();
        let candidates = if candidates.is_empty() {
            // Fall back to the bound local address (LAN-only unless user provides a public candidate).
            match self.endpoint.local_addr() {
                Ok(addr) => default_candidates_from_local_addr(addr),
                Err(_) => Vec::new(),
            }
        } else {
            candidates
        };

        QuicOffer {
            candidates,
            cert_der_b64: BASE64_STANDARD.encode(&self.cert_der),
            fingerprint_sha256: self.fingerprint_sha256.clone(),
            alpn: self.alpn.clone(),
            server_name: self.server_name.clone(),
            e2ee_pubkey_b64: None,
        }
    }

    pub async fn accept(&self) -> GannResult<QuicPeerConnection> {
        let connecting = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| GannSdkError::Quic("QUIC endpoint closed".into()))?;
        let connection = connecting
            .await
            .map_err(|err| GannSdkError::Quic(err.to_string()))?;
        Ok(QuicPeerConnection { connection })
    }

    pub fn close(&self, error_code: u32, reason: &[u8]) {
        self.endpoint.close(error_code.into(), reason);
    }
}

fn default_candidates_from_local_addr(addr: SocketAddr) -> Vec<String> {
    // Binding to 0.0.0.0 / :: is common for servers, but those are not dialable candidates.
    // Prefer loopback candidates for local direct testing when no explicit candidates are provided.
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port()).to_string()]
        }
        IpAddr::V6(ip) if ip.is_unspecified() => vec![
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port()).to_string(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port()).to_string(),
        ],
        _ => vec![addr.to_string()],
    }
}

#[derive(Debug, Clone)]
pub struct QuicPeerConnection {
    connection: quinn::Connection,
}

impl QuicPeerConnection {
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    pub async fn open_bi(
        &self,
    ) -> GannResult<(quinn::SendStream, quinn::RecvStream)> {
        self.connection
            .open_bi()
            .await
            .map_err(|err| GannSdkError::Quic(err.to_string()))
    }

    pub async fn accept_bi(
        &self,
    ) -> GannResult<(quinn::SendStream, quinn::RecvStream)> {
        self.connection
            .accept_bi()
            .await
            .map_err(|err| GannSdkError::Quic(err.to_string()))
    }

    pub fn close(&self, error_code: u32, reason: &[u8]) {
        self.connection.close(error_code.into(), reason);
    }
}

pub fn create_quic_peer_server(bind_addr: SocketAddr) -> GannResult<QuicPeerServer> {
    ensure_rustls_provider_installed();

    let cert = generate_simple_self_signed([DEFAULT_SERVER_NAME.into()])
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    let cert_der = cert
        .serialize_der()
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    let key_der = cert.serialize_private_key_der();

    let mut crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.clone())],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_der)),
        )
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    crypto.alpn_protocols = vec![DEFAULT_ALPN.as_bytes().to_vec()];

    let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    let server_config = ServerConfig::with_crypto(Arc::new(server_crypto));

    let endpoint = Endpoint::server(server_config, bind_addr)
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;

    Ok(QuicPeerServer {
        endpoint,
        fingerprint_sha256: sha256_hex(&cert_der),
        cert_der,
        alpn: DEFAULT_ALPN.to_string(),
        server_name: DEFAULT_SERVER_NAME.to_string(),
    })
}

pub fn create_quic_peer_client(bind_addr: SocketAddr) -> GannResult<Endpoint> {
    ensure_rustls_provider_installed();
    Endpoint::client(bind_addr).map_err(|err| GannSdkError::Quic(err.to_string()))
}

pub async fn connect_quic_peer(
    endpoint: &mut Endpoint,
    offer: &QuicOffer,
) -> GannResult<QuicPeerConnection> {
    ensure_rustls_provider_installed();

    let expected = parse_sha256_hex(&offer.fingerprint_sha256)?;
    let verifier = Arc::new(FingerprintVerifier { expected });

    let mut crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    crypto.alpn_protocols = vec![offer.alpn.as_bytes().to_vec()];

    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    let client_config = ClientConfig::new(Arc::new(crypto));
    endpoint.set_default_client_config(client_config);

    if offer.candidates.is_empty() {
        return Err(GannSdkError::Configuration(
            "missing QUIC offer candidates".into(),
        ));
    }

    let mut last_error: Option<GannSdkError> = None;
    for candidate in &offer.candidates {
        let addr: SocketAddr = match candidate.parse() {
            Ok(addr) => addr,
            Err(_) => {
                last_error = Some(GannSdkError::Configuration(
                    "invalid QUIC offer candidate".into(),
                ));
                continue;
            }
        };

        let connecting = match endpoint.connect(addr, offer.server_name.as_str()) {
            Ok(connecting) => connecting,
            Err(err) => {
                last_error = Some(GannSdkError::Quic(err.to_string()));
                continue;
            }
        };

        match connecting.await {
            Ok(connection) => return Ok(QuicPeerConnection { connection }),
            Err(err) => {
                last_error = Some(GannSdkError::Quic(err.to_string()));
                continue;
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        GannSdkError::Quic("failed to connect to any QUIC candidate".into())
    }))
}

struct FingerprintVerifier {
    expected: [u8; 32],
}

impl std::fmt::Debug for FingerprintVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintVerifier").finish()
    }
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = Sha256::digest(end_entity.as_ref());
        if digest.as_slice() == self.expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_sha256_hex(value: &str) -> GannResult<[u8; 32]> {
    let trimmed = value.trim();
    if trimmed.len() != 64 {
        return Err(GannSdkError::Configuration(
            "invalid sha256 fingerprint length".into(),
        ));
    }

    let mut out = [0u8; 32];
    for (idx, chunk) in trimmed.as_bytes().chunks(2).enumerate() {
        let hi = from_hex_nibble(chunk[0])?;
        let lo = from_hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn from_hex_nibble(byte: u8) -> GannResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(GannSdkError::Configuration(
            "invalid sha256 fingerprint hex".into(),
        )),
    }
}
