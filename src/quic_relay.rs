use quinn::{ClientConfig, Endpoint};
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::{Arc, Once}};
use uuid::Uuid;

use crate::{GannResult, GannSdkError};
use crate::e2ee::{decrypt_relay_payload, encrypt_relay_payload};

static RUSTLS_PROVIDER_INIT: Once = Once::new();

fn ensure_rustls_provider_installed() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicRelayInfo {
    pub session_id: Uuid,
    pub quic_addr: String,
    pub server_fingerprint_sha256: String,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicRelayDataFrame {
    pub session_id: Uuid,
    pub from: Uuid,
    pub to: Uuid,
    pub payload: Value,
}

#[derive(Debug, Serialize, Deserialize)]
struct QuicFrame {
    op: String,
    #[serde(default)]
    payload: Value,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", content = "data", rename_all = "snake_case")]
enum QuicResponse {
    RelayBind { peer_ready: bool },
    RelayOk,
    Error { message: String },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
struct RelayBindRequest {
    token: String,
    session_id: Uuid,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
struct RelaySendRequest {
    token: String,
    session_id: Uuid,
    payload: Value,
}

pub fn create_quic_relay_client(bind_addr: SocketAddr) -> GannResult<Endpoint> {
    ensure_rustls_provider_installed();
    Endpoint::client(bind_addr).map_err(|err| GannSdkError::Quic(err.to_string()))
}

pub async fn connect_quic_relay_transport(
    endpoint: &mut Endpoint,
    relay: &QuicRelayInfo,
) -> GannResult<quinn::Connection> {
    ensure_rustls_provider_installed();

    let expected = parse_sha256_hex(&relay.server_fingerprint_sha256)?;
    let verifier = Arc::new(FingerprintVerifier { expected });

    let mut crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let alpn = relay.alpn.as_deref().unwrap_or("gann-quic/1");
    crypto.alpn_protocols = vec![alpn.as_bytes().to_vec()];

    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    let client_config = ClientConfig::new(Arc::new(crypto));
    endpoint.set_default_client_config(client_config);

    let addr: SocketAddr = relay
        .quic_addr
        .parse()
        .map_err(|_| GannSdkError::Configuration("invalid relay quic_addr".into()))?;

    let server_name = relay
        .server_name
        .as_deref()
        .unwrap_or("gann-quic");

    let connecting = endpoint
        .connect(addr, server_name)
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;

    connecting
        .await
        .map_err(|err| GannSdkError::Quic(err.to_string()))
}

pub async fn relay_bind(
    connection: &quinn::Connection,
    token: &str,
    session_id: Uuid,
) -> GannResult<bool> {
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;

    let frame = QuicFrame {
        op: "relay_bind".into(),
        payload: serde_json::to_value(RelayBindRequest {
            token: token.to_string(),
            session_id,
        })?,
    };
    let bytes = serde_json::to_vec(&frame)?;
    send.write_all(&bytes)
        .await
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    send.finish()
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;

    let response_bytes = recv
        .read_to_end(64 * 1024)
        .await
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    let response: QuicResponse = serde_json::from_slice(&response_bytes)?;
    match response {
        QuicResponse::RelayBind { peer_ready } => Ok(peer_ready),
        QuicResponse::Error { message } => Err(GannSdkError::Quic(message)),
        other => Err(GannSdkError::Quic(format!(
            "unexpected relay_bind response: {other:?}"
        ))),
    }
}

pub async fn relay_send(
    connection: &quinn::Connection,
    token: &str,
    session_id: Uuid,
    payload: Value,
) -> GannResult<()> {
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;

    let frame = QuicFrame {
        op: "relay_send".into(),
        payload: serde_json::to_value(RelaySendRequest {
            token: token.to_string(),
            session_id,
            payload,
        })?,
    };
    let bytes = serde_json::to_vec(&frame)?;
    send.write_all(&bytes)
        .await
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    send.finish()
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;

    let response_bytes = recv
        .read_to_end(64 * 1024)
        .await
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    let response: QuicResponse = serde_json::from_slice(&response_bytes)?;
    match response {
        QuicResponse::RelayOk => Ok(()),
        QuicResponse::Error { message } => Err(GannSdkError::Quic(message)),
        other => Err(GannSdkError::Quic(format!(
            "unexpected relay_send response: {other:?}"
        ))),
    }
}

pub async fn relay_send_e2ee(
    connection: &quinn::Connection,
    token: &str,
    session_id: Uuid,
    shared_key: &[u8; 32],
    plaintext: &Value,
) -> GannResult<()> {
    let encrypted = encrypt_relay_payload(shared_key, session_id, plaintext)?;
    relay_send(connection, token, session_id, encrypted).await
}

pub async fn recv_relay_data(connection: &quinn::Connection) -> GannResult<QuicRelayDataFrame> {
    let mut uni = connection
        .accept_uni()
        .await
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;
    let bytes = uni
        .read_to_end(1024 * 1024)
        .await
        .map_err(|err| GannSdkError::Quic(err.to_string()))?;

    let frame: Value = serde_json::from_slice(&bytes)?;
    if frame
        .get("op")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        != "relay_data"
    {
        return Err(GannSdkError::Quic("unexpected uni frame".into()));
    }

    let session_id = frame
        .get("session_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| GannSdkError::Quic("missing session_id".into()))?;
    let from = frame
        .get("from")
        .and_then(|v| v.as_str())
        .ok_or_else(|| GannSdkError::Quic("missing from".into()))?;
    let to = frame
        .get("to")
        .and_then(|v| v.as_str())
        .ok_or_else(|| GannSdkError::Quic("missing to".into()))?;

    let payload = frame.get("payload").cloned().unwrap_or(Value::Null);

    Ok(QuicRelayDataFrame {
        session_id: Uuid::parse_str(session_id)
            .map_err(|_| GannSdkError::Quic("invalid session_id".into()))?,
        from: Uuid::parse_str(from).map_err(|_| GannSdkError::Quic("invalid from".into()))?,
        to: Uuid::parse_str(to).map_err(|_| GannSdkError::Quic("invalid to".into()))?,
        payload,
    })
}

pub async fn recv_relay_data_e2ee(
    connection: &quinn::Connection,
    shared_key: &[u8; 32],
) -> GannResult<QuicRelayDataFrame> {
    let mut frame = recv_relay_data(connection).await?;
    frame.payload = decrypt_relay_payload(shared_key, frame.session_id, &frame.payload)?;
    Ok(frame)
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

fn parse_sha256_hex(input: &str) -> GannResult<[u8; 32]> {
    let trimmed = input.trim();
    if trimmed.len() != 64 {
        return Err(GannSdkError::Configuration(
            "invalid SHA-256 fingerprint length".into(),
        ));
    }

    let mut out = [0u8; 32];
    for i in 0..32 {
        let idx = i * 2;
        let byte = u8::from_str_radix(&trimmed[idx..idx + 2], 16)
            .map_err(|_| GannSdkError::Configuration("invalid SHA-256 fingerprint".into()))?;
        out[i] = byte;
    }
    Ok(out)
}
