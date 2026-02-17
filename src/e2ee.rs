use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{GannResult, GannSdkError};

pub const RELAY_E2EE_ALG: &str = "x25519-hkdf-sha256-chacha20poly1305";

#[derive(Clone)]
pub struct E2eeKeyPair {
    secret: StaticSecret,
    public: PublicKey,
}

impl std::fmt::Debug for E2eeKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eeKeyPair").finish()
    }
}

impl E2eeKeyPair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_key_b64(&self) -> String {
        BASE64_STANDARD.encode(self.public.as_bytes())
    }

    pub fn derive_relay_shared_key(
        &self,
        peer_public_b64: &str,
        session_id: Uuid,
    ) -> GannResult<[u8; 32]> {
        let peer_public = decode_pubkey(peer_public_b64)?;
        let shared = self.secret.diffie_hellman(&peer_public);

        // Bind the derived key to the session id so keys aren't reused across sessions.
        let salt = Sha256::digest(session_id.as_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());

        let mut out = [0u8; 32];
        hk.expand(b"gann-relay-e2ee-v1", &mut out)
            .map_err(|_| GannSdkError::Quic("hkdf expand failed".into()))?;
        Ok(out)
    }
}

fn decode_pubkey(peer_public_b64: &str) -> GannResult<PublicKey> {
    let bytes = BASE64_STANDARD
        .decode(peer_public_b64.trim())
        .map_err(|_| GannSdkError::Configuration("invalid e2ee pubkey b64".into()))?;
    if bytes.len() != 32 {
        return Err(GannSdkError::Configuration(
            "invalid e2ee pubkey length".into(),
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(PublicKey::from(arr))
}

pub fn attach_e2ee_pubkey(value: &mut Value, pubkey_b64: &str) {
    if let Value::Object(map) = value {
        map.insert(
            "e2ee_pubkey_b64".to_string(),
            Value::String(pubkey_b64.to_string()),
        );
    }
}

pub fn extract_e2ee_pubkey(value: &Value) -> Option<String> {
    value
        .get("e2ee_pubkey_b64")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

pub fn encrypt_relay_payload(
    shared_key: &[u8; 32],
    session_id: Uuid,
    plaintext: &Value,
) -> GannResult<Value> {
    let aad = relay_aad(session_id);
    encrypt_json(shared_key, &aad, plaintext)
}

pub fn decrypt_relay_payload(
    shared_key: &[u8; 32],
    session_id: Uuid,
    payload: &Value,
) -> GannResult<Value> {
    let aad = relay_aad(session_id);
    decrypt_json(shared_key, &aad, payload)
}

fn relay_aad(session_id: Uuid) -> Vec<u8> {
    let mut aad = b"gann-relay-e2ee-v1|".to_vec();
    aad.extend_from_slice(session_id.to_string().as_bytes());
    aad
}

pub fn encrypt_json(shared_key: &[u8; 32], aad: &[u8], plaintext: &Value) -> GannResult<Value> {
    let key = chacha20poly1305::Key::from_slice(shared_key);
    let cipher = ChaCha20Poly1305::new(key);

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce);

    let plaintext_bytes = serde_json::to_vec(plaintext)?;
    let ciphertext = cipher
        .encrypt(nonce_ref, chacha20poly1305::aead::Payload {
            msg: &plaintext_bytes,
            aad,
        })
        .map_err(|_| GannSdkError::Quic("relay e2ee encrypt failed".into()))?;

    Ok(json!({
        "e2ee": {
            "v": 1,
            "alg": RELAY_E2EE_ALG,
            "nonce_b64": BASE64_STANDARD.encode(nonce),
        },
        "ciphertext_b64": BASE64_STANDARD.encode(ciphertext),
    }))
}

pub fn decrypt_json(shared_key: &[u8; 32], aad: &[u8], payload: &Value) -> GannResult<Value> {
    let Some(e2ee) = payload.get("e2ee") else {
        return Ok(payload.clone());
    };
    let alg = e2ee
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if alg != RELAY_E2EE_ALG {
        return Err(GannSdkError::Quic("unsupported e2ee alg".into()));
    }

    let nonce_b64 = e2ee
        .get("nonce_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| GannSdkError::Quic("missing e2ee nonce".into()))?;
    let ciphertext_b64 = payload
        .get("ciphertext_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| GannSdkError::Quic("missing ciphertext".into()))?;

    let nonce = BASE64_STANDARD
        .decode(nonce_b64)
        .map_err(|_| GannSdkError::Quic("invalid nonce b64".into()))?;
    if nonce.len() != 12 {
        return Err(GannSdkError::Quic("invalid nonce length".into()));
    }

    let ciphertext = BASE64_STANDARD
        .decode(ciphertext_b64)
        .map_err(|_| GannSdkError::Quic("invalid ciphertext b64".into()))?;

    let key = chacha20poly1305::Key::from_slice(shared_key);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce);

    let plaintext_bytes = cipher
        .decrypt(nonce_ref, chacha20poly1305::aead::Payload {
            msg: &ciphertext,
            aad,
        })
        .map_err(|_| GannSdkError::Quic("relay e2ee decrypt failed".into()))?;

    let value: Value = serde_json::from_slice(&plaintext_bytes)?;
    Ok(value)
}
