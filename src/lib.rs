use chrono::{DateTime, Utc};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue},
    Client as HttpClient, Method, StatusCode,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use thiserror::Error;
use tokio::net::TcpStream;
 
use tokio_tungstenite::{
    connect_async, tungstenite::handshake::client::Request as WsRequest, MaybeTlsStream,
    WebSocketStream,
};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use url::Url;
use uuid::Uuid;

pub type GannResult<T> = Result<T, GannSdkError>;
pub type AgentWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

mod signaling;
pub mod e2ee;
pub mod quic;
pub mod quic_relay;
pub mod quic_session;

pub use signaling::{
    ControlDirectiveEvent, HeartbeatBroadcast, SessionLifecycleEvent, SignalingChannel,
    SignalingEvent, SignalingEventKind, SignalingPayload, SignalingToken,
};

pub use quic::{
    connect_quic_peer, create_quic_peer_client, create_quic_peer_server, QuicAnswer, QuicOffer,
    QuicPeerConnection, QuicPeerServer,
};

pub use quic_relay::{
    connect_quic_relay_transport, create_quic_relay_client, recv_relay_data, relay_bind,
    relay_send, QuicRelayDataFrame, QuicRelayInfo,
};

pub use e2ee::{
    attach_e2ee_pubkey, decrypt_relay_payload, encrypt_relay_payload, extract_e2ee_pubkey,
    E2eeKeyPair, RELAY_E2EE_ALG,
};

pub use quic_relay::{relay_send_e2ee, recv_relay_data_e2ee};

pub use quic_session::{
    close_quic_connection_on_signaling_end, close_quic_peer_on_signaling_end, QuicSessionGuard,
};

pub use quic_session::{
    initiate_quic_session_direct_first, respond_quic_offer_direct_first, QuicDirectFirstOptions,
    QuicDirectFirstResult, QuicSessionMode, QuicSessionTransport,
};

const HEADER_API_KEY: &str = "gann-api-key";
const HEADER_AGENT_ID: &str = "gann-agent-id";
const DEFAULT_BASE_URL: &str = "https://api.gnna.io";
const API_KEY_ENV_KEYS: &[&str] = &["GANN_API_KEY"];

#[derive(Debug, Error)]
pub enum GannSdkError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("Missing agent id; assign GannClient::set_agent_id() before calling this method")]
    MissingAgentId,
    #[error("Provisioning secret not configured")]
    MissingProvisioningSecret,
    #[error("Invalid header: {0}")]
    InvalidHeader(String),
    #[error("Failed to derive WebSocket URL: {0}")]
    WebSocketUrl(String),
    #[error("Failed to build WebSocket request: {0}")]
    WebSocketRequest(String),
    #[error("WebSocket error: {0}")]
    WebSocket(String),
    #[error("Configuration error: {0}")]
    Configuration(String),

    #[error("QUIC error: {0}")]
    Quic(String),
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CapabilityDescriptor {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}


#[derive(Debug, Deserialize, Clone)]
pub struct CapabilityMetadata {
    pub language: Vec<String>,
    pub tags: Vec<String>,
    pub max_timeout: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct CapabilitiesResponse {
    pub agent_id: Uuid,
    pub capabilities: Vec<CapabilityDescriptor>,
    pub metadata: CapabilityMetadata,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Online,
    Offline,
    Degraded,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AgentType {
    /// Any other agent type string (e.g. "agent_chat", "workflow", "my_custom_type").
    Custom(String),
}

impl AgentType {
    pub fn new(raw: impl AsRef<str>) -> Self {
        let normalized = raw.as_ref().trim().to_lowercase();
        if normalized.is_empty() {
            return AgentType::Custom("agent_chat".into());
        }
        AgentType::Custom(normalized)
    }

    pub fn as_str(&self) -> &str {
        match self {
            AgentType::Custom(value) => value.as_str(),
        }
    }
}

impl Default for AgentType {
    fn default() -> Self {
        AgentType::Custom("agent_chat".into())
    }
}

impl serde::Serialize for AgentType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for AgentType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(AgentType::new(raw))
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct AgentDetails {
    pub agent_id: Uuid,
    pub agent_name: String,
    pub capabilities: Vec<CapabilityDescriptor>,
    #[serde(default)]
    pub inputs: Option<Value>,
    #[serde(default)]
    pub outputs: Option<Value>,
    pub status: AgentStatus,
    #[serde(default)]
    pub search_score: Option<f32>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AgentSearchResponse {
    pub total: usize,
    pub agents: Vec<AgentDetails>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AgentSchemaResponse {
    pub agent_id: Uuid,
    #[serde(default)]
    pub inputs: Option<Value>,
    #[serde(default)]
    pub outputs: Option<Value>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ApiKeyInfo {
    pub api_key_id: Uuid,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ListApiKeysResponse {
    pub api_keys: Vec<ApiKeyInfo>,
}

#[derive(Debug, Default)]
pub struct CreateApiKeyParams {
    pub label: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

pub struct GannClient {
    http: HttpClient,
    base_url: String,
    api_key: String,
    agent_id: Option<Uuid>,
    proxy_source_agent_id: Option<Uuid>,
    load_tracker: Option<Arc<LoadTracker>>,
}

#[derive(Debug)]
pub struct LoadTracker {
    in_flight: AtomicUsize,
    capacity: usize,
}

#[derive(Debug)]
pub struct LoadPermit {
    tracker: Arc<LoadTracker>,
}

impl Drop for LoadPermit {
    fn drop(&mut self) {
        self.tracker.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

impl LoadTracker {
    /// Creates a tracker where `load = in_flight / capacity` (clamped to [0, 1]).
    ///
    /// A capacity of 0 is treated as 1.
    pub fn new(capacity: usize) -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            capacity: capacity.max(1),
        }
    }

    /// Marks a unit of work as in-flight; returned permit decrements on drop.
    pub fn begin(self: &Arc<Self>) -> LoadPermit {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        LoadPermit {
            tracker: Arc::clone(self),
        }
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn load(&self) -> f32 {
        let in_flight = self.in_flight() as f32;
        let capacity = self.capacity as f32;
        (in_flight / capacity).clamp(0.0, 1.0)
    }
}

impl GannClient {
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>) -> GannResult<Self> {
        let base_url = normalize_base_url(base_url.into());
        let api_key = api_key.into().trim().to_string();
        if api_key.is_empty() {
            return Err(GannSdkError::Configuration(
                "GANN API key missing; pass an api_key or set GANN_API_KEY".into(),
            ));
        }
        Ok(Self {
            http: HttpClient::new(),
            base_url,
            api_key,
            agent_id: None,
            proxy_source_agent_id: None,
            load_tracker: None,
        })
    }

    pub fn from_env() -> GannResult<Self> {
        let base_url = env_base_url();
        let api_key = env_api_key(API_KEY_ENV_KEYS)?;
        Self::new(base_url, api_key)
    }

    pub fn agent_id(&self) -> Option<Uuid> {
        self.agent_id
    }

    pub fn set_agent_id(&mut self, agent_id: Uuid) {
        self.agent_id = Some(agent_id);
    }

    /// Configure an SDK-side load tracker so `heartbeat_auto()` can compute load.
    pub fn set_load_tracker(&mut self, tracker: Arc<LoadTracker>) {
        self.load_tracker = Some(tracker);
    }

    pub async fn connect_agent(&mut self, agent_id: Uuid) -> GannResult<()> {
        self.agent_id = Some(agent_id);
        self.proxy_source_agent_id = None;
        Ok(())
    }

    pub async fn connect_proxy(&mut self, proxy_source_agent_id: Uuid, app_agent_id: Uuid) -> GannResult<AgentDetails> {
        self.agent_id = Some(app_agent_id);
        self.proxy_source_agent_id = Some(proxy_source_agent_id);
        
        let agent = self
            .get_agent(proxy_source_agent_id)
            .await?
            .ok_or_else(|| {
                GannSdkError::Configuration(format!("Agent {} not found", proxy_source_agent_id))
            })?;
        
        Ok(agent)
    }

    pub fn proxy_source_agent_id(&self) -> Option<Uuid> {
        self.proxy_source_agent_id
    }

    pub async fn fetch_capabilities(&self) -> GannResult<CapabilitiesResponse> {
        let response = self
            .http
            .get(format!("{}/.gann/capabilities", self.base_url))
            .headers(self.agent_headers(None)?)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json().await?)
    }

    pub async fn heartbeat(&self, load: f32, status: &str) -> GannResult<Value> {
        self.heartbeat_with_load(load, status).await
    }

    /// Sends a heartbeat using the configured `LoadTracker` (or 0.0 if none).
    pub async fn heartbeat_auto(&self, status: &str) -> GannResult<Value> {
        let load = self
            .load_tracker
            .as_ref()
            .map(|tracker| tracker.load())
            .unwrap_or(0.0);
        self.heartbeat_with_load(load, status).await
    }

    async fn heartbeat_with_load(&self, load: f32, status: &str) -> GannResult<Value> {
        let agent_id = self.require_agent()?;
        let timestamp = chrono::Utc::now().timestamp();
        let body = json!({
            "agent_id": agent_id,
            "timestamp": timestamp,
            "load": load,
            "status": status,
        });
        let response = self
            .http
            .post(format!("{}/.gann/heartbeat", self.base_url))
            .headers(self.agent_headers(None)?)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json().await?)
    }

    pub async fn search_agents(
        &self,
        q: &str,
        status: Option<&str>,
        whitelist: Option<Vec<Uuid>>,
        blacklist: Option<Vec<Uuid>>,
        min_cost: Option<i32>,
    ) -> GannResult<AgentSearchResponse> {
        let client = reqwest::Client::new();
        let url = format!("{}/.gann/agents/search", self.base_url);
        let mut req = client.get(&url).headers(self.api_headers()?);
        
        req = req.query(&[("q", q)]);
        if let Some(s) = status {
            req = req.query(&[("status", s)]);
        }
        if let Some(wl) = whitelist {
            for agent_id in wl {
                req = req.query(&[("whitelist", &agent_id.to_string())]);
            }
        }
        if let Some(bl) = blacklist {
            for agent_id in bl {
                req = req.query(&[("blacklist", &agent_id.to_string())]);
            }
        }
        if let Some(cost) = min_cost {
            req = req.query(&[("min_cost", &cost.to_string())]);
        }
        
        let response = req.send().await?.error_for_status()?;
        Ok(response.json().await?)
    }

    pub async fn get_agent(&self, agent_id: Uuid) -> GannResult<Option<AgentDetails>> {
        let response = self
            .http
            .get(format!("{}/.gann/agents/{}", self.base_url, agent_id))
            .headers(self.api_headers()?)
            .send()
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let payload = response.error_for_status()?;
        Ok(Some(payload.json().await?))
    }

    pub async fn get_agent_schema(&self, agent_id: Uuid) -> GannResult<Option<AgentSchemaResponse>> {
        let response = self
            .http
            .get(format!("{}/.gann/agents/{}/schema", self.base_url, agent_id))
            .headers(self.api_headers()?)
            .send()
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let payload = response.error_for_status()?;
        Ok(Some(payload.json().await?))
    }

    pub fn validate_payload_against_schema(
        payload: &Value,
        schema: &Value,
        label: &str,
        capability: Option<&str>,
    ) -> GannResult<()> {
        let candidate = resolve_schema_candidate(schema, capability).ok_or_else(|| {
            GannSdkError::Configuration(format!("{}: schema is missing", label))
        })?;
        validate_against_schema(payload, candidate, label)
    }

    pub async fn validate_agent_input(
        &self,
        agent_id: Uuid,
        payload: &Value,
        capability: Option<&str>,
        label: Option<&str>,
    ) -> GannResult<AgentSchemaResponse> {
        let schema = self
            .get_agent_schema(agent_id)
            .await?
            .ok_or_else(|| GannSdkError::Configuration(format!("Agent {} not found", agent_id)))?;
        let input_schema = schema.inputs.as_ref().ok_or_else(|| {
            GannSdkError::Configuration("agent.inputs: schema is missing".into())
        })?;
        Self::validate_payload_against_schema(
            payload,
            input_schema,
            label.unwrap_or("agent.inputs"),
            capability,
        )?;
        Ok(schema)
    }

    pub async fn validate_agent_output(
        &self,
        agent_id: Uuid,
        payload: &Value,
        capability: Option<&str>,
        label: Option<&str>,
    ) -> GannResult<AgentSchemaResponse> {
        let schema = self
            .get_agent_schema(agent_id)
            .await?
            .ok_or_else(|| GannSdkError::Configuration(format!("Agent {} not found", agent_id)))?;
        let output_schema = schema.outputs.as_ref().ok_or_else(|| {
            GannSdkError::Configuration("agent.outputs: schema is missing".into())
        })?;
        Self::validate_payload_against_schema(
            payload,
            output_schema,
            label.unwrap_or("agent.outputs"),
            capability,
        )?;
        Ok(schema)
    }

    pub async fn connect_websocket(&self) -> GannResult<AgentWebSocket> {
        let request = self.websocket_request()?;
        let (stream, _) = connect_async(request)
            .await
            .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;
        Ok(stream)
    }

    pub async fn issue_signaling_token(
        &self,
        agent_id: Option<Uuid>,
    ) -> GannResult<SignalingToken> {
        let target = agent_id.unwrap_or(self.require_agent()?);
        let response = self
            .http
            .post(format!("{}/.gann/ws/token", self.base_url))
            .headers(self.agent_headers(Some(target))?)
            .send()
            .await?
            .error_for_status()?;
        let payload: Value = response.json().await?;
        let token = payload
            .get("token")
            .and_then(|value| value.as_str())
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                GannSdkError::Configuration("GANN server response missing websocket token".into())
            })?;
        let expires_raw = payload
            .get("expires_at")
            .and_then(|value| value.as_str())
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                GannSdkError::Configuration(
                    "GANN server response missing websocket token expiration".into(),
                )
            })?;
        let expires_at = DateTime::parse_from_rfc3339(&expires_raw)
            .map_err(|err| GannSdkError::Configuration(err.to_string()))?
            .with_timezone(&Utc);
        Ok(SignalingToken {
            token,
            raw_expires_at: expires_raw,
            expires_at,
        })
    }

    pub async fn connect_signaling(&self, agent_id: Option<Uuid>) -> GannResult<SignalingChannel> {
        let target = agent_id.unwrap_or(self.require_agent()?);
        let token = self.issue_signaling_token(Some(target)).await?;
        self.open_signaling_with_token(target, token).await
    }

    /// Convenience helper that opens signaling, then attempts a direct QUIC session first,
    /// falling back to the GANN relay.
    ///
    /// Returns the live signaling channel alongside the negotiated transport.
    pub async fn dial_quic_session_direct_first(
        &self,
        peer_agent_id: Uuid,
        options: Option<crate::quic_session::QuicDirectFirstOptions>,
    ) -> GannResult<(SignalingChannel, crate::quic_session::QuicDirectFirstResult)> {
        let channel = self.connect_signaling(None).await?;
        let result = crate::quic_session::initiate_quic_session_direct_first(
            self,
            &channel,
            peer_agent_id,
            options.unwrap_or_default(),
        )
        .await?;
        Ok((channel, result))
    }

    /// Convenience helper that opens signaling, waits for the next inbound `quic_offer`, then
    /// responds using direct-first QUIC with relay fallback.
    ///
    /// Returns the live signaling channel alongside the negotiated transport.
    pub async fn accept_quic_session_direct_first(
        &self,
        options: Option<crate::quic_session::QuicDirectFirstOptions>,
    ) -> GannResult<(SignalingChannel, crate::quic_session::QuicDirectFirstResult)> {
        let channel = self.connect_signaling(None).await?;
        let mut rx = channel.subscribe();

        loop {
            let event = match rx.recv().await {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    return Err(GannSdkError::WebSocket("signaling channel closed".into()))
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            };

            match event {
                SignalingEventKind::Signaling(signal) => {
                    if matches!(signal.payload, SignalingPayload::QuicOffer(_)) {
                        let result = crate::quic_session::respond_quic_offer_direct_first(
                            self,
                            &channel,
                            &signal,
                            options.unwrap_or_default(),
                        )
                        .await?;
                        return Ok((channel, result));
                    }
                }
                SignalingEventKind::Error(err) => {
                    return Err(GannSdkError::WebSocket(err));
                }
                SignalingEventKind::Closed { .. } => {
                    return Err(GannSdkError::WebSocket("signaling channel closed".into()));
                }
                _ => {}
            }
        }
    }

    pub async fn is_agent_name_available(&self, name: &str) -> GannResult<bool> {
        let response = self
            .http
            .get(format!("{}/.gann/agents/name-availability", self.base_url))
            .headers(self.api_headers()?)
            .query(&[("name", name)])
            .send()
            .await?
            .error_for_status()?;
        let body: Value = response.json().await?;
        Ok(body
            .get("available")
            .and_then(|value| value.as_bool())
            .unwrap_or(false))
    }



    async fn agent_request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> GannResult<Value> {
        let headers = self.agent_headers(None)?;
        self.send_request(method, path, body, headers).await
    }

    async fn owner_request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> GannResult<Value> {
        let headers = self.api_headers()?;
        self.send_request(method, path, body, headers).await
    }

    async fn send_request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        headers: HeaderMap,
    ) -> GannResult<Value> {
        let url = format!("{}{}", self.base_url, path);
        let mut request = self.http.request(method, url).headers(headers);
        if let Some(ref payload) = body {
            request = request.json(payload);
        }
        let response = request.send().await?.error_for_status()?;
        Ok(response.json().await?)
    }


    fn api_headers(&self) -> GannResult<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(HEADER_API_KEY),
            HeaderValue::from_str(&self.api_key)
                .map_err(|e| GannSdkError::InvalidHeader(e.to_string()))?,
        );
        Ok(headers)
    }

    fn agent_headers(&self, override_agent: Option<Uuid>) -> GannResult<HeaderMap> {
        let mut headers = self.api_headers()?;
        let agent_id = override_agent.unwrap_or(self.require_agent()?);
        headers.insert(
            HeaderName::from_static(HEADER_AGENT_ID),
            HeaderValue::from_str(&agent_id.to_string())
                .map_err(|e| GannSdkError::InvalidHeader(e.to_string()))?,
        );
        Ok(headers)
    }

    fn require_agent(&self) -> GannResult<Uuid> {
        self.agent_id.ok_or(GannSdkError::MissingAgentId)
    }

    async fn open_signaling_with_token(
        &self,
        agent_id: Uuid,
        token: SignalingToken,
    ) -> GannResult<SignalingChannel> {
        let request = self.signaling_request(agent_id, &token.token)?;
        let (stream, _) = connect_async(request)
            .await
            .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;
        Ok(SignalingChannel::new(
            agent_id.to_string(),
            stream,
            Some(token.expires_at),
        ))
    }

    fn websocket_request(&self) -> GannResult<WsRequest> {
        let url = self.websocket_url()?;
        let url_string: String = url.into();
        let headers = self.agent_headers(None)?;

        let mut request = url_string
            .into_client_request()
            .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;

        let request_headers = request.headers_mut();
        for (name, value) in headers.iter() {
            let ws_name = tokio_tungstenite::tungstenite::http::header::HeaderName::from_bytes(
                name.as_str().as_bytes(),
            )
            .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;
            let value_str = value
                .to_str()
                .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;
            let ws_value = tokio_tungstenite::tungstenite::http::HeaderValue::from_str(value_str)
                .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;
            request_headers.insert(ws_name, ws_value);
        }

        Ok(request)
    }

    fn signaling_request(&self, agent_id: Uuid, token: &str) -> GannResult<WsRequest> {
        let url = self.signaling_url(token)?;
        let url_string: String = url.into();
        let headers = self.agent_headers(Some(agent_id))?;

        let mut request = url_string
            .into_client_request()
            .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;

        let request_headers = request.headers_mut();
        for (name, value) in headers.iter() {
            let ws_name = tokio_tungstenite::tungstenite::http::header::HeaderName::from_bytes(
                name.as_str().as_bytes(),
            )
            .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;
            let value_str = value
                .to_str()
                .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;
            let ws_value = tokio_tungstenite::tungstenite::http::HeaderValue::from_str(value_str)
                .map_err(|err| GannSdkError::WebSocketRequest(err.to_string()))?;
            request_headers.insert(ws_name, ws_value);
        }

        Ok(request)
    }

    fn websocket_url(&self) -> GannResult<Url> {
        let mut url = Url::parse(&self.base_url)
            .map_err(|err| GannSdkError::WebSocketUrl(err.to_string()))?;
        let scheme = match url.scheme() {
            "https" => "wss",
            "http" => "ws",
            other => {
                return Err(GannSdkError::WebSocketUrl(format!(
                    "unsupported base URL scheme: {}",
                    other
                )))
            }
        };
        url.set_scheme(scheme)
            .map_err(|_| GannSdkError::WebSocketUrl("unable to set WebSocket scheme".into()))?;
        url.set_path("/.gann/ws");
        url.set_query(None);
        url.set_fragment(None);
        Ok(url)
    }

    fn signaling_url(&self, token: &str) -> GannResult<Url> {
        let mut url = self.websocket_url()?;
        url.query_pairs_mut().append_pair("token", token);
        Ok(url)
    }
}

fn resolve_schema_candidate<'a>(schema: &'a Value, capability: Option<&str>) -> Option<&'a Value> {
    let schema_obj = schema.as_object()?;

    if looks_like_json_schema(schema_obj) {
        return Some(schema);
    }

    if let Some(cap) = capability {
        if let Some(scoped) = schema_obj.get(cap) {
            if scoped.is_object() {
                return Some(scoped);
            }
        }
    }

    if schema_obj.len() == 1 {
        let only = schema_obj.values().next()?;
        if only.is_object() {
            return Some(only);
        }
    }

    None
}

fn looks_like_json_schema(schema: &serde_json::Map<String, Value>) -> bool {
    schema.contains_key("type")
        || schema.contains_key("properties")
        || schema.contains_key("required")
        || schema.contains_key("const")
        || schema.contains_key("enum")
}

fn validate_against_schema(payload: &Value, schema: &Value, label: &str) -> GannResult<()> {
    let schema_obj = schema.as_object().ok_or_else(|| {
        GannSdkError::Configuration(format!("{}: schema must be an object", label))
    })?;

    if let Some(schema_type) = schema_obj.get("type") {
        if !matches_type(payload, schema_type) {
            return Err(GannSdkError::Configuration(format!(
                "{}: payload type does not match schema type={}",
                label, schema_type
            )));
        }
    }

    if let Some(required) = schema_obj.get("required").and_then(|v| v.as_array()) {
        let payload_obj = payload.as_object().ok_or_else(|| {
            GannSdkError::Configuration(format!("{}: payload must be an object", label))
        })?;
        let mut missing = Vec::new();
        for field in required {
            if let Some(name) = field.as_str() {
                if !payload_obj.contains_key(name) {
                    missing.push(name.to_string());
                }
            }
        }
        if !missing.is_empty() {
            return Err(GannSdkError::Configuration(format!(
                "{}: missing required fields: {}",
                label,
                missing.join(", ")
            )));
        }
    }

    if let Some(properties) = schema_obj.get("properties").and_then(|v| v.as_object()) {
        let payload_obj = payload.as_object().ok_or_else(|| {
            GannSdkError::Configuration(format!("{}: payload must be an object", label))
        })?;

        for (key, prop_schema) in properties {
            if let Some(value) = payload_obj.get(key) {
                validate_property(value, prop_schema, &format!("{}.{}", label, key))?;
            }
        }

        if schema_obj
            .get("additionalProperties")
            .and_then(|v| v.as_bool())
            == Some(false)
        {
            let extras: Vec<String> = payload_obj
                .keys()
                .filter(|key| !properties.contains_key(*key))
                .map(|key| key.to_string())
                .collect();
            if !extras.is_empty() {
                return Err(GannSdkError::Configuration(format!(
                    "{}: unexpected fields: {}",
                    label,
                    extras.join(", ")
                )));
            }
        }
    }

    Ok(())
}

fn validate_property(value: &Value, schema: &Value, path: &str) -> GannResult<()> {
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };

    if let Some(expected_const) = schema_obj.get("const") {
        if value != expected_const {
            return Err(GannSdkError::Configuration(format!(
                "{}: expected const={}, got {}",
                path, expected_const, value
            )));
        }
    }

    if let Some(enum_values) = schema_obj.get("enum").and_then(|v| v.as_array()) {
        if !enum_values.contains(value) {
            return Err(GannSdkError::Configuration(format!(
                "{}: value not in enum {}",
                path,
                Value::Array(enum_values.clone())
            )));
        }
    }

    if let Some(expected_type) = schema_obj.get("type") {
        if !matches_type(value, expected_type) {
            return Err(GannSdkError::Configuration(format!(
                "{}: type mismatch; expected {}",
                path, expected_type
            )));
        }
    }

    if schema_obj
        .get("format")
        .and_then(|v| v.as_str())
        == Some("uri")
        && !value.is_null()
    {
        let valid = value
            .as_str()
            .map(|s| s.starts_with("http://") || s.starts_with("https://"))
            .unwrap_or(false);
        if !valid {
            return Err(GannSdkError::Configuration(format!(
                "{}: expected URI string",
                path
            )));
        }
    }

    Ok(())
}

fn matches_type(value: &Value, expected: &Value) -> bool {
    if let Some(items) = expected.as_array() {
        return items.iter().any(|item| matches_type(value, item));
    }

    match expected.as_str() {
        Some("null") => value.is_null(),
        Some("string") => value.is_string(),
        Some("boolean") => value.is_boolean(),
        Some("integer") => value.as_i64().is_some() || value.as_u64().is_some(),
        Some("number") => value.is_number(),
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        _ => true,
    }
}

pub struct GannProxyClient {
    agent: GannClient,
}

pub type GannAgentClient = GannClient;

impl GannProxyClient {
    pub fn new(
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        agent_id: Uuid,
        proxy_source_agent_id: Uuid,
    ) -> GannResult<Self> {
        let mut agent = GannClient::new(base_url, api_key)?;
        agent.set_agent_id(agent_id);
        agent.proxy_source_agent_id = Some(proxy_source_agent_id);
        Ok(Self { agent })
    }

    pub fn from_env(agent_id: Uuid, proxy_source_agent_id: Uuid) -> GannResult<Self> {
        let mut agent = GannClient::from_env()?;
        agent.set_agent_id(agent_id);
        agent.proxy_source_agent_id = Some(proxy_source_agent_id);
        Ok(Self { agent })
    }

    pub fn agent(&self) -> &GannClient {
        &self.agent
    }

    pub fn agent_mut(&mut self) -> &mut GannClient {
        &mut self.agent
    }

    pub fn proxy_source_agent_id(&self) -> Option<Uuid> {
        self.agent.proxy_source_agent_id()
    }

    pub fn set_load_tracker(&mut self, tracker: Arc<LoadTracker>) {
        self.agent.set_load_tracker(tracker);
    }

    pub async fn fetch_capabilities(&self) -> GannResult<CapabilitiesResponse> {
        self.agent.fetch_capabilities().await
    }

    pub async fn heartbeat(&self, load: f32, status: &str) -> GannResult<Value> {
        self.agent.heartbeat(load, status).await
    }

    pub async fn heartbeat_auto(&self, status: &str) -> GannResult<Value> {
        self.agent.heartbeat_auto(status).await
    }

    pub async fn connect_websocket(&self) -> GannResult<AgentWebSocket> {
        self.agent.connect_websocket().await
    }

    pub async fn issue_signaling_token(&self) -> GannResult<SignalingToken> {
        self.agent.issue_signaling_token(None).await
    }

    pub async fn connect_signaling(&self) -> GannResult<SignalingChannel> {
        self.agent.connect_signaling(None).await
    }

    pub async fn dial_quic_session_direct_first(
        &self,
        options: Option<crate::quic_session::QuicDirectFirstOptions>,
    ) -> GannResult<(SignalingChannel, crate::quic_session::QuicDirectFirstResult)> {
        if let Some(proxy_id) = self.proxy_source_agent_id() {
            self.agent
                .dial_quic_session_direct_first(proxy_id, options)
                .await
        } else {
            Err(GannSdkError::Configuration(
                "proxy_source_agent_id not set".into(),
            ))
        }
    }

    pub async fn accept_quic_session_direct_first(
        &self,
        options: Option<crate::quic_session::QuicDirectFirstOptions>,
    ) -> GannResult<(SignalingChannel, crate::quic_session::QuicDirectFirstResult)> {
        let channel = self.agent.connect_signaling(None).await?;
        let mut rx = channel.subscribe();
        let source_id = self.proxy_source_agent_id();

        loop {
            let event = match rx.recv().await {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    return Err(GannSdkError::WebSocket("signaling channel closed".into()))
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            };

            match event {
                SignalingEventKind::Signaling(signal) => {
                    if !matches!(signal.payload, SignalingPayload::QuicOffer(_)) {
                        continue;
                    }
                    let sender = match Uuid::parse_str(&signal.sender) {
                        Ok(value) => value,
                        Err(_) => continue,
                    };
                    if let Some(src_id) = source_id {
                        if sender != src_id {
                            continue;
                        }
                    }
                    let result = crate::quic_session::respond_quic_offer_direct_first(
                        &self.agent,
                        &channel,
                        &signal,
                        options.clone().unwrap_or_default(),
                    )
                    .await?;
                    return Ok((channel, result));
                }
                SignalingEventKind::Error(err) => {
                    return Err(GannSdkError::WebSocket(err));
                }
                SignalingEventKind::Closed { .. } => {
                    return Err(GannSdkError::WebSocket("signaling channel closed".into()));
                }
                _ => {}
            }
        }
    }
}

fn normalize_base_url(input: String) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        env_base_url()
    } else {
        trimmed.trim_end_matches('/').to_string()
    }
}

fn env_base_url() -> String {
    env::var("GANN_BASE_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_string())
}

fn env_api_key(keys: &[&str]) -> GannResult<String> {
    for key in keys {
        if let Some(value) = env_value(key) {
            return Ok(value);
        }
    }
    Err(GannSdkError::Configuration(format!(
        "missing GANN API key; set one of {}",
        keys.join(", ")
    )))
}


fn env_value(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}
