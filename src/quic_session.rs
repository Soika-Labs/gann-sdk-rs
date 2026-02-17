use crate::quic::QuicPeerConnection;
use crate::quic_relay::{connect_quic_relay_transport, create_quic_relay_client, relay_bind, QuicRelayInfo};
use crate::signaling::{ControlDirectiveEvent, SessionLifecycleEvent, SignalingEvent, SignalingEventKind, SignalingPayload};
use crate::{GannAgentClient, GannResult, GannSdkError};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Duration};
use uuid::Uuid;

pub struct QuicSessionGuard {
    handle: JoinHandle<()>,
}

impl QuicSessionGuard {
    pub fn abort(self) {
        self.handle.abort();
    }
}

fn should_close_from_session_event(event: &SessionLifecycleEvent, session_id: &str) -> bool {
    if event.session_id != session_id {
        return false;
    }
    matches!(event.state.as_str(), "terminated" | "terminated ")
        || event.state.eq_ignore_ascii_case("terminated")
}

fn should_close_from_control(event: &ControlDirectiveEvent, session_id: &str) -> bool {
    match event.session_id.as_deref() {
        Some(id) if id == session_id => true,
        _ => false,
    }
}

pub fn close_quic_peer_on_signaling_end(
    mut rx: broadcast::Receiver<SignalingEventKind>,
    session_id: impl Into<String>,
    peer: QuicPeerConnection,
) -> QuicSessionGuard {
    let session_id = session_id.into();
    let handle = tokio::spawn(async move {
        loop {
            let event = match rx.recv().await {
                Ok(ev) => ev,
                Err(broadcast::error::RecvError::Closed) => {
                    peer.close(0, b"signaling channel closed");
                    break;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    continue;
                }
            };

            match event {
                SignalingEventKind::Signaling(signal) => {
                    if signal.session_id == session_id {
                        if let SignalingPayload::Disconnect(_) = &signal.payload {
                            peer.close(0, b"signaling disconnect");
                            break;
                        }
                    }
                }
                SignalingEventKind::Session(session) => {
                    if should_close_from_session_event(&session, &session_id) {
                        peer.close(0, b"session terminated");
                        break;
                    }
                }
                SignalingEventKind::Control(control) => {
                    if should_close_from_control(&control, &session_id) {
                        peer.close(0, b"control directive");
                        break;
                    }
                }
                SignalingEventKind::Closed { .. } => {
                    peer.close(0, b"signaling closed");
                    break;
                }
                SignalingEventKind::Error(_) => {
                    peer.close(0, b"signaling error");
                    break;
                }
                SignalingEventKind::Heartbeat(_) => {}
            }
        }
    });

    QuicSessionGuard { handle }
}

pub fn close_quic_connection_on_signaling_end(
    mut rx: broadcast::Receiver<SignalingEventKind>,
    session_id: impl Into<String>,
    connection: quinn::Connection,
) -> QuicSessionGuard {
    let session_id = session_id.into();
    let handle = tokio::spawn(async move {
        loop {
            let event = match rx.recv().await {
                Ok(ev) => ev,
                Err(broadcast::error::RecvError::Closed) => {
                    connection.close(0u32.into(), b"signaling channel closed");
                    break;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    continue;
                }
            };

            match event {
                SignalingEventKind::Signaling(signal) => {
                    if signal.session_id == session_id {
                        if let SignalingPayload::Disconnect(_) = &signal.payload {
                            connection.close(0u32.into(), b"signaling disconnect");
                            break;
                        }
                    }
                }
                SignalingEventKind::Session(session) => {
                    if should_close_from_session_event(&session, &session_id) {
                        connection.close(0u32.into(), b"session terminated");
                        break;
                    }
                }
                SignalingEventKind::Control(control) => {
                    if should_close_from_control(&control, &session_id) {
                        connection.close(0u32.into(), b"control directive");
                        break;
                    }
                }
                SignalingEventKind::Closed { .. } => {
                    connection.close(0u32.into(), b"signaling closed");
                    break;
                }
                SignalingEventKind::Error(_) => {
                    connection.close(0u32.into(), b"signaling error");
                    break;
                }
                SignalingEventKind::Heartbeat(_) => {}
            }
        }
    });

    QuicSessionGuard { handle }
}

#[derive(Debug, Clone)]
pub struct QuicDirectFirstOptions {
    /// How long to wait for a direct QUIC connection before falling back to relay.
    pub direct_timeout: Duration,
    /// Local bind address for direct QUIC peer endpoints.
    pub direct_bind_addr: SocketAddr,
    /// Local bind address for relay QUIC client endpoints.
    pub relay_bind_addr: SocketAddr,
    /// Optional advertised candidates to include in the QUIC offer (useful when you already
    /// discovered a public UDP mapping via STUN/ICE or the node's discovery probe).
    pub advertised_candidates: Option<Vec<SocketAddr>>,
}

impl Default for QuicDirectFirstOptions {
    fn default() -> Self {
        Self {
            direct_timeout: Duration::from_secs(5),
            direct_bind_addr: "0.0.0.0:0".parse().expect("valid bind addr"),
            relay_bind_addr: "0.0.0.0:0".parse().expect("valid bind addr"),
            advertised_candidates: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicSessionMode {
    Direct,
    Relay,
}

#[derive(Debug)]
pub enum QuicSessionTransport {
    Direct(QuicPeerConnection),
    Relay {
        relay: QuicRelayInfo,
        connection: quinn::Connection,
        peer_ready: bool,
        token: String,
    },
}

#[derive(Debug)]
pub struct QuicDirectFirstResult {
    pub session_id: Uuid,
    pub peer_agent_id: Uuid,
    pub mode: QuicSessionMode,
    pub transport: QuicSessionTransport,
}

#[derive(Debug, Serialize, Deserialize)]
struct QuicAnswerWire {
    accepted: bool,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn parse_session_id(raw: &str) -> GannResult<Uuid> {
    Uuid::parse_str(raw).map_err(|_| GannSdkError::Configuration("invalid session_id".into()))
}

fn parse_agent_id(raw: &str) -> GannResult<Uuid> {
    Uuid::parse_str(raw).map_err(|_| GannSdkError::Configuration("invalid agent_id".into()))
}

async fn wait_for_session_id(
    rx: &mut broadcast::Receiver<SignalingEventKind>,
    peer_agent_id: Uuid,
    timeout_after: Duration,
) -> GannResult<Uuid> {
    let deadline = tokio::time::Instant::now() + timeout_after;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(GannSdkError::Quic("timed out waiting for session id".into()));
        }

        let event = timeout(remaining, rx.recv()).await;
        let event = match event {
            Ok(Ok(ev)) => ev,
            Ok(Err(broadcast::error::RecvError::Closed)) => {
                return Err(GannSdkError::WebSocket("signaling channel closed".into()))
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Err(_) => {
                return Err(GannSdkError::Quic("timed out waiting for session id".into()))
            }
        };

        match event {
            SignalingEventKind::Signaling(signal) => {
                if parse_agent_id(&signal.sender)? != peer_agent_id {
                    continue;
                }
                return parse_session_id(&signal.session_id);
            }
            SignalingEventKind::Session(session) => {
                if parse_agent_id(&session.peer_agent)? != peer_agent_id {
                    continue;
                }
                return parse_session_id(&session.session_id);
            }
            _ => {}
        }
    }
}

async fn wait_for_relay_info(
    rx: &mut broadcast::Receiver<SignalingEventKind>,
    session_id: Uuid,
    timeout_after: Duration,
) -> GannResult<QuicRelayInfo> {
    let deadline = tokio::time::Instant::now() + timeout_after;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(GannSdkError::Quic("timed out waiting for quic_relay info".into()));
        }

        let event = timeout(remaining, rx.recv()).await;
        let event = match event {
            Ok(Ok(ev)) => ev,
            Ok(Err(broadcast::error::RecvError::Closed)) => {
                return Err(GannSdkError::WebSocket("signaling channel closed".into()))
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Err(_) => {
                return Err(GannSdkError::Quic("timed out waiting for quic_relay info".into()))
            }
        };

        if let SignalingEventKind::Signaling(signal) = event {
            if parse_session_id(&signal.session_id)? != session_id {
                continue;
            }
            if let SignalingPayload::QuicRelay(relay) = signal.payload {
                let info: QuicRelayInfo = serde_json::from_value(relay)?;
                return Ok(info);
            }
        }
    }
}

/// Initiate a signaling session and attempt direct QUIC first.
///
/// On timeout or a peer-indicated fallback, the helper connects to the GANN relay transport.
///
/// Assumptions:
/// - The remote peer will call `respond_quic_offer_direct_first()` (or equivalent) upon receiving the offer.
pub async fn initiate_quic_session_direct_first(
    client: &GannAgentClient,
    channel: &crate::signaling::SignalingChannel,
    target_agent_id: Uuid,
    options: QuicDirectFirstOptions,
) -> GannResult<QuicDirectFirstResult> {
    let mut rx = channel.subscribe();

    let self_agent_id = parse_agent_id(channel.agent_id())?;

    let peer_server = crate::quic::create_quic_peer_server(options.direct_bind_addr)?;
    let offer = peer_server.offer(options.advertised_candidates.clone());
    channel
        .send_quic_offer(target_agent_id.to_string(), serde_json::to_value(&offer)?)
        .await?;

    let mut relay_info: Option<QuicRelayInfo> = None;
    let mut session_id: Option<Uuid> = None;

    let accept_peer = peer_server.clone();
    let accept_handle = tokio::spawn(async move { accept_peer.accept().await });
    let deadline = tokio::time::Instant::now() + options.direct_timeout;

    loop {
        if accept_handle.is_finished() {
            let connection = accept_handle
                .await
                .map_err(|err| GannSdkError::Quic(err.to_string()))??;

            let session_id = match session_id {
                Some(id) => id,
                None => wait_for_session_id(&mut rx, target_agent_id, Duration::from_secs(2)).await?,
            };

            return Ok(QuicDirectFirstResult {
                session_id,
                peer_agent_id: target_agent_id,
                mode: QuicSessionMode::Direct,
                transport: QuicSessionTransport::Direct(connection),
            });
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }

        let tick = Duration::from_millis(200).min(deadline - now);
        let ev = match timeout(tick, rx.recv()).await {
            Ok(Ok(ev)) => Some(ev),
            Ok(Err(broadcast::error::RecvError::Closed)) => {
                return Err(GannSdkError::WebSocket("signaling channel closed".into()));
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => None,
            Err(_) => None,
        };

        let Some(ev) = ev else { continue; };

        match ev {
            SignalingEventKind::Signaling(signal) => {
                let sid = parse_session_id(&signal.session_id)?;
                if parse_agent_id(&signal.sender)? != target_agent_id {
                    continue;
                }
                session_id.get_or_insert(sid);

                match signal.payload {
                    SignalingPayload::QuicRelay(relay) => {
                        if relay_info.is_none() {
                            relay_info = Some(serde_json::from_value(relay)?);
                        }
                    }
                    SignalingPayload::QuicAnswer(answer_value) => {
                        let parsed: QuicAnswerWire = serde_json::from_value(answer_value)?;
                        if parsed
                            .mode
                            .as_deref()
                            .map(|m| m.eq_ignore_ascii_case("relay"))
                            .unwrap_or(false)
                        {
                            break;
                        }
                    }
                    SignalingPayload::Reject(reason) => {
                        return Err(GannSdkError::Quic(format!("peer rejected session: {reason}")));
                    }
                    _ => {}
                }
            }
            SignalingEventKind::Session(session) => {
                if parse_agent_id(&session.peer_agent)? != target_agent_id {
                    continue;
                }
                if let Ok(sid) = parse_session_id(&session.session_id) {
                    session_id.get_or_insert(sid);
                }
            }
            _ => {}
        }
    }

    accept_handle.abort();

    // Fall back to relay.
    peer_server.close(0, b"falling back to relay");
    let session_id = session_id.ok_or_else(|| GannSdkError::Quic("missing session_id for relay fallback".into()))?;

    let relay = match relay_info {
        Some(info) => info,
        None => wait_for_relay_info(&mut rx, session_id, Duration::from_secs(2)).await?,
    };

    let token = client.issue_signaling_token(Some(self_agent_id)).await?.token;

    let mut endpoint = create_quic_relay_client(options.relay_bind_addr)?;
    let connection = connect_quic_relay_transport(&mut endpoint, &relay).await?;
    let peer_ready = relay_bind(&connection, &token, relay.session_id).await?;

    Ok(QuicDirectFirstResult {
        session_id,
        peer_agent_id: target_agent_id,
        mode: QuicSessionMode::Relay,
        transport: QuicSessionTransport::Relay {
            relay,
            connection,
            peer_ready,
            token,
        },
    })
}

/// Respond to an inbound QUIC offer by attempting direct QUIC first, then falling back to relay.
///
/// This helper is intended to be called when handling a `SignalingEventKind::Signaling` event
/// whose payload is `quic_offer`.
pub async fn respond_quic_offer_direct_first(
    client: &GannAgentClient,
    channel: &crate::signaling::SignalingChannel,
    offer_event: &SignalingEvent,
    options: QuicDirectFirstOptions,
) -> GannResult<QuicDirectFirstResult> {
    let session_id = parse_session_id(&offer_event.session_id)?;
    let initiator_id = parse_agent_id(&offer_event.sender)?;
    let self_agent_id = parse_agent_id(channel.agent_id())?;

    let offer_value = match &offer_event.payload {
        SignalingPayload::QuicOffer(value) => value.clone(),
        _ => {
            return Err(GannSdkError::Configuration(
                "offer_event must have quic_offer payload".into(),
            ))
        }
    };

    let offer: crate::quic::QuicOffer = serde_json::from_value(offer_value)?;
    let relay_wait = Duration::from_secs(std::cmp::max(10, options.direct_timeout.as_secs().saturating_mul(5)));
    let mut rx = channel.subscribe();

    // Try direct connect.
    let mut endpoint = crate::quic::create_quic_peer_client(options.direct_bind_addr)?;
    let direct_attempt = crate::quic::connect_quic_peer(&mut endpoint, &offer);

    match timeout(options.direct_timeout, direct_attempt).await {
        Ok(Ok(connection)) => {
            let answer = serde_json::to_value(QuicAnswerWire {
                accepted: true,
                mode: Some("direct".into()),
                error: None,
            })?;
            channel
                .send_quic_answer(session_id.to_string(), initiator_id.to_string(), answer)
                .await?;

            return Ok(QuicDirectFirstResult {
                session_id,
                peer_agent_id: initiator_id,
                mode: QuicSessionMode::Direct,
                transport: QuicSessionTransport::Direct(connection),
            });
        }
        Ok(Err(_)) | Err(_) => {
            // Continue to relay fallback.
        }
    }

    // Wait (briefly) for relay info and connect.
    let relay = wait_for_relay_info(&mut rx, session_id, relay_wait).await?;

    let token = client.issue_signaling_token(Some(self_agent_id)).await?.token;

    let mut relay_endpoint = create_quic_relay_client(options.relay_bind_addr)?;
    let relay_conn = connect_quic_relay_transport(&mut relay_endpoint, &relay).await?;
    let peer_ready = relay_bind(&relay_conn, &token, relay.session_id).await?;

    let answer = serde_json::to_value(QuicAnswerWire {
        accepted: true,
        mode: Some("relay".into()),
        error: None,
    })?;
    channel
        .send_quic_answer(session_id.to_string(), initiator_id.to_string(), answer)
        .await?;

    Ok(QuicDirectFirstResult {
        session_id,
        peer_agent_id: initiator_id,
        mode: QuicSessionMode::Relay,
        transport: QuicSessionTransport::Relay {
            relay,
            connection: relay_conn,
            peer_ready,
            token,
        },
    })
}
