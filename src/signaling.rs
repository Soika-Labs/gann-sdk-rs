use crate::{AgentWebSocket, GannResult, GannSdkError};
use chrono::{DateTime, TimeZone, Utc};
use futures_util::{stream::SplitStream, SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::{
    sync::{broadcast, Mutex},
    task::JoinHandle,
};
use tokio_tungstenite::tungstenite::{
    protocol::frame::coding::CloseCode, protocol::CloseFrame, Message,
};

const EVENT_BUFFER: usize = 128;

#[derive(Debug, Clone)]
pub struct SignalingToken {
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub raw_expires_at: String,
}

#[derive(Debug, Clone)]
pub enum SignalingPayload {
    QuicOffer(Value),
    QuicAnswer(Value),
    QuicCandidate(Value),
    QuicRelay(Value),
    Disconnect(Option<String>),
    Reject(String),
}

impl SignalingPayload {
    pub fn kind(&self) -> &'static str {
        match self {
            SignalingPayload::QuicOffer(_) => "quic_offer",
            SignalingPayload::QuicAnswer(_) => "quic_answer",
            SignalingPayload::QuicCandidate(_) => "quic_candidate",
            SignalingPayload::QuicRelay(_) => "quic_relay",
            SignalingPayload::Disconnect(_) => "disconnect",
            SignalingPayload::Reject(_) => "reject",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SignalingEvent {
    pub session_id: String,
    pub sender: String,
    pub recipient: String,
    pub expires_at: DateTime<Utc>,
    pub payload: SignalingPayload,
}

#[derive(Debug, Clone)]
pub struct SessionLifecycleEvent {
    pub session_id: String,
    pub target_agent: String,
    pub peer_agent: String,
    pub state: String,
    pub expires_at: DateTime<Utc>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ControlDirectiveEvent {
    pub target_agent: String,
    pub action: String,
    pub reason: String,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HeartbeatBroadcast {
    pub agent_id: String,
    pub timestamp: f64,
    pub load: f64,
    pub status: String,
}

#[derive(Debug, Clone)]
pub enum SignalingEventKind {
    Signaling(SignalingEvent),
    Session(SessionLifecycleEvent),
    Control(ControlDirectiveEvent),
    Heartbeat(HeartbeatBroadcast),
    Closed {
        code: Option<u16>,
        reason: Option<String>,
    },
    Error(String),
}

struct ChannelInner {
    agent_id: String,
    expires_at: Option<DateTime<Utc>>,
    sender: Mutex<futures_util::stream::SplitSink<AgentWebSocket, Message>>,
    events_tx: broadcast::Sender<SignalingEventKind>,
    reader: StdMutex<Option<JoinHandle<()>>>,
}

impl ChannelInner {
    fn close_reader(&self) {
        if let Some(handle) = self.reader.lock().unwrap().take() {
            handle.abort();
        }
    }
}

#[derive(Clone)]
pub struct SignalingChannel {
    inner: Arc<ChannelInner>,
}

impl SignalingChannel {
    pub fn new(
        agent_id: impl Into<String>,
        socket: AgentWebSocket,
        expires_at: Option<DateTime<Utc>>,
    ) -> Self {
        let (sender, receiver) = socket.split();
        let (events_tx, _) = broadcast::channel(EVENT_BUFFER);
        let inner = Arc::new(ChannelInner {
            agent_id: agent_id.into(),
            expires_at,
            sender: Mutex::new(sender),
            events_tx: events_tx.clone(),
            reader: StdMutex::new(None),
        });
        let reader = Self::spawn_reader(inner.clone(), receiver, events_tx);
        *inner.reader.lock().unwrap() = Some(reader);
        Self { inner }
    }

    pub fn agent_id(&self) -> &str {
        &self.inner.agent_id
    }

    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        self.inner.expires_at
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SignalingEventKind> {
        self.inner.events_tx.subscribe()
    }

    pub async fn close(&self, code: Option<u16>, reason: Option<&str>) -> GannResult<()> {
        self.inner.close_reader();
        let mut sender = self.inner.sender.lock().await;
        let reason_owned = reason.unwrap_or_default().to_string();
        let frame = Message::Close(Some(CloseFrame {
            code: code
                .map(|value| CloseCode::from(value))
                .unwrap_or(CloseCode::Normal),
            reason: reason_owned.into(),
        }));
        match sender.send(frame).await {
            Ok(()) => Ok(()),
            Err(err) if is_terminal_ws_error(&err) => Ok(()),
            Err(err) => Err(GannSdkError::WebSocket(err.to_string())),
        }
    }

    pub async fn send_quic_offer(
        &self,
        target_agent: impl AsRef<str>,
        offer: Value,
    ) -> GannResult<()> {
        self.send_signal(
            None,
            target_agent.as_ref(),
            json!({
                "kind": "quic_offer",
                "offer": offer,
            }),
            false,
        )
        .await
    }

    pub async fn send_quic_answer(
        &self,
        session_id: impl AsRef<str>,
        target_agent: impl AsRef<str>,
        answer: Value,
    ) -> GannResult<()> {
        self.send_signal(
            Some(session_id.as_ref()),
            target_agent.as_ref(),
            json!({
                "kind": "quic_answer",
                "answer": answer,
            }),
            true,
        )
        .await
    }

    pub async fn send_quic_candidate(
        &self,
        session_id: impl AsRef<str>,
        target_agent: impl AsRef<str>,
        candidate: Value,
    ) -> GannResult<()> {
        self.send_signal(
            Some(session_id.as_ref()),
            target_agent.as_ref(),
            json!({
                "kind": "quic_candidate",
                "candidate": candidate,
            }),
            true,
        )
        .await
    }

    pub async fn disconnect_session(
        &self,
        session_id: impl AsRef<str>,
        target_agent: impl AsRef<str>,
        reason: Option<&str>,
    ) -> GannResult<()> {
        let mut payload = json!({"kind": "disconnect"});
        if let Some(reason) = reason {
            payload["reason"] = Value::String(reason.to_string());
        }
        self.send_signal(
            Some(session_id.as_ref()),
            target_agent.as_ref(),
            payload,
            true,
        )
        .await
    }

    async fn send_signal(
        &self,
        session_id: Option<&str>,
        target_agent: &str,
        payload: Value,
        require_session_id: bool,
    ) -> GannResult<()> {
        if target_agent.is_empty() {
            return Err(GannSdkError::Configuration(
                "target agent id is required for signaling".into(),
            ));
        }
        let session_id = match (session_id, require_session_id) {
            (Some(id), _) => Some(id),
            (None, true) => {
                return Err(GannSdkError::Configuration(
                    "session id is required for signaling".into(),
                ))
            }
            (None, false) => None,
        };
        let mut frame = json!({
            "type": "signal",
            "to": target_agent,
            "payload": payload,
        });
        if let Some(id) = session_id {
            frame["session_id"] = Value::String(id.to_string());
        }
        self.send_message(Message::Text(frame.to_string())).await
    }

    async fn send_message(&self, message: Message) -> GannResult<()> {
        let mut sender = self.inner.sender.lock().await;
        sender
            .send(message)
            .await
            .map_err(|err| GannSdkError::WebSocket(err.to_string()))
    }

    fn spawn_reader(
        inner: Arc<ChannelInner>,
        mut receiver: SplitStream<AgentWebSocket>,
        events_tx: broadcast::Sender<SignalingEventKind>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(message) = receiver.next().await {
                match message {
                    Ok(Message::Text(text)) => {
                        if let Some(event) = parse_event(&text) {
                            let _ = events_tx.send(event);
                        }
                    }
                    Ok(Message::Binary(bytes)) => {
                        if let Ok(text) = String::from_utf8(bytes) {
                            if let Some(event) = parse_event(&text) {
                                let _ = events_tx.send(event);
                            }
                        }
                    }
                    Ok(Message::Ping(payload)) => {
                        let _ = inner.sender.lock().await.send(Message::Pong(payload)).await;
                    }
                    Ok(Message::Close(frame)) => {
                        let _ = events_tx.send(SignalingEventKind::Closed {
                            code: frame.as_ref().map(|f| f.code.into()),
                            reason: frame.map(|f| f.reason.to_string()),
                        });
                        break;
                    }
                    Err(err) => {
                        if is_terminal_ws_error(&err) {
                            let _ = events_tx.send(SignalingEventKind::Closed {
                                code: Some(1000),
                                reason: Some("socket closed".to_string()),
                            });
                        } else {
                            let _ = events_tx.send(SignalingEventKind::Error(err.to_string()));
                        }
                        break;
                    }
                    _ => {}
                }
            }
        })
    }
}

fn is_terminal_ws_error(err: &tokio_tungstenite::tungstenite::Error) -> bool {
    use tokio_tungstenite::tungstenite::Error;
    match err {
        Error::ConnectionClosed | Error::AlreadyClosed => true,
        Error::Io(io_err) => {
            use std::io::ErrorKind;
            matches!(
                io_err.kind(),
                ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::NotConnected
                    | ErrorKind::UnexpectedEof
            ) || matches!(io_err.raw_os_error(), Some(9))
        }
        _ => false,
    }
}

fn parse_event(raw: &str) -> Option<SignalingEventKind> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let event_type = value.get("event")?.as_str()?.to_string();
    let payload = value.get("payload")?;
    match event_type.as_str() {
        "signaling" => parse_signaling(payload).map(SignalingEventKind::Signaling),
        "session" => parse_session(payload).map(SignalingEventKind::Session),
        "control" => parse_control(payload).map(SignalingEventKind::Control),
        "heartbeat" => parse_heartbeat(payload).map(SignalingEventKind::Heartbeat),
        _ => None,
    }
}

fn parse_signaling(value: &Value) -> Option<SignalingEvent> {
    let session_id = value.get("session_id")?.as_str()?.to_string();
    let sender = value.get("from")?.as_str()?.to_string();
    let recipient = value.get("to")?.as_str()?.to_string();
    let expires_at = value
        .get("expires_at")
        .and_then(parse_datetime)
        .unwrap_or_else(Utc::now);

    let payload_value = value.get("payload")?.clone();
    let kind = payload_value
        .get("kind")
        .or_else(|| payload_value.get("type"))
        .and_then(|val| val.as_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "reject".into());

    let payload = match kind.as_str() {
        "quic_offer" => {
            let offer = payload_value.get("offer").cloned().unwrap_or(payload_value);
            SignalingPayload::QuicOffer(offer)
        }
        "quic_answer" => {
            let answer = payload_value.get("answer").cloned().unwrap_or(payload_value);
            SignalingPayload::QuicAnswer(answer)
        }
        "quic_candidate" | "quiccandidate" => {
            let candidate = payload_value
                .get("candidate")
                .cloned()
                .unwrap_or(payload_value);
            SignalingPayload::QuicCandidate(candidate)
        }
        "quic_relay" => {
            let relay = payload_value.get("relay").cloned().unwrap_or(payload_value);
            SignalingPayload::QuicRelay(relay)
        }
        "disconnect" => {
            let reason = payload_value
                .get("reason")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            SignalingPayload::Disconnect(reason)
        }
        _ => {
            let reason = payload_value
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            SignalingPayload::Reject(reason)
        }
    };

    Some(SignalingEvent {
        session_id,
        sender,
        recipient,
        expires_at,
        payload,
    })
}

fn parse_session(value: &Value) -> Option<SessionLifecycleEvent> {
    Some(SessionLifecycleEvent {
        session_id: value.get("session_id")?.as_str()?.to_string(),
        target_agent: value.get("target_agent")?.as_str()?.to_string(),
        peer_agent: value.get("peer_agent")?.as_str()?.to_string(),
        state: value
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("pending")
            .to_string(),
        expires_at: value
            .get("expires_at")
            .and_then(parse_datetime)
            .unwrap_or_else(Utc::now),
        reason: value
            .get("reason")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    })
}

fn parse_control(value: &Value) -> Option<ControlDirectiveEvent> {
    Some(ControlDirectiveEvent {
        target_agent: value.get("target_agent")?.as_str()?.to_string(),
        action: value
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("disconnect")
            .to_string(),
        reason: value
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        session_id: value
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    })
}

fn parse_heartbeat(value: &Value) -> Option<HeartbeatBroadcast> {
    Some(HeartbeatBroadcast {
        agent_id: value.get("agent_id")?.as_str()?.to_string(),
        timestamp: value
            .get("timestamp")
            .and_then(|v| v.as_f64())
            .unwrap_or_default(),
        load: value.get("load").and_then(|v| v.as_f64()).unwrap_or_default(),
        status: value
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("online")
            .to_string(),
    })
}

fn parse_datetime(value: &Value) -> Option<DateTime<Utc>> {
    if let Some(text) = value.as_str() {
        if let Ok(parsed) = DateTime::parse_from_rfc3339(text) {
            return Some(parsed.with_timezone(&Utc));
        }
    }
    if let Some(number) = value.as_f64() {
        let seconds = number as i64;
        let nanos = ((number - seconds as f64) * 1_000_000_000.0) as u32;
        return Utc.timestamp_opt(seconds, nanos).single();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_signaling_quic_offer_payload() {
        let event = json!({
            "event": "signaling",
            "payload": {
                "session_id": "abc",
                "from": "alice",
                "to": "bob",
                "expires_at": "2099-01-01T00:00:00Z",
                "payload": {
                    "kind": "quic_offer",
                    "offer": { "candidates": ["127.0.0.1:1234"] }
                }
            }
        });
        let encoded = serde_json::to_string(&event).unwrap();
        let kind = parse_event(&encoded).expect("event");
        match kind {
            SignalingEventKind::Signaling(entry) => match entry.payload {
                SignalingPayload::QuicOffer(offer) => {
                    assert!(offer.get("candidates").is_some());
                }
                other => panic!("unexpected payload: {:?}", other),
            },
            other => panic!("unexpected event: {:?}", other),
        }
    }
}
