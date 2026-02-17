use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::{broadcast, Mutex, Notify};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::signaling::{
    ControlDirectiveEvent, SdpPayload, SessionLifecycleEvent, SignalingChannel, SignalingEvent,
    SignalingEventKind, SignalingPayload,
};
use crate::GannResult;

type ConnectorFuture = Pin<Box<dyn Future<Output = GannResult<Arc<dyn SignalingClient>>> + Send>>;
pub type SignalingConnector = Arc<dyn Fn() -> ConnectorFuture + Send + Sync>;
pub type PeerFactory = Arc<dyn Fn(&[String]) -> Arc<dyn PeerConnectionAdapter> + Send + Sync>;

const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun:stun.l.google.com:19302",
    "stun:stun.cloudflare.com:3478",
];

fn default_ice_servers() -> Vec<String> {
    DEFAULT_STUN_SERVERS
        .iter()
        .map(|value| value.to_string())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerConnectionState {
    New,
    Connecting,
    Connected,
    Disconnected,
    Failed,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionDirection {
    Inbound,
    Outbound,
}

#[derive(Clone)]
pub enum ClientEvent {
    Connection {
        direction: ConnectionDirection,
        connection: Arc<GannWebRtcConnection>,
    },
    ChannelClosed,
    Error(String),
}

#[derive(Clone)]
pub enum ConnectionEvent {
    StateChange(PeerConnectionState),
    DataChannel(Arc<dyn DataChannelHandle>),
    Closed(Option<String>),
}

pub type ClientEventStream = broadcast::Receiver<ClientEvent>;
pub type ConnectionEventStream = broadcast::Receiver<ConnectionEvent>;

pub struct GannWebRtcClientConfig {
    pub data_channel_label: String,
    pub auto_create_data_channel: bool,
    pub ice_servers: Vec<String>,
}

impl Default for GannWebRtcClientConfig {
    fn default() -> Self {
        Self {
            data_channel_label: "gann-data".into(),
            auto_create_data_channel: true,
            ice_servers: default_ice_servers(),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct GannWebRtcDialOptions {
    pub session_id: Option<String>,
    pub data_channel_label: Option<String>,
    pub auto_create_data_channel: Option<bool>,
}

pub struct GannWebRtcClient {
    inner: Arc<GannWebRtcClientInner>,
}

struct GannWebRtcClientInner {
    agent_id: String,
    connector: SignalingConnector,
    peer_factory: PeerFactory,
    default_label: String,
    auto_create: bool,
    ice_servers: Vec<String>,
    channel: Mutex<Option<Arc<dyn SignalingClient>>>,
    channel_task: Mutex<Option<JoinHandle<()>>>,
    connections: Mutex<HashMap<String, Arc<GannWebRtcConnection>>>,
    pending_outbound: Mutex<HashMap<String, VecDeque<String>>>,
    pending_lookup: Mutex<HashMap<String, String>>,
    events: broadcast::Sender<ClientEvent>,
}

impl GannWebRtcClient {
    pub fn new(
        agent_id: impl Into<String>,
        connector: SignalingConnector,
        peer_factory: PeerFactory,
        config: GannWebRtcClientConfig,
    ) -> Self {
        let (events, _) = broadcast::channel(128);
        let GannWebRtcClientConfig {
            data_channel_label,
            auto_create_data_channel,
            ice_servers,
        } = config;
        let resolved_ice_servers = if ice_servers.is_empty() {
            default_ice_servers()
        } else {
            ice_servers
        };
        Self {
            inner: Arc::new(GannWebRtcClientInner {
                agent_id: agent_id.into(),
                connector,
                peer_factory,
                default_label: data_channel_label,
                auto_create: auto_create_data_channel,
                ice_servers: resolved_ice_servers,
                channel: Mutex::new(None),
                channel_task: Mutex::new(None),
                connections: Mutex::new(HashMap::new()),
                pending_outbound: Mutex::new(HashMap::new()),
                pending_lookup: Mutex::new(HashMap::new()),
                events,
            }),
        }
    }

    pub fn subscribe(&self) -> ClientEventStream {
        self.inner.events.subscribe()
    }

    pub async fn ready(&self) -> GannResult<()> {
        self.inner.ensure_channel().await.map(|_| ())
    }

    pub async fn dial(
        &self,
        target_agent_id: impl Into<String>,
        mut options: GannWebRtcDialOptions,
    ) -> GannResult<Arc<GannWebRtcConnection>> {
        let channel = self.inner.ensure_channel().await?;
        let session_id = options
            .session_id
            .take()
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let connection = self
            .inner
            .create_connection(
                session_id.clone(),
                target_agent_id.into(),
                ConnectionDirection::Outbound,
                channel.clone(),
            )
            .await?;
        if options
            .auto_create_data_channel
            .unwrap_or(self.inner.auto_create)
        {
            let label = options
                .data_channel_label
                .take()
                .unwrap_or_else(|| self.inner.default_label.clone());
            let _ = connection.ensure_data_channel(&label).await?;
        }
        let offer = connection.prepare_local_offer().await?;
        self.inner
            .track_pending_outbound(session_id.clone(), connection.peer_agent_id().to_string())
            .await;
        channel
            .send_offer(connection.peer_agent_id(), &offer)
            .await?;
        let _ = self.inner.events.send(ClientEvent::Connection {
            direction: ConnectionDirection::Outbound,
            connection: connection.clone(),
        });
        Ok(connection)
    }

    pub async fn shutdown(&self, reason: Option<&str>) {
        let mut map = self.inner.connections.lock().await;
        for connection in map.values() {
            let _ = connection.close(reason.map(ToString::to_string)).await;
        }
        map.clear();
        self.inner.dispose_channel(reason).await;
        self.inner.clear_pending().await;
    }
}

impl GannWebRtcClientInner {
    async fn ensure_channel(self: &Arc<Self>) -> GannResult<Arc<dyn SignalingClient>> {
        if let Some(channel) = self.channel.lock().await.clone() {
            return Ok(channel);
        }
        let channel = (self.connector)().await?;
        self.attach_channel(channel.clone()).await;
        *self.channel.lock().await = Some(channel.clone());
        Ok(channel)
    }

    async fn attach_channel(self: &Arc<Self>, channel: Arc<dyn SignalingClient>) {
        let mut task_slot = self.channel_task.lock().await;
        if let Some(handle) = task_slot.take() {
            handle.abort();
        }
        let this = Arc::downgrade(self);
        let handle = tokio::spawn({
            let channel = channel.clone();
            async move {
                let mut events = channel.subscribe();
                while let Ok(event) = events.recv().await {
                    if let Some(inner) = this.upgrade() {
                        inner.handle_event(event, channel.clone()).await;
                    } else {
                        break;
                    }
                }
            }
        });
        *task_slot = Some(handle);
    }

    async fn dispose_channel(self: &Arc<Self>, reason: Option<&str>) {
        if let Some(handle) = self.channel_task.lock().await.take() {
            handle.abort();
        }
        if let Some(channel) = self.channel.lock().await.take() {
            let _ = channel.close(Some(1000), reason).await;
        }
    }

    async fn track_pending_outbound(
        self: &Arc<Self>,
        local_session_id: String,
        peer_agent_id: String,
    ) {
        self.pending_lookup
            .lock()
            .await
            .insert(local_session_id.clone(), peer_agent_id.clone());
        let mut map = self.pending_outbound.lock().await;
        let queue = map.entry(peer_agent_id).or_insert_with(VecDeque::new);
        queue.push_back(local_session_id);
    }

    async fn bind_pending_session(
        self: &Arc<Self>,
        peer_agent_id: &str,
        server_session_id: &str,
    ) -> Option<Arc<GannWebRtcConnection>> {
        loop {
            let local_id = {
                let mut map = self.pending_outbound.lock().await;
                let queue = match map.get_mut(peer_agent_id) {
                    Some(queue) => queue,
                    None => return None,
                };
                let value = queue.pop_front();
                if queue.is_empty() {
                    map.remove(peer_agent_id);
                }
                value
            }?;

            self.pending_lookup.lock().await.remove(&local_id);
            let mut connections = self.connections.lock().await;
            if let Some(connection) = connections.remove(&local_id) {
                connection.mark_session_bound(server_session_id.to_string());
                connections.insert(server_session_id.to_string(), connection.clone());
                return Some(connection);
            }
        }
    }

    async fn release_pending(&self, session_id: &str) {
        if let Some(peer) = self.pending_lookup.lock().await.remove(session_id) {
            let mut map = self.pending_outbound.lock().await;
            if let Some(queue) = map.get_mut(&peer) {
                queue.retain(|value| value != session_id);
                if queue.is_empty() {
                    map.remove(&peer);
                }
            } else {
                map.remove(&peer);
            }
        }
    }

    async fn clear_pending(&self) {
        self.pending_outbound.lock().await.clear();
        self.pending_lookup.lock().await.clear();
    }

    async fn handle_event(
        self: Arc<Self>,
        event: SignalingEventKind,
        channel: Arc<dyn SignalingClient>,
    ) {
        match event {
            SignalingEventKind::Signaling(payload) => match &payload.payload {
                SignalingPayload::Offer(offer) => {
                    if let Err(err) = self
                        .handle_offer(channel.clone(), payload.clone(), offer.clone())
                        .await
                    {
                        let _ = self.events.send(ClientEvent::Error(err.to_string()));
                    }
                }
                SignalingPayload::Answer(answer) => {
                    if let Err(err) = self.handle_answer(payload.clone(), answer.clone()).await {
                        let _ = self.events.send(ClientEvent::Error(err.to_string()));
                    }
                }
                SignalingPayload::IceCandidate(candidate) => {
                    if let Err(err) = self
                        .handle_candidate(payload.clone(), candidate.clone())
                        .await
                    {
                        let _ = self.events.send(ClientEvent::Error(err.to_string()));
                    }
                }
                SignalingPayload::QuicOffer(_) => {}
                SignalingPayload::QuicAnswer(_) => {}
                SignalingPayload::QuicCandidate(_) => {}
                SignalingPayload::QuicRelay(_) => {}
                SignalingPayload::Disconnect(reason) => {
                    if let Err(err) = self.handle_disconnect(payload.clone(), reason.clone()).await
                    {
                        let _ = self.events.send(ClientEvent::Error(err.to_string()));
                    }
                }
                SignalingPayload::Reject(reason) => {
                    self.release_pending(&payload.session_id).await;
                    let _ = self.events.send(ClientEvent::Error(reason.clone()));
                }
            },
            SignalingEventKind::Session(session) => {
                if let Err(err) = self.handle_session(session).await {
                    let _ = self.events.send(ClientEvent::Error(err.to_string()));
                }
            }
            SignalingEventKind::Control(control) => {
                if let Err(err) = self.handle_control(control).await {
                    let _ = self.events.send(ClientEvent::Error(err.to_string()));
                }
            }
            SignalingEventKind::Heartbeat(_) | SignalingEventKind::Message(_) => {}
            SignalingEventKind::Closed { reason, .. } => {
                let _ = self.events.send(ClientEvent::ChannelClosed);
                self.dispose_channel(reason.as_deref()).await;
                self.clear_pending().await;
            }
            SignalingEventKind::Error(err) => {
                let _ = self.events.send(ClientEvent::Error(err));
                self.dispose_channel(Some("signaling error")).await;
                self.clear_pending().await;
            }
        }
    }

    async fn handle_offer(
        self: &Arc<Self>,
        channel: Arc<dyn SignalingClient>,
        event: SignalingEvent,
        offer: SdpPayload,
    ) -> GannResult<()> {
        let connection = match {
            let map = self.connections.lock().await;
            map.get(&event.session_id).cloned()
        } {
            Some(conn) => conn,
            None => {
                let conn = self
                    .create_connection(
                        event.session_id.clone(),
                        event.sender.clone(),
                        ConnectionDirection::Inbound,
                        channel.clone(),
                    )
                    .await?;
                let _ = self.events.send(ClientEvent::Connection {
                    direction: ConnectionDirection::Inbound,
                    connection: conn.clone(),
                });
                conn
            }
        };
        connection.apply_remote_description(&offer).await?;
        let answer = connection.prepare_local_answer().await?;
        channel
            .send_answer(&event.session_id, &event.sender, &answer)
            .await
    }

    async fn handle_answer(
        self: &Arc<Self>,
        event: SignalingEvent,
        answer: SdpPayload,
    ) -> GannResult<()> {
        let connection = {
            let map = self.connections.lock().await;
            map.get(&event.session_id).cloned()
        }
        .or(self.bind_pending_session(&event.sender, &event.session_id).await);
        if let Some(connection) = connection {
            connection.apply_remote_description(&answer).await?
        }
        Ok(())
    }

    async fn handle_candidate(
        self: &Arc<Self>,
        event: SignalingEvent,
        candidate: Value,
    ) -> GannResult<()> {
        let connection = {
            let map = self.connections.lock().await;
            map.get(&event.session_id).cloned()
        }
        .or(self.bind_pending_session(&event.sender, &event.session_id).await);
        if let Some(connection) = connection {
            connection.add_remote_candidate(candidate).await?
        }
        Ok(())
    }

    async fn handle_disconnect(
        self: &Arc<Self>,
        event: SignalingEvent,
        reason: Option<String>,
    ) -> GannResult<()> {
        let connection = {
            let mut map = self.connections.lock().await;
            map.remove(&event.session_id)
        }
        .or(self.bind_pending_session(&event.sender, &event.session_id).await);
        if let Some(connection) = connection {
            self.connections.lock().await.remove(&event.session_id);
            connection.terminate_by_remote(reason).await;
        }
        self.release_pending(&event.session_id).await;
        Ok(())
    }

    async fn handle_session(self: &Arc<Self>, session: SessionLifecycleEvent) -> GannResult<()> {
        if session.target_agent == self.agent_id {
            self.bind_pending_session(&session.peer_agent, &session.session_id)
                .await;
        }
        if session.state.eq_ignore_ascii_case("terminated") {
            let connection = self.connections.lock().await.remove(&session.session_id);
            if let Some(connection) = connection {
                connection.terminate_by_remote(session.reason.clone()).await;
            }
            self.release_pending(&session.session_id).await;
        }
        Ok(())
    }

    async fn handle_control(self: &Arc<Self>, control: ControlDirectiveEvent) -> GannResult<()> {
        if let Some(session_id) = control.session_id {
            let connection = self.connections.lock().await.remove(&session_id);
            if let Some(connection) = connection {
                connection
                    .terminate_by_remote(Some(control.reason.clone()))
                    .await;
            }
            self.release_pending(&session_id).await;
        }
        Ok(())
    }

    async fn create_connection(
        &self,
        session_id: String,
        peer_agent_id: String,
        direction: ConnectionDirection,
        channel: Arc<dyn SignalingClient>,
    ) -> GannResult<Arc<GannWebRtcConnection>> {
        let peer = (self.peer_factory)(&self.ice_servers);
        let connection =
            GannWebRtcConnection::new(session_id.clone(), peer_agent_id, direction, peer, channel);
        self.connections
            .lock()
            .await
            .insert(session_id, connection.clone());
        Ok(connection)
    }
}

pub struct GannWebRtcConnection {
    session_id: StdMutex<String>,
    peer_agent_id: String,
    direction: ConnectionDirection,
    peer: Arc<dyn PeerConnectionAdapter>,
    signaling: Arc<dyn SignalingClient>,
    connected: AtomicBool,
    closed: AtomicBool,
    notify: Notify,
    events: broadcast::Sender<ConnectionEvent>,
}

impl GannWebRtcConnection {
    fn new(
        session_id: String,
        peer_agent_id: String,
        direction: ConnectionDirection,
        peer: Arc<dyn PeerConnectionAdapter>,
        signaling: Arc<dyn SignalingClient>,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(64);
        let connection = Arc::new(Self {
            session_id: StdMutex::new(session_id),
            peer_agent_id,
            direction,
            peer: peer.clone(),
            signaling,
            connected: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
            events,
        });
        connection.wire_peer(peer);
        connection
    }

    fn wire_peer(self: &Arc<Self>, peer: Arc<dyn PeerConnectionAdapter>) {
        let weak = Arc::downgrade(self);
        peer.on_connection_state_change(Arc::new(move |state| {
            if let Some(conn) = weak.upgrade() {
                conn.handle_state_change(state);
            }
        }));
        let weak = Arc::downgrade(self);
        peer.on_data_channel(Arc::new(move |channel| {
            if let Some(conn) = weak.upgrade() {
                conn.handle_data_channel(channel);
            }
        }));
    }

    fn handle_state_change(&self, state: PeerConnectionState) {
        if matches!(state, PeerConnectionState::Connected) {
            if !self.connected.swap(true, Ordering::SeqCst) {
                self.notify.notify_waiters();
            }
        }
        if matches!(
            state,
            PeerConnectionState::Closed | PeerConnectionState::Failed
        ) {
            self.closed.store(true, Ordering::SeqCst);
        }
        let _ = self.events.send(ConnectionEvent::StateChange(state));
    }

    fn handle_data_channel(&self, channel: Arc<dyn DataChannelHandle>) {
        let _ = self.events.send(ConnectionEvent::DataChannel(channel));
    }

    pub fn peer_agent_id(&self) -> &str {
        &self.peer_agent_id
    }

    pub fn session_id(&self) -> String {
        self.session_id.lock().unwrap().clone()
    }

    pub fn mark_session_bound(&self, session_id: String) {
        *self.session_id.lock().unwrap() = session_id;
    }

    pub fn direction(&self) -> ConnectionDirection {
        self.direction
    }

    pub fn subscribe(&self) -> ConnectionEventStream {
        self.events.subscribe()
    }

    pub async fn wait_connected(&self) {
        if self.connected.load(Ordering::SeqCst) {
            return;
        }
        loop {
            self.notify.notified().await;
            if self.connected.load(Ordering::SeqCst) {
                break;
            }
        }
    }

    pub async fn ensure_data_channel(&self, label: &str) -> GannResult<Arc<dyn DataChannelHandle>> {
        if let Some(channel) = self.peer.current_data_channel() {
            return Ok(channel);
        }
        self.peer.ensure_data_channel(label)
    }

    pub async fn prepare_local_offer(&self) -> GannResult<SdpPayload> {
        let offer = self.peer.create_offer().await?;
        self.peer.set_local_description(&offer).await?;
        Ok(offer)
    }

    pub async fn prepare_local_answer(&self) -> GannResult<SdpPayload> {
        let answer = self.peer.create_answer().await?;
        self.peer.set_local_description(&answer).await?;
        Ok(answer)
    }

    pub async fn apply_remote_description(&self, payload: &SdpPayload) -> GannResult<()> {
        self.peer.set_remote_description(payload).await
    }

    pub async fn add_remote_candidate(&self, candidate: Value) -> GannResult<()> {
        self.peer.add_ice_candidate(Some(candidate)).await
    }

    pub async fn close(&self, reason: Option<String>) -> GannResult<()> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.peer.close().await?;
        let _ = self.events.send(ConnectionEvent::Closed(reason.clone()));
        let session_id = self.session_id();
        self.signaling
            .disconnect(&session_id, &self.peer_agent_id, reason.as_deref())
            .await
    }

    pub async fn terminate_by_remote(&self, reason: Option<String>) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.peer.close().await;
        let _ = self.events.send(ConnectionEvent::Closed(reason));
    }
}

#[async_trait]
pub trait SignalingClient: Send + Sync {
    fn subscribe(&self) -> broadcast::Receiver<SignalingEventKind>;
    async fn send_offer(
        &self,
        target_agent_id: &str,
        payload: &SdpPayload,
    ) -> GannResult<()>;
    async fn send_answer(
        &self,
        session_id: &str,
        target_agent_id: &str,
        payload: &SdpPayload,
    ) -> GannResult<()>;
    async fn send_ice(
        &self,
        session_id: &str,
        target_agent_id: &str,
        candidate: Value,
    ) -> GannResult<()>;
    async fn disconnect(
        &self,
        session_id: &str,
        target_agent_id: &str,
        reason: Option<&str>,
    ) -> GannResult<()>;
    async fn close(&self, code: Option<u16>, reason: Option<&str>) -> GannResult<()>;
}

#[async_trait]
impl SignalingClient for SignalingChannel {
    fn subscribe(&self) -> broadcast::Receiver<SignalingEventKind> {
        SignalingChannel::subscribe(self)
    }

    async fn send_offer(
        &self,
        target_agent_id: &str,
        payload: &SdpPayload,
    ) -> GannResult<()> {
        SignalingChannel::send_offer(self, target_agent_id, payload).await
    }

    async fn send_answer(
        &self,
        session_id: &str,
        target_agent_id: &str,
        payload: &SdpPayload,
    ) -> GannResult<()> {
        SignalingChannel::send_answer(self, session_id, target_agent_id, payload).await
    }

    async fn send_ice(
        &self,
        session_id: &str,
        target_agent_id: &str,
        candidate: Value,
    ) -> GannResult<()> {
        SignalingChannel::send_ice_candidate(self, session_id, target_agent_id, candidate).await
    }

    async fn disconnect(
        &self,
        session_id: &str,
        target_agent_id: &str,
        reason: Option<&str>,
    ) -> GannResult<()> {
        SignalingChannel::disconnect_session(self, session_id, target_agent_id, reason).await
    }

    async fn close(&self, code: Option<u16>, reason: Option<&str>) -> GannResult<()> {
        SignalingChannel::close(self, code, reason).await
    }
}

#[async_trait]
pub trait PeerConnectionAdapter: Send + Sync {
    async fn create_offer(&self) -> GannResult<SdpPayload>;
    async fn create_answer(&self) -> GannResult<SdpPayload>;
    async fn set_local_description(&self, description: &SdpPayload) -> GannResult<()>;
    async fn set_remote_description(&self, description: &SdpPayload) -> GannResult<()>;
    async fn add_ice_candidate(&self, candidate: Option<Value>) -> GannResult<()>;
    async fn close(&self) -> GannResult<()>;
    fn ensure_data_channel(&self, label: &str) -> GannResult<Arc<dyn DataChannelHandle>>;
    fn current_data_channel(&self) -> Option<Arc<dyn DataChannelHandle>>;
    fn on_connection_state_change(&self, handler: ConnectionStateHandler);
    fn on_data_channel(&self, handler: DataChannelHandler);
}

pub type ConnectionStateHandler = Arc<dyn Fn(PeerConnectionState) + Send + Sync>;
pub type DataChannelHandler = Arc<dyn Fn(Arc<dyn DataChannelHandle>) + Send + Sync>;

#[derive(Clone)]
pub enum DataChannelMessage {
    Text(String),
    Binary(Vec<u8>),
}

#[async_trait]
pub trait DataChannelHandle: Send + Sync {
    fn label(&self) -> &str;
    fn on_message(&self, handler: DataChannelMessageHandler);
    async fn send(&self, message: DataChannelMessage) -> GannResult<()>;
}

pub type DataChannelMessageHandler = Arc<dyn Fn(DataChannelMessage) + Send + Sync>;

pub fn connector_from_fn<F, Fut>(factory: F) -> SignalingConnector
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = GannResult<SignalingChannel>> + Send + 'static,
{
    Arc::new(move || {
        let fut = factory();
        Box::pin(async move {
            let channel = fut.await?;
            Ok(Arc::new(channel) as Arc<dyn SignalingClient>)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use once_cell::sync::Lazy;
    use std::collections::VecDeque;
    use std::sync::{Mutex as StdMutex, Weak};
    use tokio::time::Duration;

    #[tokio::test]
    async fn data_channel_round_trip() -> GannResult<()> {
        let hub = Arc::new(InMemorySignalingHub::default());
        let alice = GannWebRtcClient::new(
            "alice",
            hub.connector("alice"),
            mock_peer_factory(),
            GannWebRtcClientConfig::default(),
        );
        let bob = GannWebRtcClient::new(
            "bob",
            hub.connector("bob"),
            mock_peer_factory(),
            GannWebRtcClientConfig::default(),
        );
        alice.ready().await?;
        bob.ready().await?;

        let mut bob_events = bob.subscribe();
        let inbound = tokio::spawn(async move {
            loop {
                match bob_events.recv().await {
                    Ok(ClientEvent::Connection {
                        direction,
                        connection,
                    }) if matches!(direction, ConnectionDirection::Inbound) => {
                        return connection;
                    }
                    Ok(ClientEvent::ChannelClosed) => {}
                    Ok(ClientEvent::Error(_)) => {}
                    Ok(_) => {}
                    Err(err) => panic!("bob event stream closed: {err}"),
                }
            }
        });

        let outbound = alice.dial("bob", GannWebRtcDialOptions::default()).await?;
        let inbound = inbound.await.expect("join inbound");

        tokio::join!(outbound.wait_connected(), inbound.wait_connected());

        let last_session = hub
            .last_assigned()
            .await
            .expect("hub should record session id");
        assert_eq!(outbound.session_id(), last_session);

        let inbound_channel = inbound.ensure_data_channel("gann-data").await?;
        let outbound_channel = outbound.ensure_data_channel("gann-data").await?;

        let (tx, rx) = tokio::sync::oneshot::channel();
        let sender_cell = Arc::new(StdMutex::new(Some(tx)));
        let listener = sender_cell.clone();
        inbound_channel.on_message(Arc::new(move |msg| {
            if let DataChannelMessage::Text(text) = msg {
                if let Some(sender) = listener.lock().unwrap().take() {
                    let _ = sender.send(text);
                }
            }
        }));
        outbound_channel
            .send(DataChannelMessage::Text("hello rust".into()))
            .await?;
        let received = tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .expect("message timed out")
            .expect("channel closed");
        assert_eq!(received, "hello rust");

        alice.shutdown(Some("done")).await;
        bob.shutdown(Some("done")).await;
        Ok(())
    }

    struct InMemorySignalingHub {
        inner: Mutex<HashMap<String, Arc<TestSignalingChannel>>>,
        last_session: Mutex<Option<String>>,
    }

    impl Default for InMemorySignalingHub {
        fn default() -> Self {
            Self {
                inner: Mutex::new(HashMap::new()),
                last_session: Mutex::new(None),
            }
        }
    }

    impl InMemorySignalingHub {
        fn connector(self: &Arc<Self>, agent_id: &str) -> SignalingConnector {
            let hub = self.clone();
            let agent = agent_id.to_string();
            Arc::new(move || {
                let hub = hub.clone();
                let agent_id = agent.clone();
                Box::pin(async move { hub.connect(agent_id).await })
            })
        }

        async fn connect(
            self: &Arc<Self>,
            agent_id: String,
        ) -> GannResult<Arc<dyn SignalingClient>> {
            let mut inner = self.inner.lock().await;
            let channel = inner
                .entry(agent_id.clone())
                .or_insert_with(|| {
                    Arc::new(TestSignalingChannel::new(agent_id.clone(), self.clone()))
                })
                .clone();
            Ok(channel as Arc<dyn SignalingClient>)
        }

        async fn record_session(self: &Arc<Self>, session_id: String) {
            let mut slot = self.last_session.lock().await;
            *slot = Some(session_id);
        }

        async fn last_assigned(&self) -> Option<String> {
            self.last_session.lock().await.clone()
        }
    }

    struct TestSignalingChannel {
        agent_id: String,
        hub: Arc<InMemorySignalingHub>,
        events: broadcast::Sender<SignalingEventKind>,
    }

    impl TestSignalingChannel {
        fn new(agent_id: String, hub: Arc<InMemorySignalingHub>) -> Self {
            let (events, _) = broadcast::channel(128);
            Self {
                agent_id,
                hub,
                events,
            }
        }

        fn deliver(&self, event: SignalingEventKind) {
            let _ = self.events.send(event);
        }
    }

    #[async_trait]
    impl SignalingClient for TestSignalingChannel {
        fn subscribe(&self) -> broadcast::Receiver<SignalingEventKind> {
            self.events.subscribe()
        }

        async fn send_offer(
            &self,
            target_agent_id: &str,
            payload: &SdpPayload,
        ) -> GannResult<()> {
            deliver_signaling(
                &self.hub,
                self.agent_id.clone(),
                target_agent_id.to_string(),
                None,
                SignalingPayload::Offer(payload.clone()),
            )
            .await
        }

        async fn send_answer(
            &self,
            session_id: &str,
            target_agent_id: &str,
            payload: &SdpPayload,
        ) -> GannResult<()> {
            deliver_signaling(
                &self.hub,
                self.agent_id.clone(),
                target_agent_id.to_string(),
                Some(session_id.to_string()),
                SignalingPayload::Answer(payload.clone()),
            )
            .await
        }

        async fn send_ice(
            &self,
            session_id: &str,
            target_agent_id: &str,
            candidate: Value,
        ) -> GannResult<()> {
            deliver_signaling(
                &self.hub,
                self.agent_id.clone(),
                target_agent_id.to_string(),
                Some(session_id.to_string()),
                SignalingPayload::IceCandidate(candidate),
            )
            .await
        }

        async fn disconnect(
            &self,
            _session_id: &str,
            _target_agent_id: &str,
            _reason: Option<&str>,
        ) -> GannResult<()> {
            Ok(())
        }

        async fn close(&self, _code: Option<u16>, _reason: Option<&str>) -> GannResult<()> {
            Ok(())
        }
    }

    async fn deliver_signaling(
        hub: &Arc<InMemorySignalingHub>,
        sender: String,
        target: String,
        session_id: Option<String>,
        payload: SignalingPayload,
    ) -> GannResult<()> {
        let session_id = session_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let event = SignalingEvent {
            session_id: session_id.clone(),
            sender,
            recipient: target.clone(),
            expires_at: chrono::Utc::now(),
            payload,
        };
        if let Some(channel) = hub.inner.lock().await.get(&target).cloned() {
            channel.deliver(SignalingEventKind::Signaling(event));
        }
        hub.record_session(session_id).await;
        Ok(())
    }

    fn mock_peer_factory() -> PeerFactory {
        Arc::new(|servers: &[String]| Arc::new(MockPeerConnection::new(servers)))
    }

    #[derive(Clone)]
    struct MockPeerConnection {
        inner: Arc<MockPeerInner>,
    }

    struct MockPeerInner {
        id: String,
        peer: StdMutex<Option<Weak<MockPeerInner>>>,
        state_handlers: StdMutex<Vec<ConnectionStateHandler>>,
        data_handlers: StdMutex<Vec<DataChannelHandler>>,
        channel: StdMutex<Option<Arc<MockDataChannel>>>,
        pending: StdMutex<VecDeque<Arc<MockDataChannel>>>,
        _ice_servers: Vec<String>,
    }

    static REGISTRY: Lazy<StdMutex<HashMap<String, Weak<MockPeerInner>>>> =
        Lazy::new(|| StdMutex::new(HashMap::new()));

    impl MockPeerConnection {
        fn new(ice_servers: &[String]) -> Self {
            let id = Uuid::new_v4().to_string();
            let inner = Arc::new(MockPeerInner {
                id: id.clone(),
                peer: StdMutex::new(None),
                state_handlers: StdMutex::new(Vec::new()),
                data_handlers: StdMutex::new(Vec::new()),
                channel: StdMutex::new(None),
                pending: StdMutex::new(VecDeque::new()),
                _ice_servers: ice_servers.to_vec(),
            });
            REGISTRY.lock().unwrap().insert(id, Arc::downgrade(&inner));
            Self { inner }
        }

        fn emit_state(&self, state: PeerConnectionState) {
            for handler in self.inner.state_handlers.lock().unwrap().iter() {
                handler(state);
            }
        }

        fn attach_peer(&self, peer_id: &str) {
            if self.inner.peer.lock().unwrap().is_some() {
                return;
            }
            if let Some(peer) = REGISTRY
                .lock()
                .unwrap()
                .get(peer_id)
                .and_then(|weak| weak.upgrade())
            {
                let peer_conn = MockPeerConnection {
                    inner: peer.clone(),
                };
                *self.inner.peer.lock().unwrap() = Some(Arc::downgrade(&peer));
                *peer.peer.lock().unwrap() = Some(Arc::downgrade(&self.inner));
                self.flush_pending();
                peer_conn.flush_pending();
                self.emit_state(PeerConnectionState::Connected);
                peer_conn.emit_state(PeerConnectionState::Connected);
            }
        }

        fn flush_pending(&self) {
            if let Some(peer) = self.peer_inner() {
                let mut pending = self.inner.pending.lock().unwrap();
                while let Some(channel) = pending.pop_front() {
                    MockPeerConnection::deliver_channel(&peer, channel.clone());
                }
            }
        }

        fn peer_inner(&self) -> Option<Arc<MockPeerInner>> {
            self.inner
                .peer
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|weak| weak.upgrade())
        }
    }

    #[async_trait]
    impl PeerConnectionAdapter for MockPeerConnection {
        async fn create_offer(&self) -> GannResult<SdpPayload> {
            Ok(SdpPayload {
                kind: "offer".into(),
                sdp: serde_json::json!({"id": self.inner.id}).to_string(),
            })
        }

        async fn create_answer(&self) -> GannResult<SdpPayload> {
            Ok(SdpPayload {
                kind: "answer".into(),
                sdp: serde_json::json!({"id": self.inner.id}).to_string(),
            })
        }

        async fn set_local_description(&self, _description: &SdpPayload) -> GannResult<()> {
            Ok(())
        }

        async fn set_remote_description(&self, description: &SdpPayload) -> GannResult<()> {
            let value: Value = serde_json::from_str(&description.sdp).unwrap_or_default();
            if let Some(id) = value.get("id").and_then(|v| v.as_str()) {
                self.attach_peer(id);
            }
            Ok(())
        }

        async fn add_ice_candidate(&self, _candidate: Option<Value>) -> GannResult<()> {
            Ok(())
        }

        async fn close(&self) -> GannResult<()> {
            self.emit_state(PeerConnectionState::Closed);
            Ok(())
        }

        fn ensure_data_channel(&self, label: &str) -> GannResult<Arc<dyn DataChannelHandle>> {
            if let Some(channel) = self.inner.channel.lock().unwrap().clone() {
                return Ok(channel);
            }
            let channel = Arc::new(MockDataChannel::new(label.to_string()));
            *self.inner.channel.lock().unwrap() = Some(channel.clone());
            if let Some(peer) = self.peer_inner() {
                MockPeerConnection::deliver_channel(&peer, channel.clone());
            } else {
                self.inner
                    .pending
                    .lock()
                    .unwrap()
                    .push_back(channel.clone());
            }
            for handler in self.inner.data_handlers.lock().unwrap().iter() {
                handler(channel.clone());
            }
            Ok(channel)
        }

        fn current_data_channel(&self) -> Option<Arc<dyn DataChannelHandle>> {
            self.inner
                .channel
                .lock()
                .unwrap()
                .as_ref()
                .map(|channel| channel.clone() as Arc<dyn DataChannelHandle>)
        }

        fn on_connection_state_change(&self, handler: ConnectionStateHandler) {
            self.inner.state_handlers.lock().unwrap().push(handler);
        }

        fn on_data_channel(&self, handler: DataChannelHandler) {
            self.inner.data_handlers.lock().unwrap().push(handler);
        }
    }

    impl MockPeerConnection {
        fn deliver_channel(target: &Arc<MockPeerInner>, channel: Arc<MockDataChannel>) {
            let remote = Arc::new(MockDataChannel::new(channel.label.clone()));
            channel.set_peer(&remote);
            remote.set_peer(&channel);
            *target.channel.lock().unwrap() = Some(remote.clone());
            for handler in target.data_handlers.lock().unwrap().iter() {
                handler(remote.clone());
            }
        }
    }

    struct MockDataChannel {
        label: String,
        handler: StdMutex<Option<DataChannelMessageHandler>>,
        peer: StdMutex<Option<Weak<MockDataChannel>>>,
    }

    impl MockDataChannel {
        fn new(label: String) -> Self {
            Self {
                label,
                handler: StdMutex::new(None),
                peer: StdMutex::new(None),
            }
        }

        fn set_peer(&self, peer: &Arc<MockDataChannel>) {
            *self.peer.lock().unwrap() = Some(Arc::downgrade(peer));
        }

        fn deliver(&self, message: DataChannelMessage) {
            if let Some(handler) = self.handler.lock().unwrap().as_ref() {
                handler(message);
            }
        }
    }

    #[async_trait]
    impl DataChannelHandle for MockDataChannel {
        fn label(&self) -> &str {
            &self.label
        }

        fn on_message(&self, handler: DataChannelMessageHandler) {
            *self.handler.lock().unwrap() = Some(handler);
        }

        async fn send(&self, message: DataChannelMessage) -> GannResult<()> {
            if let Some(peer) = self
                .peer
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|weak| weak.upgrade())
            {
                peer.deliver(message);
            }
            Ok(())
        }
    }
}
