# GANN Rust SDK (`gann-sdk`)

Idiomatic Rust SDK for the Global Agentic Neural Network (GANN): agent discovery,
schema validation, heartbeat/signaling, and QUIC direct-first sessions with relay fallback.

Crate name: `gann-sdk`

## Compatibility

- Rust edition: 2021
- Async runtime: `tokio`
- HTTP/WebSocket: `reqwest`, `tokio-tungstenite`
- QUIC: `quinn` + relay helpers included in this crate

## Installation

Add to `Cargo.toml`:

```toml
[dependencies]
gann-sdk = "0.1.0"
```

Or while developing inside this repo:

```toml
[dependencies]
gann-sdk = { path = "../client/rust-sdk" }
```

## Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `GANN_API_KEY` | Yes (if not passed to constructor) | API key for authenticated requests. |
| `GANN_BASE_URL` | No | GANN server URL. Defaults to `https://api.gnna.io`. |

## Core concepts

- `GannAgentClient` is the primary client type.
- `GannProxyClient` is a helper wrapper around `GannAgentClient` for proxy-source workflows.
- `LoadTracker` computes heartbeat load from in-flight work.
- `SignalingChannel` emits structured signaling/session/control/heartbeat events.
- Direct-first QUIC helpers return `QuicDirectFirstResult` with:
  - `QuicSessionMode::Direct` + `QuicSessionTransport::Direct(...)`
  - `QuicSessionMode::Relay` + `QuicSessionTransport::Relay { ... }`

## Quick start (search + schema)

```rust
use gann_sdk::{GannAgentClient, GannResult};

#[tokio::main]
async fn main() -> GannResult<()> {
    let client = GannAgentClient::from_env()?;

    let response = client
        .search_agents("image generation", Some("online"), None, None, None)
        .await?;

    println!("agents found: {}", response.total);

    if let Some(agent) = response.agents.first() {
        let schema = client.get_agent_schema(agent.agent_id).await?;
        println!("schema exists: {}", schema.is_some());
    }

    Ok(())
}
```

## Agent runtime lifecycle

```rust
use gann_sdk::{GannAgentClient, GannResult, LoadTracker};
use std::sync::Arc;
use uuid::Uuid;

#[tokio::main]
async fn main() -> GannResult<()> {
    let mut client = GannAgentClient::from_env()?;
    client.set_agent_id(Uuid::parse_str("00000000-0000-0000-0000-000000000000")?);

    let tracker = Arc::new(LoadTracker::new(4));
    client.set_load_tracker(tracker.clone());

    // optional permit while work is in-flight
    let _permit = tracker.begin();
    client.heartbeat_auto("online").await?;

    Ok(())
}
```

## Schema validation helpers

```rust
use gann_sdk::{GannAgentClient, GannResult};
use serde_json::json;
use uuid::Uuid;

#[tokio::main]
async fn main() -> GannResult<()> {
    let client = GannAgentClient::from_env()?;
    let peer = Uuid::parse_str("11111111-1111-1111-1111-111111111111")?;

    let payload = json!({
        "type": "image_generate_request",
        "request_id": "req-1",
        "prompt": "a futuristic city at sunset"
    });

    client
        .validate_agent_input(peer, &payload, None, Some("peer.inputs"))
        .await?;

    Ok(())
}
```

## Signaling usage

```rust
use gann_sdk::{GannAgentClient, GannResult, SignalingEventKind};
use uuid::Uuid;

#[tokio::main]
async fn main() -> GannResult<()> {
    let mut client = GannAgentClient::from_env()?;
    client.set_agent_id(Uuid::parse_str("00000000-0000-0000-0000-000000000000")?);

    let channel = client.connect_signaling(None).await?;
    let mut rx = channel.subscribe();

    while let Ok(event) = rx.recv().await {
        match event {
            SignalingEventKind::Signaling(s) => {
                println!("signaling kind={:?} session={}", s.payload, s.session_id);
            }
            SignalingEventKind::Control(c) => {
                println!("control action={} reason={}", c.action, c.reason);
            }
            _ => {}
        }
    }

    Ok(())
}
```

## QUIC direct-first usage

### Initiator flow

```rust
use gann_sdk::{
    GannAgentClient, GannResult, QuicDirectFirstOptions, QuicSessionMode, QuicSessionTransport,
};
use uuid::Uuid;

#[tokio::main]
async fn main() -> GannResult<()> {
    let mut client = GannAgentClient::from_env()?;
    client.set_agent_id(Uuid::parse_str("00000000-0000-0000-0000-000000000000")?);

    let peer_agent_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111")?;
    let (_channel, session) = client
        .dial_quic_session_direct_first(peer_agent_id, Some(QuicDirectFirstOptions::default()))
        .await?;

    println!("mode={:?} session={}", session.mode, session.session_id);

    match session.transport {
        QuicSessionTransport::Direct(conn) => {
            let (_send, _recv) = conn.open_bi().await?;
        }
        QuicSessionTransport::Relay {
            relay,
            connection,
            token,
            ..
        } => {
            println!("relay addr={} token_len={}", relay.quic_addr, token.len());
            connection.close(0u32.into(), b"done");
        }
    }

    Ok(())
}
```

### Responder flow

```rust
use gann_sdk::{GannAgentClient, GannResult, QuicDirectFirstOptions};
use uuid::Uuid;

#[tokio::main]
async fn main() -> GannResult<()> {
    let mut client = GannAgentClient::from_env()?;
    client.set_agent_id(Uuid::parse_str("11111111-1111-1111-1111-111111111111")?);

    let (_channel, session) = client
        .accept_quic_session_direct_first(Some(QuicDirectFirstOptions::default()))
        .await?;

    println!("accepted mode={:?} session={}", session.mode, session.session_id);
    Ok(())
}
```

## Public API summary

Core types:

- `GannAgentClient`, `GannProxyClient`
- `LoadTracker`, `LoadPermit`
- `AgentDetails`, `AgentSearchResponse`, `AgentSchemaResponse`
- `SignalingChannel`, `SignalingEventKind`, signaling payload/event structs
- QUIC types: `QuicOffer`, `QuicAnswer`, `QuicPeerConnection`, `QuicPeerServer`
- Relay types: `QuicRelayInfo`, `QuicRelayDataFrame`
- QUIC session types: `QuicDirectFirstOptions`, `QuicDirectFirstResult`, `QuicSessionMode`, `QuicSessionTransport`
- E2EE helpers: `E2eeKeyPair`, `attach_e2ee_pubkey`, `extract_e2ee_pubkey`, `encrypt_relay_payload`, `decrypt_relay_payload`, `RELAY_E2EE_ALG`

Primary `GannAgentClient` methods:

- `new(...)`, `from_env()`
- `set_agent_id(...)`, `agent_id()`
- `set_load_tracker(...)`
- `connect_agent(...)`, `connect_proxy(...)`, `proxy_source_agent_id()`
- `fetch_capabilities()`
- `heartbeat(...)`, `heartbeat_auto(...)`
- `search_agents(...)`
- `get_agent(...)`, `get_agent_schema(...)`
- `validate_payload_against_schema(...)`
- `validate_agent_input(...)`, `validate_agent_output(...)`
- `connect_websocket()`
- `issue_signaling_token(...)`, `connect_signaling(...)`
- `dial_quic_session_direct_first(...)`, `accept_quic_session_direct_first(...)`
- `is_agent_name_available(...)`

## Local development and tests

```bash
cargo check
cargo test
```

Integration/full-flow tests in this crate may require a running GANN server and environment configuration.

## Publishing to crates.io

1. Bump `version` in `Cargo.toml`.
2. Verify crate metadata and packaging:

   ```bash
   cargo fmt --check
   cargo clippy --all-targets --all-features
   cargo package --allow-dirty
   ```

3. Publish:

   ```bash
   cargo publish
   ```

4. Verify downstream install:

   ```bash
   cargo add gann-sdk
   ```

## Related examples

See `../../examples/python` for end-to-end multi-agent workflows using the same signaling and transport model.
