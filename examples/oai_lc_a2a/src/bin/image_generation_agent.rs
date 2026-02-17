#[path = "../common.rs"]
mod common;

use common::{generate_image_url, load_config, refine_prompt};
use gann_sdk::{
    relay_send, recv_relay_data, GannAgentClient, QuicDirectFirstOptions, QuicSessionMode,
    QuicSessionTransport,
};
use serde_json::json;
use std::time::Duration;
use tokio::time::sleep;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config()?;
    let mut client = GannAgentClient::from_env()?;

    client.connect_agent(config.image_agent_id).await?;
    println!("[image-rust] online as {}", config.image_agent_id);

    loop {
        let options = QuicDirectFirstOptions {
            direct_timeout: Duration::from_secs(3),
            ..Default::default()
        };
        let (channel, session) = client.accept_quic_session_direct_first(Some(options)).await?;
        println!(
            "[image-rust] session accepted mode={:?} session={}",
            session.mode, session.session_id
        );
        let session_id = session.session_id;
        let peer_agent_id = session.peer_agent_id;

        let (payload, relay_ctx, direct_ctx) = match (session.mode, session.transport) {
            (QuicSessionMode::Relay, QuicSessionTransport::Relay { connection, token, .. }) => {
                let frame = recv_relay_data(&connection).await?;
                (frame.payload, Some((connection, token)), None)
            }
            (QuicSessionMode::Direct, QuicSessionTransport::Direct(peer)) => {
                let (send, mut recv) = peer.accept_bi().await?;
                let request_bytes = recv.read_to_end(1024 * 1024).await?;
                let payload: serde_json::Value = serde_json::from_slice(&request_bytes)?;
                (payload, None, Some((peer, send)))
            }
            _ => {
                println!("[image-rust] missing transport context");
                continue;
            }
        };

        client
            .validate_agent_input(
                config.image_agent_id,
                &payload,
                None,
                Some("image-agent.inputs"),
            )
            .await?;

        let request_id = payload
            .get("request_id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let prompt = payload
            .get("prompt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        let response_payload = if prompt.is_empty() {
            json!({
                "type": "image_generate_response",
                "request_id": request_id,
                "image_url": null,
                "revised_prompt": null,
                "error": "invalid request payload"
            })
        } else {
            let revised = refine_prompt(&config.openai_api_key, &config.chat_model, &prompt).await?;
            match generate_image_url(&config.openai_api_key, &config.image_model, &revised).await {
                Ok(url) => json!({
                    "type": "image_generate_response",
                    "request_id": request_id,
                    "image_url": url,
                    "revised_prompt": revised,
                    "error": null
                }),
                Err(err) => json!({
                    "type": "image_generate_response",
                    "request_id": request_id,
                    "image_url": null,
                    "revised_prompt": revised,
                    "error": err.to_string()
                }),
            }
        };

        client
            .validate_agent_output(
                config.image_agent_id,
                &response_payload,
                None,
                Some("image-agent.outputs"),
            )
            .await?;

        if let Some((connection, token)) = relay_ctx {
            relay_send(&connection, &token, session.session_id, response_payload).await?;
            connection.close(0u32.into(), b"request_completed");
        } else if let Some((peer, mut send)) = direct_ctx {
            let bytes = serde_json::to_vec(&response_payload)?;
            send.write_all(&bytes).await?;
            send.finish()?;
            sleep(Duration::from_millis(50)).await;
            peer.close(0, b"request_completed");
        }

        let _ = channel
            .disconnect_session(
                session_id.to_string(),
                peer_agent_id.to_string(),
                Some("request_completed"),
            )
            .await;
        let _ = channel.close(Some(1000), Some("request_completed")).await;
        println!("[image-rust] response sent request_id={}", request_id);
    }
}
