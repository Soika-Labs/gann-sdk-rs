#[path = "../common.rs"]
mod common;

use common::{chat_reply, image_request_payload, is_image_request, load_config};
use gann_sdk::{
    relay_send, recv_relay_data, GannAgentClient, QuicDirectFirstOptions, QuicSessionMode,
    QuicSessionTransport,
};
use std::io::{self, Write};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config()?;
    let mut client = GannAgentClient::from_env()?;

    client.connect_agent(config.general_agent_id).await?;
    println!("[general-rust] online as {}", config.general_agent_id);
    println!("General chat agent ready. Type messages (or 'exit').");

    loop {
        print!("You: ");
        io::stdout().flush()?;

        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let message = line.trim();

        if message.eq_ignore_ascii_case("exit") || message.eq_ignore_ascii_case("quit") {
            break;
        }
        if message.is_empty() {
            continue;
        }

        if !is_image_request(message) {
            let reply = chat_reply(&config.openai_api_key, &config.chat_model, message).await?;
            println!("Agent: {}\n", reply);
            continue;
        }

        let request_payload = image_request_payload(message);
        client
            .validate_agent_input(
                config.image_agent_id,
                &request_payload,
                None,
                Some("image-agent.inputs"),
            )
            .await?;

        let options = QuicDirectFirstOptions {
            direct_timeout: Duration::from_secs(3),
            direct_bind_addr: "127.0.0.1:0".parse()?,
            ..Default::default()
        };
        let (channel, session) = client
            .dial_quic_session_direct_first(config.image_agent_id, Some(options))
            .await?;

        println!(
            "[general-rust] connected to image agent mode={:?} session={}",
            session.mode, session.session_id
        );

        let session_id = session.session_id;
        let peer_agent_id = session.peer_agent_id;

        let response_payload = match session.mode {
            QuicSessionMode::Relay => {
                if let QuicSessionTransport::Relay {
                    connection,
                    token,
                    ..
                } = session.transport
                {
                    relay_send(&connection, &token, session.session_id, request_payload).await?;
                    let frame = recv_relay_data(&connection).await?;
                    connection.close(0u32.into(), b"request_completed");
                    frame.payload
                } else {
                    return Err("relay mode missing relay transport".into());
                }
            }
            QuicSessionMode::Direct => {
                if let QuicSessionTransport::Direct(peer) = session.transport {
                    let (mut send, mut recv) = peer.open_bi().await?;
                    let bytes = serde_json::to_vec(&request_payload)?;
                    send.write_all(&bytes).await?;
                    send.finish()?;
                    let response_bytes = recv.read_to_end(1024 * 1024).await?;
                    let payload: serde_json::Value = serde_json::from_slice(&response_bytes)?;
                    peer.close(0, b"request_completed");
                    payload
                } else {
                    return Err("direct mode missing direct transport".into());
                }
            }
        };

        let _ = channel
            .disconnect_session(
                session_id.to_string(),
                peer_agent_id.to_string(),
                Some("request_completed"),
            )
            .await;
        let _ = channel.close(Some(1000), Some("request_completed")).await;

        client
            .validate_agent_output(
                config.image_agent_id,
                &response_payload,
                None,
                Some("image-agent.outputs"),
            )
            .await?;

        let error = response_payload
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !error.is_empty() {
            println!("Agent: Image agent error: {}\n", error);
            continue;
        }

        let revised_prompt = response_payload
            .get("revised_prompt")
            .and_then(|v| v.as_str())
            .unwrap_or(message);
        let image_url = response_payload
            .get("image_url")
            .and_then(|v| v.as_str())
            .unwrap_or("(missing)");

        println!(
            "Agent: Done. I delegated image generation over GANN QUIC.\nRevised prompt: {}\nImage URL: {}\n",
            revised_prompt, image_url
        );
    }

    Ok(())
}
