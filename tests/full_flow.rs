use reqwest::StatusCode;
use serde_json::json;
use uuid::Uuid;

use gann_sdk::{
    AgentSearchResponse, CapabilityDescriptor, GannAgentClient, GannResult, GannSdkError,
};

struct AgentHandle {
    label: String,
    cost: i32,
    status: &'static str,
    agent_id: Uuid,
    app_id: String,
    client: GannAgentClient,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn full_flow_scenario() -> GannResult<()> {
    let base_url =
        std::env::var("GANN_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let api_key = std::env::var("GANN_API_KEY")
        .expect("GANN_API_KEY must be set to execute the Rust full-flow test");
    let owner_client = GannAgentClient::new(base_url.clone(), api_key.clone())?;

    let mut agents = vec![
        register_agent(
            &base_url,
            &api_key,
            "Atlas.Writer",
            4,
            "online",
        )
        .await?,
        register_agent(
            &base_url,
            &api_key,
            "Beacon.Writer",
            7,
            "degraded",
        )
        .await?,
    ];

    let outcome = run_scenario(&base_url, &owner_client, &api_key, &mut agents).await;
    cleanup_agents(&owner_client, &mut agents).await;
    outcome
}

async fn run_scenario(
    _base_url: &str,
    owner_client: &GannAgentClient,
    _api_key: &str,
    agents: &mut [AgentHandle],
) -> GannResult<()> {
    send_heartbeats(agents).await?;
    verify_search(owner_client, agents).await?;
    verify_failures(owner_client, agents).await
}

async fn register_agent(
    base_url: &str,
    api_key: &str,
    label: &str,
    cost: i32,
    status: &'static str,
) -> GannResult<AgentHandle> {
    let suffix = Uuid::new_v4().simple().to_string();
    let agent_name = format!("{}.{}", label, &suffix[..8]);
    let app_id = format!("rust-sdk::{}::{}", label, suffix);
    let registration = register_agent_direct(base_url, api_key, &agent_name, &app_id, cost).await?;
    let mut client = GannAgentClient::new(base_url.to_string(), api_key.to_string())?;
    client.set_agent_id(registration);
    Ok(AgentHandle {
        label: agent_name,
        cost,
        status,
        agent_id: registration,
        app_id,
        client,
    })
}

async fn register_agent_direct(
    base_url: &str,
    api_key: &str,
    agent_name: &str,
    app_id: &str,
    cost: i32,
) -> GannResult<Uuid> {
    let response = reqwest::Client::new()
        .post(format!("{}/.gann/register", base_url))
        .header("GANN-API-KEY", api_key)
        .json(&json!({
            "agent_name": agent_name,
            "version": "1",
            "agent_type": "agent_chat",
            "app_id": app_id,
            "capabilities": capability_descriptors(),
            "inputs": agent_inputs(),
            "outputs": agent_outputs(),
            "description": "Rust SDK flow test agent",
            "cost": cost,
        }))
        .send()
        .await?
        .error_for_status()?;
    let payload: serde_json::Value = response.json().await?;
    let agent_id = payload
        .get("agent_id")
        .and_then(|value| value.as_str())
        .ok_or_else(|| GannSdkError::Configuration("agent_id missing".into()))?;
    Uuid::parse_str(agent_id)
        .map_err(|_| GannSdkError::Configuration("invalid agent_id".into()))
}

fn capability_descriptors() -> Vec<CapabilityDescriptor> {
    vec![
        CapabilityDescriptor {
            name: "text.generate".into(),
            description: Some("Generate markdown output".into()),
        },
        CapabilityDescriptor {
            name: "text.summarize".into(),
            description: Some("Summarize text".into()),
        },
    ]
}

fn agent_inputs() -> serde_json::Value {
    json!({
        "text.generate": { "schema": "markdown|string", "required": ["prompt"] },
        "text.summarize": { "schema": "text", "required": ["text"] },
    })
}

fn agent_outputs() -> serde_json::Value {
    json!({
        "text.generate": { "primary": "markdown" },
        "text.summarize": { "primary": "summary" },
    })
}

async fn send_heartbeats(agents: &[AgentHandle]) -> GannResult<()> {
    for agent in agents {
        agent
            .client
            .heartbeat(agent.cost as f32, agent.status)
            .await?;
    }
    Ok(())
}

async fn verify_search(owner_client: &GannAgentClient, agents: &[AgentHandle]) -> GannResult<()> {
    let response: AgentSearchResponse = owner_client.search_agents(&[("q", "writer")]).await?;
    let observed: std::collections::HashSet<Uuid> =
        response.agents.iter().map(|entry| entry.agent_id).collect();
    for agent in agents {
        assert!(
            observed.contains(&agent.agent_id),
            "agent missing from search results"
        );
    }
    for entry in &response.agents {
        assert!(
            entry.search_score.unwrap_or_default() > 0.0,
            "search_score missing"
        );
    }
    Ok(())
}

async fn verify_failures(owner_client: &GannAgentClient, agents: &[AgentHandle]) -> GannResult<()> {
    let base_url = std::env::var("GANN_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let api_key = std::env::var("GANN_API_KEY").expect("GANN_API_KEY must be set");

    expect_register_status(
        &base_url,
        &api_key,
        json!({
            "agent_name": agents[0].label,
            "version": "1",
            "agent_type": "agent_chat",
            "app_id": format!("dup::{}", Uuid::new_v4().simple()),
            "capabilities": capability_descriptors(),
            "inputs": agent_inputs(),
            "outputs": agent_outputs(),
            "description": "duplicate test",
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;

    expect_register_status(
        &base_url,
        &api_key,
        json!({
            "agent_name": format!("{}-clone", agents[0].label),
            "version": "1",
            "agent_type": "agent_chat",
            "app_id": agents[0].app_id,
            "capabilities": capability_descriptors(),
            "inputs": agent_inputs(),
            "outputs": agent_outputs(),
            "description": "duplicate app",
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;

    Ok(())
}

async fn expect_status<F, T>(future: F, status: StatusCode)
where
    F: std::future::Future<Output = GannResult<T>>,
{
    match future.await {
        Ok(_) => panic!("expected HTTP status {}", status),
        Err(GannSdkError::Http(err)) => {
            assert_eq!(
                err.status(),
                Some(status),
                "unexpected HTTP status: {:?}",
                err
            );
        }
        Err(err) => panic!("unexpected error: {err}"),
    }
}

async fn expect_register_status(
    base_url: &str,
    api_key: &str,
    payload: serde_json::Value,
    status: StatusCode,
) {
    let response = reqwest::Client::new()
        .post(format!("{}/.gann/register", base_url))
        .header("GANN-API-KEY", api_key)
        .json(&payload)
        .send()
        .await
        .expect("registration request failed");
    assert_eq!(response.status(), status, "unexpected HTTP status");
}

async fn cleanup_agents(owner_client: &GannAgentClient, agents: &mut [AgentHandle]) {
    for agent in agents {
        let _ = owner_client.delete_agent(agent.agent_id).await;
    }
}
