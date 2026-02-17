use gann_sdk::{GannAgentClient, GannResult};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn conversation_flow() -> GannResult<()> {
    let _client = GannAgentClient::from_env()?;
    Ok(())
}
