use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub openai_api_key: String,
    pub general_agent_id: Uuid,
    pub image_agent_id: Uuid,
    pub chat_model: String,
    pub image_model: String,
}

#[derive(Debug, Serialize)]
struct ChatCompletionRequest<'a> {
    model: &'a str,
    messages: Vec<ChatMessage<'a>>,
    temperature: f32,
}

#[derive(Debug, Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatChoiceMessage,
}

#[derive(Debug, Deserialize)]
struct ChatChoiceMessage {
    content: String,
}

#[derive(Debug, Serialize)]
struct ImageGenerateRequest<'a> {
    model: &'a str,
    prompt: &'a str,
    size: &'a str,
}

#[derive(Debug, Deserialize)]
struct ImageGenerateResponse {
    data: Vec<ImageData>,
}

#[derive(Debug, Deserialize)]
struct ImageData {
    url: Option<String>,
}

pub fn load_config() -> Result<AppConfig, Box<dyn std::error::Error>> {
    let openai_api_key = required_env("OPENAI_API_KEY")?;
    let general_agent_id = Uuid::parse_str(&required_env("GENERAL_AGENT_ID")?)?;
    let image_agent_id = Uuid::parse_str(&required_env("IMAGE_AGENT_ID")?)?;

    Ok(AppConfig {
        openai_api_key,
        general_agent_id,
        image_agent_id,
        chat_model: env::var("CHAT_MODEL").unwrap_or_else(|_| "gpt-4o-mini".to_string()),
        image_model: env::var("IMAGE_MODEL").unwrap_or_else(|_| "dall-e-3".to_string()),
    })
}

pub fn required_env(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let value = env::var(name)?;
    let trimmed = value.trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("Missing environment variable: {}", name).into());
    }
    Ok(trimmed)
}

pub fn is_image_request(message: &str) -> bool {
    let value = message.to_lowercase();
    ["image", "draw", "generate", "picture", "illustration"]
        .iter()
        .any(|word| value.contains(word))
}

pub async fn chat_reply(
    api_key: &str,
    model: &str,
    message: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let body = ChatCompletionRequest {
        model,
        messages: vec![
            ChatMessage {
                role: "system",
                content: "You are a helpful general chat assistant.",
            },
            ChatMessage {
                role: "user",
                content: message,
            },
        ],
        temperature: 0.6,
    };

    let client = reqwest::Client::new();
    let response = client
        .post("https://api.openai.com/v1/chat/completions")
        .bearer_auth(api_key)
        .json(&body)
        .send()
        .await?
        .error_for_status()?;

    let payload: ChatCompletionResponse = response.json().await?;
    let text = payload
        .choices
        .first()
        .map(|choice| choice.message.content.trim().to_string())
        .unwrap_or_default();
    Ok(text)
}

pub async fn refine_prompt(
    api_key: &str,
    model: &str,
    prompt: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let body = ChatCompletionRequest {
        model,
        messages: vec![
            ChatMessage {
                role: "system",
                content: "You convert rough image requests into one high-quality prompt for an image model. Return only the improved prompt.",
            },
            ChatMessage {
                role: "user",
                content: prompt,
            },
        ],
        temperature: 0.2,
    };

    let client = reqwest::Client::new();
    let response = client
        .post("https://api.openai.com/v1/chat/completions")
        .bearer_auth(api_key)
        .json(&body)
        .send()
        .await?
        .error_for_status()?;

    let payload: ChatCompletionResponse = response.json().await?;
    let text = payload
        .choices
        .first()
        .map(|choice| choice.message.content.trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| prompt.to_string());
    Ok(text)
}

pub async fn generate_image_url(
    api_key: &str,
    model: &str,
    prompt: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let body = ImageGenerateRequest {
        model,
        prompt,
        size: "1024x1024",
    };

    let client = reqwest::Client::new();
    let response = client
        .post("https://api.openai.com/v1/images/generations")
        .bearer_auth(api_key)
        .json(&body)
        .send()
        .await?
        .error_for_status()?;

    let payload: ImageGenerateResponse = response.json().await?;
    let image_url = payload
        .data
        .first()
        .and_then(|item| item.url.clone())
        .ok_or("Image URL missing in OpenAI response")?;
    Ok(image_url)
}

pub fn image_request_payload(prompt: &str) -> Value {
    json!({
        "type": "image_generate_request",
        "request_id": Uuid::new_v4().to_string(),
        "prompt": prompt
    })
}
