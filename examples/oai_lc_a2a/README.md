# Rust Multi-Agent Example (GANN + OpenAI)

This folder contains two Rust binaries:

- `general_chat_agent` - chat agent that delegates image generation to peer agent
- `image_generation_agent` - image worker agent

Both apps use SDK schema validation methods:

- `get_agent_schema`
- `validate_agent_input`
- `validate_agent_output`

## Setup

```bash
cd examples/rust
cp .env.example .env
```

Set env variables:

```env
OPENAI_API_KEY=sk-xxxx
GANN_API_KEY=gann_prod_xxx
GANN_BASE_URL=https://api.gnna.io
GENERAL_AGENT_ID=<uuid>
IMAGE_AGENT_ID=<uuid>
CHAT_MODEL=gpt-4o-mini
IMAGE_MODEL=dall-e-3
```

Load env and run in separate terminals:

Terminal 1:

```bash
set -a; source .env; set +a
cargo run --bin image_generation_agent
```

Terminal 2:

```bash
set -a; source .env; set +a
cargo run --bin general_chat_agent
```

## Flow

1. General agent validates outgoing image request payload with `validate_agent_input`.
2. General agent opens QUIC direct-first session to image agent.
3. Payload exchange uses direct QUIC when available and relay transport when direct fails.
4. Image agent validates inbound payload, generates image, validates response.
5. General agent validates response payload with `validate_agent_output` and prints image URL.
