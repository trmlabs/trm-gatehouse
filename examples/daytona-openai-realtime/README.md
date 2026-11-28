# Daytona + Gatehouse + OpenAI Realtime

Minimal end-to-end example:

- creates a Daytona sandbox from `docker:28.3.3-dind`
- clones and builds the configured Gatehouse repo/ref inside Daytona
- runs Gatehouse with the transparent MITM proxy enabled
- stores `OPENAI_API_KEY` in Gatehouse
- mints a scoped proxy session
- runs a nested agent container with egress locked to Gatehouse ports only
- connects to OpenAI Realtime WebSocket through Gatehouse
- prints actual model output
- verifies direct egress is blocked

## Run

```bash
cp .env.example .env
# fill DAYTONA_API_KEY and OPENAI_API_KEY
npm install
npm start
```

Expected output:

```text
OPENAI_REALTIME_RESULT={"ok":true,"directEgress":"BLOCKED","output":"I'm an AI assistant here to help you with anything you need.","status":"completed"}
```

The agent container receives a dummy `OPENAI_API_KEY`. Gatehouse injects the real key during the WebSocket handshake.

Set `GATEHOUSE_REPO` and `GATEHOUSE_REF` to test a different fork or branch.
