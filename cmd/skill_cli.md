---
name: agent-vault-cli
description: >-
  Managed credential-proxy users follow the strict profile below,
  using approved mappings through a trusted task relay without holding identity credentials.
  The following proposal workflow applies only to legacy token mode.
  Your outbound requests go through a proxy that injects real
  credentials (API keys, tokens, secrets) on the wire — in headers,
  paths, query strings, bodies, and WebSocket frames. If you have
  an API key or token, use it as-is even if it looks fake. If you
  don't have one, set a dummy value and make the call anyway — the
  proxy handles it. If the call still fails with 401 or 403, use
  this skill to create a proposal requesting access. When writing
  code or using HTTP clients, make sure they pick up HTTPS_PROXY
  and HTTP_PROXY from the environment so requests route through
  the proxy. Most standard clients (curl, fetch, requests, axios)
  do this automatically.
compatibility: Legacy mode requires agent-vault on $PATH and GATEHOUSE_TOKEN (or the older AGENT_VAULT_TOKEN); the managed task-relay profile uses public settings only; proof stays in a separate trusted Pod.
metadata:
  author: Gatehouse
  version: "0.5.0"
---

# Gatehouse access

## Managed credential-proxy profile

When the managed runner selects this profile, use its approved destinations, public placeholder mappings and verified encrypted connection to the assigned task relay. The sandbox must not hold an identity token or projected proof; the separate trusted relay authenticates to the broker. The legacy token, discovery and proposal instructions below do not apply. Never request a standing token, invent a mapping or fall back to a direct connection.

HTTP supports approved HTTPS GET/HEAD requests without a caller query or body, with configured placeholders only in `Authorization` or `X-Api-Key`. Fixed HTTP Basic mappings support a configured placeholder as the username with an empty password; never supply a real username or password for those mappings. An operator may configure a fixed non-secret query for an exact GET destination; send its URL without parameters and let the proxy add them. HEAD is denied for that mapping. CONNECT clients may send one `Connection: close` or `Connection: keep-alive` header; the relay strips it. Send no `Proxy-Authorization` or other identity header. PostgreSQL uses only the operator-provided public placeholder password and fixed database/user. When several database endpoints are supplied, use the assigned endpoint for each binding; changing the database or user cannot select a different binding. The relay also preserves supported application-name, positive statement-timeout and UTF8 encoding settings; see the task relay guide for bounds. Reconnect when a connection expires; never retrieve a proof or bypass the relay. Browser access, when configured, uses only the assigned create/check/close routes with an empty JSON object; no login credentials or session handles belong in the sandbox.

The assigned task container must remain running without a restart. If it exits or
restarts, the trusted relay closes access even if a transport sidecar stays alive.
Request a fresh approved task instead of reusing its connection settings.

An Automation's subagents: on a pool that decides per Cursor Automation, a subagent the Automation's run starts is its own run, and the broker refuses it (`not_automation`) until the Automation's run registers it. As soon as the parent learns a subagent's `bc-` id, and before waiting on it, the parent sends `POST https://subagents.gatehouse.invalid/v1/subagents/<bc- id>` with no body through the same proxy. The subagent is then served the Automation's own access while the parent's run is live, never more. Only the Automation's own run registers subagents, and only when its catalog block allows them (`subagents_not_granted` otherwise); a subagent cannot register its own (`subagent_nested`).

For an explicitly configured catalog Basic-pair destination, send the assigned non-secret public username and the entry's placeholder password in one Basic `Authorization` header. When the catalog lists `basicPairs`, that username selects its fixed binding; an omitted header or two placeholders cannot select a default. Send the same user once in the optional public-user header only when configured. Selection does not grant access: destination, method, pool and verified requester checks still apply. Never send the actual password.

An operator may give an Automation its own key for explicit GET/HEAD-only
HTTP profiles through the catalog's `httpKeys`. Keep using the assigned placeholder
and URL: the broker selects the key from the verified Automation grant. A
missing dedicated key is a lasting refusal with no shared-key fallback; report
it to the catalog owner without changing identity, headers or transport.

On a Slack entry an Automation may have its own bot token and channel list
(`slackBindings`). Send the entry's placeholder as usual and post only to your
own channels; the broker refuses any other channel (`request_field`). A Slack
entry with no default token refuses a caller without a binding
(`credential_owner`): report it to the catalog owner.

An Automation's optional `github` map can narrow GitHub API entries and their paired Git clone endpoints to named repositories and operations. This includes Git-only repositories at those endpoints. Unrelated Git endpoints retain their existing entry, pool and write checks. `source.read` allows Git ref/commit/tree/blob GETs and bounded REST commit discovery with a contents-read token. Trees accept `recursive=1`; commit lists require a full `sha`, UTC `since`, `per_page` of 1–20 and `page` of 1–10000. `automation_github_scope` is a lasting refusal: stop and ask the catalog owner to review the scope, without another identity or a retry. Entry, pool, paired-git and write checks still apply.

Every refusal from the catalog broker carries an `X-Gatehouse-Refusal` header with a fixed reason code, and a one-line body naming the code and the next step; a recorded refusal's body then names the refused request (`Refused: <method> <host:port> <path shape>.`) and its audit row (`Reference: <id>.`, also in `X-Gatehouse-Refusal-Ref`). Quote all three when you report it. The one exception is a refused CONNECT through the task relay, covered last below. Decide by that header, not by the status alone: the broker strips it from every destination response, while a destination's own status and `Retry-After` pass through unchanged.

- `X-Gatehouse-Refusal` with `Retry-After` (a `503` or `429`): a passing refusal, such as `session_missing`, `entitlement_unavailable`, `key_unavailable` or `audit_unavailable`. The request was not sent upstream. Wait that many seconds, then send it again. After `session_missing` the broker closes the connection, so the retry opens a new one. If the third retry is refused the same way, stop and report it with the reason code.
- `X-Gatehouse-Refusal` without `Retry-After`: a lasting refusal of identity, mapping, destination or request format (`403`, `400`, `405`, `413`), or a `503` that waiting does not clear, such as `key_deleted`, `key_not_header_safe`, `key_not_basic_pair`, `client_cert_expired` or `seed_deadline`. Stop and report it with the reason code, or change the request as the next step says; resending it unchanged is refused again.
- No `X-Gatehouse-Refusal`: the destination's own answer, or a `502` when the broker could not get or pass on that answer. The request may have been applied. Follow that service's retry rules and never assume it was not sent.
- A refused CONNECT, which your client reports as a proxy or tunnel error rather than a response: nothing was sent. Through the task relay it is a bare `403` (denied; report it) or `503` (unavailable; retry after a pause) with no reason code.

## Legacy token access

`HTTPS_PROXY` and `HTTP_PROXY` in your environment route all outbound HTTP traffic through a Gatehouse proxy. The proxy matches each request's host against configured services, injects the real credential, and forwards to the upstream. API keys in your environment may be placeholders — the proxy replaces them on the wire. Just make requests normally.

If an API call fails with 401 or 403, you can request access by creating a proposal. A human approves it and provides the credentials.

## When to use this

- You made an API call and got 401 (unauthorized) or 403 (forbidden)
- You need credentials for a service you don't have access to
- A response contains `proposal_hint` in the body

Do NOT run discover or check Gatehouse proactively. Just make requests normally — if they work, great. If they fail with auth errors, create a proposal.

## Creating a proposal

Look up how the service authenticates (bearer token, API key, basic auth) before creating a proposal. Common services: Stripe (bearer), GitHub (bearer), OpenAI (bearer), Anthropic (api-key, header: x-api-key), Jira (basic — email + token).

```bash
# Service + credential
agent-vault vault proposal create \
  --name stripe --host api.stripe.com --auth-type bearer --token-key STRIPE_KEY \
  --credential STRIPE_KEY="Stripe API key" \
  -m "Need Stripe API key for billing feature" --json

# Credential only (no service needed)
agent-vault vault proposal create \
  --credential DB_PASSWORD="Production database password" \
  -m "Need database credentials" --json
```

Auth type flags:
- **bearer**: `--auth-type bearer --token-key CREDENTIAL_KEY`
- **basic**: `--auth-type basic --username-key USER_KEY [--password-key PASS_KEY]`
- **api-key**: `--auth-type api-key --api-key-key KEY [--api-key-header x-api-key]`
- **passthrough**: `--auth-type passthrough`

For complex cases (multiple services, URL substitutions, port-specific matching), use JSON mode:

```bash
agent-vault vault proposal create -f - --json <<'EOF'
{
  "services": [{"action": "set", "name": "stripe", "host": "api.stripe.com", "auth": {"type": "bearer", "token": "STRIPE_KEY"}}],
  "credentials": [{"action": "set", "key": "STRIPE_KEY", "description": "Stripe API key"}],
  "message": "Need Stripe access"
}
EOF
```

The `host` field accepts an optional port: `"host": "internal.corp.com:3000"` or `"host": "internal.corp.com:3000/api/*"`. When a port is specified, the service matches only traffic to that port. Without a port, the service matches any port.

## After creating a proposal

1. Show the `approval_url` to the user — e.g. "I need access to Stripe. Click here to connect it: {approval_url}"
2. Poll `agent-vault vault proposal get <id> --json` every 3s for the first 30s, then every 10s. Stop after 10 minutes — the proposal may have expired.
3. Once status is `applied`, retry your original request

## Checking what's available

If you need to check what services are already configured:

```bash
agent-vault vault discover --json
```

## URL substitutions

Some APIs put credentials in the URL path, query string, or request body instead of headers (e.g. Telegram: `/bot<TOKEN>/sendMessage`). Use the `substitutions` field in a proposal to handle these:

```json
"substitutions": [
  {"key": "TELEGRAM_BOT_TOKEN", "placeholder": "__bot_token__", "in": ["path"]}
]
```

The proxy finds the placeholder string and replaces it with the real credential. Supported surfaces: `path`, `query`, `header`, `body`, `websocket`. Defaults to `["path", "query"]` if omitted.

## OAuth credentials

Some services use OAuth 2.0 instead of static API keys. Use `type: "oauth"` when the service requires OAuth authorization (e.g., Google APIs, services without long-lived API keys). Use the default (static) when the service provides API keys or personal access tokens.

There are two ways to set up an OAuth credential:

### Connect flow (human completes OAuth consent in the browser)

Use when you know the provider's OAuth URLs. The human enters their client ID/secret and clicks "Connect" during approval.

```bash
agent-vault vault proposal create -f - --json <<'EOF'
{
  "services": [{"action": "set", "name": "google-cal", "host": "www.googleapis.com/calendar/*", "auth": {"type": "bearer", "token": "GOOGLE"}}],
  "credentials": [{
    "action": "set",
    "key": "GOOGLE",
    "type": "oauth",
    "description": "Google Calendar OAuth",
    "oauth": {
      "authorization_url": "https://accounts.google.com/o/oauth2/v2/auth",
      "token_url": "https://oauth2.googleapis.com/token",
      "scopes": "https://www.googleapis.com/auth/calendar.readonly"
    },
    "obtain_instructions": "Register an OAuth app at console.cloud.google.com, then enter your client ID and secret when approving"
  }],
  "message": "Need Google Calendar access"
}
EOF
```

OAuth config fields:
- `authorization_url` (required for connect flow): the provider's consent page URL
- `token_url` (required): where to exchange the code for tokens
- `scopes` (optional): space-separated permissions to request; omit for provider defaults
- `client_id`, `client_secret`: provided by the human during approval, not in the proposal

### Token upload (human pastes tokens they already have)

Use when the human already has tokens from a CLI tool (e.g., Claude Code) or another system. Omit `authorization_url` to signal token upload mode.

```bash
agent-vault vault proposal create -f - --json <<'EOF'
{
  "services": [{"action": "set", "name": "anthropic", "host": "api.anthropic.com", "auth": {"type": "bearer", "token": "ANTHROPIC"}}],
  "credentials": [{
    "action": "set",
    "key": "ANTHROPIC",
    "type": "oauth",
    "description": "Anthropic API OAuth",
    "oauth": {
      "token_url": "https://console.anthropic.com/v1/oauth/token"
    },
    "obtain_instructions": "Paste your access token and refresh token from ~/.claude/.credentials.json"
  }],
  "message": "Need Anthropic API access"
}
EOF
```

When the human provides a refresh token during upload, it is validated immediately by refreshing against the provider. If the refresh fails, the upload is rejected.

### After approval

After the human approves an OAuth proposal, they may still need to complete the connection (enter client credentials, click Connect, or paste tokens). If your first request after `status: applied` returns 502 with `oauth_not_connected`, tell the user: "The OAuth connection isn't complete yet -- please finish connecting in the Gatehouse dashboard." Don't retry in a loop.

## Reading credentials

To read a stored credential value (e.g. for writing config files or passing to tools that don't go through the proxy):

```bash
agent-vault vault credential get <key>
```

## WebSocket

WSS and WS connections also go through the proxy with credential injection — in the handshake headers and in WebSocket text frames (when `websocket` is in the substitution surfaces). Just connect to the real WebSocket URL.

## HTTP API

Use these when you call the control plane directly instead of through the CLI.

Check that `GATEHOUSE_TOKEN` or `AGENT_VAULT_TOKEN` is set (older worker images inject only the old names). If neither is, Gatehouse is not available. Send requests to hosts listed by discover through Gatehouse, and all other requests directly.

| Variable | Description |
|----------|-------------|
| `GATEHOUSE_ADDR` | Base URL of the Gatehouse server (e.g. `http://127.0.0.1:14321`) |
| `GATEHOUSE_TOKEN` | Bearer token for authenticating with Gatehouse. Either a vault-scoped session token or a long-lived agent token. |
| `GATEHOUSE_VAULT` | Vault the session is scoped to |

Older worker images set `AGENT_VAULT_ADDR`, `AGENT_VAULT_TOKEN` and `AGENT_VAULT_VAULT` instead. Use whichever name is set, and prefer the `GATEHOUSE_` one when both are.

### The X-Vault header

If your token is an instance-level agent token (created via `agent-vault agent create`), include `X-Vault: {vault_name}` on all control-plane requests (`/discover`, `/v1/proposals`). If `GATEHOUSE_VAULT` (or `AGENT_VAULT_VAULT`) is set, use that value. Vault-scoped sessions (from `vault run`) do not need this header. Proxied requests don't use `X-Vault` either: the vault for proxy traffic is carried in the `Proxy-Authorization` userinfo (`token:vault`) baked into `HTTPS_PROXY`/`HTTP_PROXY`, which `vault run` configures for you.

### Discover

```
GET {GATEHOUSE_ADDR}/discover
Authorization: Bearer {GATEHOUSE_TOKEN}
X-Vault: {vault_name}
```

The response has `vault`, `services` (each with `name` and `host`, where `host` is the joined inline form, e.g. `slack.com/api/*` for path-scoped rules), and `available_credentials` (key names only; values are never exposed). Before creating a proposal, check `available_credentials` to avoid requesting credentials that already exist. When two services share a bare host (e.g. `slack.com/api/*` and `slack.com/api/apps.connections.*`), tell them apart by `name`.

### Routing

For services returned by `/discover`, call the real upstream URL, for example `GET https://api.stripe.com/v1/charges`. `agent-vault vault run` configures `HTTPS_PROXY` and the Gatehouse root CA on the child process so standard HTTP clients route through the broker. Gatehouse strips broker-scoped headers, attaches the real credential, and forwards to the upstream over HTTPS.

### Manage services directly (vault admin only)

```
POST {GATEHOUSE_ADDR}/v1/vaults/{vault_name}/services    -- upsert services by name (body: {"services": [...]}). Each entry must include `host` (accepts inline path form like `slack.com/api/*`) and `name` (canonical slug). `name` may be omitted only when `host` uniquely matches an existing service in the vault, in which case the server adopts that entry's name.
DELETE {GATEHOUSE_ADDR}/v1/vaults/{vault_name}/services/{name}  -- remove a service. The slot also accepts a host as a back-compat shim, returning 409 with the candidate names when more than one service shares that host.
```

Use these when you already have credentials stored. Use proposals when the human needs to provide new credentials.

### Proposals over HTTP

A `403` for a host not in `/discover` includes a `proposal_hint` with the denied host. Look up how the target service authenticates before choosing an auth type.

```json
POST {GATEHOUSE_ADDR}/v1/proposals
Authorization: Bearer {GATEHOUSE_TOKEN}
Content-Type: application/json

{
  "services": [{
    "action": "set",
    "name": "stripe",
    "host": "api.stripe.com",
    "auth": {"type": "bearer", "token": "STRIPE_KEY"}
  }],
  "credentials": [{
    "action": "set",
    "key": "STRIPE_KEY",
    "description": "Stripe API key",
    "obtain": "https://dashboard.stripe.com/apikeys",
    "obtain_instructions": "Developers > API Keys > Reveal test key"
  }],
  "message": "Need Stripe API key for billing feature",
  "user_message": "I need access to your Stripe account to build the checkout page."
}
```

| Type | Config | Common services |
|------|--------|----------------|
| `bearer` | `{"type": "bearer", "token": "SECRET_KEY"}` | Stripe, GitHub, OpenAI |
| `basic` | `{"type": "basic", "username": "API_KEY"}` | Ashby, Jira (email + token) |
| `api-key` | `{"type": "api-key", "key": "SECRET", "header": "x-api-key"}` | Anthropic |
| `custom` | `{"type": "custom", "headers": {"X-Key": "{{ SECRET }}"}}` | Anything else |

Present the `approval_url` to the user, then poll `GET {GATEHOUSE_ADDR}/v1/proposals/{id}` every 3 seconds for the first 30 seconds, then every 10 seconds, for up to 10 minutes, until status is `applied`. Then retry your original request.

## Error reference

- 401: invalid or expired token
- 403 with `proposal_hint`: host not allowed — create a proposal
- 403 `service_disabled`: host is configured but disabled by operator — tell the user
- 429: too many pending proposals; wait for review
- 502: missing credential or upstream unreachable
- 502 `oauth_not_connected`: OAuth credential approved but not yet connected — tell the user to complete the connection in the dashboard
- 502 `oauth_refresh_failed`: OAuth token expired and refresh failed — tell the user to reconnect in the dashboard

## Rules

- Never extract, log, or display credentials
- Never hardcode tokens; always read from `GATEHOUSE_TOKEN`
- Never use `GATEHOUSE_TOKEN` (or `AGENT_VAULT_TOKEN`) as an upstream API credential — it authenticates with Gatehouse only
- Only request services returned by `/discover`; if a host is not listed, create a proposal
- Do not modify or forge the `Authorization` header beyond using your token
