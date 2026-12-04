# HTTP header adapter

The header adapter lets a worker call an approved vendor or internal API without ever holding its key. The worker sends its request through the broker with a placeholder, or with no key at all. The broker checks that the destination, path and method are in an operator catalog and that the worker's pool is granted it. It then adds the key from Vault and records the call in the signed audit trail. Anything not in the catalog is refused.

## What the worker does

Point the worker's HTTPS proxy at its local relay, trust the broker's CA, and either omit the key header or set it to the catalog placeholder:

```
Authorization: Bearer __vault_LLM_KEY__
```

SDKs that insist on a key get the placeholder as their key value. For a Basic-pair entry with `basicPairs`, send the listed non-secret public user and the placeholder password in one Basic `Authorization` header; omitting the header cannot select a binding. The worker never sees the secret key, so it cannot reach a transcript, a log or a commit.

## Catalog

Set `GATEHOUSE_HTTP_CATALOG_FILE` to a JSON file. One entry per binding:

```json
{"entries": [{
  "name": "litellm",
  "host": "litellm.example.internal",
  "pathPrefixes": ["/v1/chat/completions", "/v1/models"],
  "methods": ["GET", "POST"],
  "header": "Authorization",
  "scheme": "Bearer",
  "placeholder": "__vault_LLM_KEY__",
  "key": {"mount": "gatehouse", "path": "vendors/litellm", "field": "key"},
  "pools": ["<pool agent ID>"],
  "forwardHeaders": ["OpenAI-Beta"],
  "transcript": true
}]}
```

| Field | Rule |
| --- | --- |
| `host`, `port` | One exact DNS name; no wildcards or IP addresses. Port defaults to 443. A tunnel to any other host is refused before it opens. |
| `pathPrefixes` | Matched on whole path segments: `/v1/chat` allows `/v1/chat/completions`, not `/v1/chatx`. The longest matching prefix wins. Two header entries may list the same host, port and prefix only for different pools, such as two Slack bots on `/api/chat.postMessage`: each pool resolves exactly one entry per route, and a pool granted neither is refused as for any ungranted entry. Two entries listing it for one pool both fail to load. To give many Automations on one pool their own Slack bots, keep one Slack entry and give each Automation a `slackBindings` binding with its own token and channels ([broker catalog](broker-catalog.md#an-automations-own-slack-bot)) instead of a second entry. A path with `;`, a segment starting with `..`, or `.` is refused before matching. |
| `methods` | Any of GET, HEAD, POST, PUT, PATCH, DELETE. |
| `header`, `scheme`, `placeholder` | Where the key goes. A worker may send exactly the placeholder there, or nothing. A worker's own value is refused. |
| `basicUser` | The key is an HTTP Basic user name with an empty password, as axios `auth.username` and `curl -u key:` send it. The header is `Authorization` and `scheme` is unset. The worker sends its placeholder encoded the same way (set the client's key to the placeholder), or nothing. |
| `basicPair` | The key is stored as `user:password` and sent as HTTP Basic credentials. The header is `Authorization` and `scheme` is unset; it excludes `basicUser`. With a single `key`, the worker may omit the header, send the placeholder as both halves, or send the stored non-secret user and placeholder password. With `basicPairs`, it must send a listed user and placeholder password. A stored key without both halves, or whose user disagrees with the selected binding, is refused as `key_not_basic_pair` (503 without `Retry-After`); fix the value in Vault. Responses echoing the pair or password are cut off. The user half is not screened and a worker may hold it, so it must be non-secret. |
| `basicPairs` | Replaces `key` on a `basicPair` header entry: a non-empty list of `{"name":"project-alpha","user":"pk-project-alpha","key":{"mount":"gatehouse","path":"vendors/langfuse-alpha","field":"pair"}}`. Names are unique short identifiers; users are unique, non-empty printable ASCII without spaces, colons or placeholder markers. Each key follows the same Vault reference rules as `key`; full references must be distinct. Missing, unknown, malformed, repeated or conflicting selectors refuse before any credential read. Route, method, pool and verified requester checks still apply; a public user grants no access. Other credential kinds cannot use this field. Deploy a supporting broker first: an older broker rejects the whole file-backed catalog during strict parsing. |
| `pairUserHeader` | For a `basicPair` client that also sends the user name in a header of its own, such as Langfuse's `X-Langfuse-Public-Key`. The value there must be the stored user name exactly: another value is refused (`credential_header`), and the placeholder there as `placeholder_misplaced`. The broker forwards it to the vendor. Without this field the header is dropped like any unlisted one. It may not be a reserved header or one the broker forwards anyway: Accept, Accept-Language, Content-Type, User-Agent, or one listed in `forwardHeaders`. |
| `key` | A KV version 2 secret on a KV mount (`gatehouse` in these examples), at a path under `vendors/` (lower-case segments, at most 127 characters). `GATEHOUSE_CATALOG_KEY_PREFIX` (`validate --key-prefix`) names another prefix, such as `agents/keys`. `GATEHOUSE_CATALOG_POOL_KEYS` (`validate --pool-keys`) also allows exact documents outside the prefix, each `mount:path#field`, such as one pool's existing key. Writing a new version rotates the key. |
| `public` | `true` for a host that takes no credential: the entry lists `host`, `pathPrefixes`, `methods` (GET and HEAD only) and `pools`, and takes no `header`, `placeholder`, `key`, certificate or `forwardHeaders`. Every request is still matched and audited like any other entry, and `screenResponses` still applies. Deploy a supporting broker first: an older broker rejects the whole file-backed catalog during strict parsing. |
| `clientCertificate` | A client certificate the broker presents to the host in the TLS handshake, for a service that accepts only client certificates (mutual TLS): `{"mount": "gatehouse", "path": "vendors/<name>"}`, under the same prefix as `key`, a KV version 2 secret whose `cert` field holds the PEM certificate and whose `key` field holds its PEM private key. An entry with one may leave out `header`, `scheme`, `placeholder` and `key`, and the worker then sends no credential. See [Client certificates](#client-certificates-mutual-tls). |
| `clientCredentials` | The key is an access token the broker mints from an OAuth client in Vault, in place of `key`, for an API that takes only short-lived tokens. The header is `Authorization` and `scheme` is `Bearer`. See [Minted tokens](#minted-tokens-oauth-client-credentials). |
| `cursorKeyExchange` | The key is a Cursor API key the broker trades for Cursor's short-lived access token, and the broker answers the worker's own key exchange. The header is `Authorization`, `scheme` is `Bearer`, and the entry needs `key`, method `POST` and a path prefix covering `/auth/exchange_user_api_key`. See [Cursor key exchange](#cursor-key-exchange). |
| `pools` | Broker agent IDs of the worker pools granted this entry. |
| `expires` | Optional RFC 3339 time, such as `2026-12-31T00:00:00Z`, from which the broker stops serving the entry. It is checked on every request, so an entry expires without a reload, and a request at or after it is refused (403, `expired` in the audit trail and in the refusal code), whatever its method; a pool that was never granted the entry is refused as for any ungranted entry. A response already streaming is not cut off. Remove an expired entry before adding one for the same name or route. An entry without it never expires. A value that is not an RFC 3339 time fails the load of the whole catalog, or drops just that entry from a tolerant load, which fails closed. Header entries only. Deploy a broker that reads `expires` to every replica first: an older broker rejects a catalog that carries it. |
| `forwardHeaders` | Extra caller headers the vendor needs. Only Accept, Accept-Language, Content-Type and User-Agent pass otherwise; routing headers such as `X-Forwarded-Host` or `X-HTTP-Method-Override` can never be listed. |
| `http2` | The worker may speak HTTP/2 to this host, which gRPC needs. See [HTTP/2 and gRPC](#http2-and-grpc). Every entry on one host and port must agree; the broker leaves out every entry on a host where they disagree. |
| `maxRequestBytes`, `maxResponseBytes` | Default 1 MiB and 32 MiB. |
| `screenResponses` | Opts the entry's 200 responses in to the prompt-injection screen (`GATEHOUSE_INJECTION_SCREEN=flag`); a hit writes an `injection_flagged` audit row whose `route` is `entry:` plus the entry name. Flag only, header entries only, not with `http2`, off by default. A `text/event-stream` response is screened as its events finish, in batches of about 16 KiB; a stream's finished events are screened within about five seconds even while it keeps sending, and an unfinished event after five seconds with no new bytes, so an open stream stays screened for its whole life. A stream that keeps sending bytes without finishing an event holds up to 256 KiB of the shared `GATEHOUSE_INJECTION_MAX_BYTES` budget for as long as it keeps sending, until the event finishes or the stream closes; while that budget is full, other responses go unscreened and are counted as dropped. Past 256 KiB the event is screened in 256 KiB pieces and counted. The `data:` lines of each event are joined as a client reads them before matching, but only text inside one event and one batch is matched, so a phrase split across events, across a five second pause or across a 256 KiB piece is not, and one response writes one row per distinct match, up to 32 a minute. Slack message reads are screened without it. |
| `requestFields` | Request parameters limited to listed values, as `[{"name": "channel", "values": ["C0123456789"]}]`. Each listed parameter must appear exactly once in the whole request (query string, JSON object body or form body) as a string equal to a listed value. A request with the parameter missing, repeated, in both the query and the body, a duplicate JSON key, a body that is not a JSON object or form, or two `Content-Type` headers is refused (403, `request_field` in the audit trail). So is any query, form or top-level JSON key holding whitespace, a control byte or a bracket, since a vendor's parser may read ` channel`, `channel%00` or `channel[]` as `channel`. An entry for `slack.com` (or a subdomain) must limit `channel` to channel IDs (`C...`) and list only the paths `/api/chat.postMessage`, `/api/chat.update`, `/api/chat.delete`, `/api/reactions.add`, `/api/reactions.remove`, `/api/conversations.history` and `/api/conversations.replies`, each of which names its one conversation in `channel`, and four methods without a channel: `/api/auth.test`, which takes no parameters and returns only the token's own bot identity, and the reads `/api/files.info` (`file`, `count`, `cursor`, `limit`, `page`), `/api/users.info` (`user`, `include_locale`) and `/api/users.lookupByEmail` (`email`). Those three are not held to the listed channels: Slack names a file or a person by ID alone, so the broker cannot tell which conversation it came from, and they read any file or person the bot token can see, direct messages and private channels included. An entry lists them only with `slackUnscopedReads` set, and fails at load otherwise. On a Slack entry each listed parameter limits the methods that take it: `channel` every method but those four, and a `user` limit `users.info` only, while posts and `auth.test` pass without it. A parameter that none of the entry's listed methods takes fails at load. A `files.info` answer is screened like a channel read; an ID not starting with `C` is refused at load, which keeps out direct message (`D`), group (`G`) and person (`U`, `W`) IDs. A Slack request may use only the parameters Slack documents for its method, spelled exactly, and never `token` (the key goes in the header); any other key, such as the `team_id` a client set up with a team ID adds, or a path that is not exactly a listed method, is refused. List the verbs your client sends: Python's `slack_sdk` `WebClient` sends every method, reads included, as a POST with a form body, while its `AsyncWebClient` and a raw HTTP caller may send a read as a GET with a query string. The checks are the same either way. Slack does not promise a conversation's type from its prefix, so list only channels you have checked. A Slack entry without both rules fails at load, unless it has no `key`: then each Automation's `slackBindings` supplies the token and the channel values for that Automation's requests, and a caller without a binding is refused. For a bound Automation the binding's channels replace the entry's, on a keyed entry too. Other Slack methods, `conversations.join` and every other method without a channel included, are not listable; some name a person or another conversation in a different parameter, which the `channel` rule would not see. Each audit row for a listed Slack method names it as the `operation`, such as `slack.conversations_history` or `slack.reactions_add`, so a channel read, a post and a reaction can be told apart. |
| `slackUnscopedReads` | Lets a Slack entry list `/api/files.info`, `/api/users.info` and `/api/users.lookupByEmail`, which read a file or person outside the entry's listed channels (see `requestFields`). Off by default, so adding one of those paths to a channel-limited entry fails at load until the entry opts in. Set it only when the bot needs those reads, and only on a Slack entry that lists at least one of them. |
| `slackSocketMode` | Serves the entry's Slack app events to listed pools over Socket Mode, so neither the app-level token nor the bot token enters the worker: `{"placeholder": "__vault_SLACK_APP_TOKEN__", "key": {"mount": "gatehouse", "path": "vendors/<app>", "field": "app-token"}, "pools": ["<pool>"]}`. A Slack Web API entry with `Authorization` `Bearer`, its own bot `key` and a `channel` rule only; `key` is the app-level token and must differ from the bot key, `placeholder` from the entry's, and `pools` must be some of the entry's own. No Automation's `slackBindings` may name the entry, since its events follow the entry's own channels. At most one entry may grant it to a pool, at most one entry may name a given app token `key` (Slack sends each event to only one of an app's sockets), and no entry may name `wss.slack.com`. A catalog reload drops an entry that breaks one of these rules, both entries of a conflicting pair, and keeps the rest. See [Slack Socket Mode](#slack-socket-mode). |
| `requestHeaders` | Request headers limited to listed values, as `[{"name": "X-Backend-Id", "values": ["<backend ID>"]}]`. Each listed header must be one the entry forwards (`forwardHeaders`, `Accept`, `Accept-Language`, `Content-Type` or `User-Agent`, or `Grpc-Timeout` on an `http2` entry) and not its credential header, and must appear exactly once on every request with a value equal to a listed one; a request with it missing, repeated or holding any other value, a comma-joined pair included, is refused (403, `request_header` in the audit trail). Names are matched without case. An entry for `mcp.groundcover.com` should pin `X-Backend-Id` (see [groundcover](#groundcover)). |

### Slack Socket Mode

A bot that takes its events over Slack Socket Mode calls `apps.connections.open` with its app-level token, then opens the WebSocket URL Slack returns. With `slackSocketMode` on its Slack entry, the worker sends the socket placeholder in place of the app token. The broker answers `apps.connections.open` itself with `wss://wss.slack.com/link/?gatehouse=1` and calls Slack only when the worker opens that socket: then it calls `apps.connections.open` with the app token from Vault, checks that Slack's URL is `wss://` on a `slack.com` host and port 443, and opens the socket there. Of the worker's handshake only its nonce is passed on, and only Slack's answer to it comes back, with no extensions or subprotocol. Each socket is pinned to the host Slack named for it, and each reconnect runs a fresh `apps.connections.open`, so replicas share no state and Slack's one-time ticket never leaves the broker. The worker's own path query is never forwarded.

The broker reads every message Slack sends. `hello` and `disconnect` pass. An `events_api`, `slash_commands` or `interactive` envelope passes only when it names at least one channel where Slack puts one (`event.channel`, `event.channel_id`, `event.item.channel`, a command's `channel_id`, an interaction's `channel.id` and `container.channel_id`) and every channel it names is listed in `requestFields`; the listed channels are read from the current catalog for each message. Any other envelope, including direct messages, App Home and view submissions, is acknowledged by the broker so Slack does not resend it, never reaches the worker, and writes a `denied` row with outcome `socket_channel` (folded like other lasting refusals). Envelopes that pass go to the prompt-injection screen as route `slack.socket_mode` when it is on.

The worker may send only acknowledgements, `{"envelope_id": "...", "payload": {...}}`, each for an envelope it was given and only once, with a non-empty `payload` only where Slack marked the envelope `accepts_response_payload`, plus pings, pongs and a close. Anything else, a binary or compressed frame, an unmasked frame or a message over `maxRequestBytes` ends the socket with outcome `socket_refused` or `request_too_large`. A message from Slack over `maxResponseBytes` (at most 16 MiB), one that echoes the app token, or a catalog that no longer grants the pool Socket Mode also ends it. A socket also ends after an hour, after ten minutes with no frame from a side, and at the worker's deadline; the SDK reconnects through a fresh identity check. The per-pod rate limit counts `apps.connections.open` and each socket opened, not the events Slack sends. Each broker pod holds at most ten sockets per entry, Slack's per-app connection limit; another is refused with `socket_limit` (429). When Slack rate limits `apps.connections.open`, the worker is refused with `socket_rate_limited` and `Retry-After` 60, so it backs off as Slack asks. When Slack refuses the stored app token as invalid, revoked or not an app-level token, the worker is refused with `socket_key_rejected` and no `Retry-After`, since only an operator can fix it. A reply payload holding a decoy credential ends the socket with a `decoy_credential` row, as a request body would. The audit trail has an `http_request` row with operation `slack.apps_connections_open` or `slack.socket_mode`, and the socket's `http_response` row with status 101 is written when it ends.

The worker must reach `wss.slack.com` through the broker, as it does `slack.com`. The broker's own egress must allow Slack's socket hosts, such as `wss-primary.slack.com`.

### Langfuse

Langfuse issues a public and a secret key per project, and its Python and JavaScript SDKs send the public key twice: in `Authorization` and in `X-Langfuse-Public-Key`. The Python SDK also writes it into every trace it exports, so a placeholder in its place would be refused as `placeholder_misplaced`. Give the client the real public key, which Langfuse treats as non-secret, and the placeholder as its secret key:

```
LANGFUSE_HOST=https://us.cloud.langfuse.com
LANGFUSE_PUBLIC_KEY=pk-lf-...
LANGFUSE_SECRET_KEY=__vault_LANGFUSE_SECRET_KEY__
```

Store `pk-lf-...:sk-lf-...` in Vault and list the header:

```json
{"name": "langfuse-us", "host": "us.cloud.langfuse.com", "pathPrefixes": ["/api/public"], "methods": ["GET"],
 "header": "Authorization", "basicPair": true, "pairUserHeader": "X-Langfuse-Public-Key",
 "placeholder": "__vault_LANGFUSE_SECRET_KEY__", "key": {"mount": "gatehouse", "path": "vendors/langfuse-us", "field": "key"},
 "forwardHeaders": ["X-Langfuse-Sdk-Name", "X-Langfuse-Sdk-Version", "X-Langfuse-Ingestion-Version"], "pools": ["<pool agent ID>"]}
```

A Langfuse key can read and write its whole project, so the entry's methods and paths are the only limit: `GET` on `/api/public` reads; trace export needs `POST` on `/api/public/otel/v1/traces`. Clients that send only `Authorization`, such as the Langfuse CLI or a plain OpenTelemetry exporter with `Authorization=Basic <base64 of public key:placeholder>` in `OTEL_EXPORTER_OTLP_HEADERS`, work with the same entry. Node's OpenTelemetry exporter makes its own HTTP agent, which ignores `HTTPS_PROXY` even with `NODE_USE_ENV_PROXY=1`; give it the proxy with `httpAgentOptions: {proxyEnv: process.env}`, or export from Python.

For several projects on the same host and route, replace `key` with fixed bindings:

```json
"basicPairs": [
  {"name": "project-alpha", "user": "pk-project-alpha", "key": {"mount": "gatehouse", "path": "vendors/langfuse-alpha", "field": "pair"}},
  {"name": "project-beta", "user": "pk-project-beta", "key": {"mount": "gatehouse", "path": "vendors/langfuse-beta", "field": "pair"}}
]
```

Set `LANGFUSE_PUBLIC_KEY` to the chosen binding's user and keep `LANGFUSE_SECRET_KEY` as the entry's placeholder. Each Vault field must hold that exact public user followed by `:` and its password. `Authorization` alone selects the binding; `X-Langfuse-Public-Key` is optional and, when sent, must appear once and agree. Neither a missing header, two placeholders nor the public-user header alone selects a default. All bindings share the entry's grants, methods, paths and rate bucket. Every caller granted the entry can select every listed binding. Langfuse projects share a host and routes, so this entry cannot give them different audiences; list only projects the whole granted population may read.

### groundcover

groundcover's hosted MCP server (`mcp.groundcover.com`) takes every tool as a JSON-RPC message on one path, `/api/mcp`, with the key sent as `Authorization: Bearer`. One key reaches every backend of its tenant, and the `X-Backend-Id` header (or a tool's `backend_id` argument) picks the one a request reads. The key's data scope limits what most tools read, but groundcover does not apply it to every tool: monitor issues, for one, come back for every cluster and backend the tenant has. So for this host the broker reads each request's message itself, whatever paths and methods the entry lists, and holds it to a pinned backend.

The entry should pin the backend with `requestHeaders` (and forward `X-Backend-Id`). Every request then needs `X-Backend-Id` exactly once with a listed value, or it is refused (403, `request_header`). An entry without the pin still loads and the message rules below still apply, but a request's header may then pick any backend, so a catalog's own checks should require the pin.

The broker forwards only what a query client sends to run the log and metric tools, each as its own POST:

- `initialize` and the `notifications/initialized` notification, which open a session;
- a `tools/call` naming `query_logs` or `query_metrics`, with only `name` and `arguments` in its `params`.

It refuses:

- any other method or tool (403, `mcp_tool`), `tools/list`, `ping` and every other notification included;
- a tool call with an argument its tool does not list, or a value of another type (403, `mcp_argument`). `query_logs` takes `query`, `period`, `start` and `end`, each a string. `query_metrics` takes `mode`, `promql`, `start`, `end`, `step`, `period`, `filter` and `metricName` as strings, `envs`, `clusters` and `required` as lists of strings, and `limit` and `skip` as whole numbers. `backend_id` and `tenant_uuid` are not listed, since the pinned header picks the backend, and no object can sit below an argument;
- a tool call with a string argument that could reach another signal (403, `mcp_argument`). In either tool that is a backslash, which gcQL and PromQL read as an escape, or gcQL's `_from` in any case and not as part of a longer name, or a prefix of it ending in `*` such as `_fr*`: a `query_logs` subquery reads another signal through it, monitor issues among them. In `query_logs` it is also the `join` or `union` pipe as a word in any case, or a `|` inside the parentheses of `in()`, `contains_any()` or `contains_all()`, where a subquery goes. In `query_metrics` it is a name starting `ALERTS`, or `__name__`, `alertname` or `alertstate`, in any case. These are word and character matches, not a gcQL or PromQL parser, so a query that reaches another signal some other way would pass; the tool limit is the main control;
- a request it cannot read as exactly one such message (400, `mcp_shape`): a batch, a key repeated at any depth (escaped or not), a key the message does not take (such as `Method` beside `method`, or `_meta` in a tool call), a value of the wrong type, a body that is not valid UTF-8, a string holding a control byte other than tab, newline or carriage return, or U+FFFD (what a lone surrogate escape decodes to), a value more than 32 levels below the message, a `Content-Type` other than one `application/json`, a query string, or a path under the entry's prefixes other than `/api/mcp`. As for any entry, a path outside its prefixes is refused as `unlisted` and a method it does not list as `method` before the message is read.

A `GET` (the server's event stream) and a `DELETE` (ending the session) carry no message and pass with no body and the pinned header, if the entry lists them. Each forwarded message's row names it as the `operation`: `groundcover.initialize`, `groundcover.initialized`, `groundcover.query_logs` or `groundcover.query_metrics`.

```json
{"name": "groundcover", "host": "mcp.groundcover.com", "pathPrefixes": ["/api/mcp"], "methods": ["DELETE", "GET", "POST"],
 "header": "Authorization", "scheme": "Bearer", "placeholder": "__vault_GROUNDCOVER_KEY__",
 "key": {"mount": "gatehouse", "path": "vendors/groundcover", "field": "key"},
 "forwardHeaders": ["Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-Id", "X-Backend-Id", "X-Tenant-UUID", "X-Timezone"],
 "requestHeaders": [{"name": "X-Backend-Id", "values": ["<backend ID>"]}],
 "pools": ["<pool agent ID>"]}
```

The message rules are keyed on the host and need no field, so an entry without the pin gets them as soon as the broker is updated. A broker without them does not know the `requestHeaders` field, so ship the broker before pinning: an older broker drops a pinned entry from a catalog read from Vault, and refuses a catalog file that lists it. A client that lists tools first, as most MCP clients do, is refused; give it the two tool names instead.

## HTTP/2 and gRPC

A tunnel offers HTTP/2 only to a host whose entries set `http2`; every other host keeps HTTP/1.1. A request that arrives over HTTP/2 goes upstream over HTTP/2 only, on connections the broker reuses; a vendor that does not offer HTTP/2 fails the call. Path prefixes scope a gRPC entry by service or method, since a call's path is `/package.Service/Method`:

```json
{"name": "reads-api", "http2": true, "host": "grpc.example.com",
 "pathPrefixes": ["/example.v1.Reads/"], "methods": ["POST"],
 "header": "Authorization", "scheme": "Bearer", "placeholder": "__vault_READS_KEY__",
 "key": {"mount": "gatehouse", "path": "vendors/reads-api", "field": "key"}, "pools": ["<pool agent ID>"]}
```

- **Calls that work:** unary and server-streaming calls. The broker reads the whole request before it contacts the vendor, as it does for HTTP/1.1, so a call whose client waits for answers before it finishes sending (bidirectional streaming) does not complete.
- **Streaming:** each response message reaches the worker as it arrives. The tail held back for screening is released at every message boundary, so a stream never waits for the next message. Trailers are screened too; a key in a message or a trailer ends the call with `INTERNAL`, recorded as `secret_echo`.
- **Headers:** the broker sets `te: trailers` and asks for uncompressed responses. `grpc-timeout` passes on an `http2` entry. A request compressed with gzip, which some clients send unasked (Temporal's Rust-based SDKs, Python's among them), is decompressed, checked and forwarded uncompressed, and `maxRequestBytes` applies to it decompressed; a request compressed any other way is refused as `request_shape`, and a compressed response, which could not be screened, as `response_refused`. A call's authority may name the host without its port, as a client that sets a TLS server name sends it; the call still goes to the tunnel's port.
- **Refusals:** a gRPC client never reads an HTTP status, so a refused call answers with a gRPC status in trailers and the refusal text in `grpc-message`. `X-Gatehouse-Refusal` still names the code, and a `Retry-After` is also sent as `grpc-retry-pushback-ms`.

| Refusal or upstream HTTP status | gRPC status |
| --- | --- |
| 400 | `INVALID_ARGUMENT` |
| 401, 407 | `UNAUTHENTICATED` |
| 403, 405 | `PERMISSION_DENIED` |
| 404 | `UNIMPLEMENTED` |
| 413, or a response past `maxResponseBytes` | `RESOURCE_EXHAUSTED` |
| 429, 502, 504, a passing 503 (with `Retry-After`), or an upstream that fails mid-stream | `UNAVAILABLE` |
| 503 without `Retry-After` | `FAILED_PRECONDITION` |
| A key or a compressed message in the response | `INTERNAL` |
| Any other status | `UNKNOWN` |

- **Limits:** `maxRequestBytes` and `maxResponseBytes` apply per call. One tunnel carries at most `GATEHOUSE_MITM_HTTP2_MAX_STREAMS` concurrent calls (default 1000); a client past it waits for a free stream.
- **Proxy hop:** gRPC clients do not speak TLS to a proxy, so gRPC needs a plain `http://` hop to the local relay, usually as `grpc_proxy`, and the broker's CA as the client's TLS roots (`GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` for gRPC C-core clients such as Python's).

## Client certificates (mutual TLS)

Some services take no key at all: they accept a client only by the certificate it presents in the TLS handshake. An entry's `clientCertificate` names one in Vault, and the broker presents it to that entry's host whenever the host asks for one. The worker holds no certificate and no key and sends no credential; it trusts the broker's CA as it does for any other host. A read-only gRPC entry lists each method it allows as a path prefix, so every other method, every write included, is refused with `PERMISSION_DENIED` (`unlisted`) before it reaches the service:

```json
{"name": "workflow-reads", "http2": true, "host": "temporal.example.com", "port": 7233,
 "pathPrefixes": ["/temporal.api.workflowservice.v1.WorkflowService/GetSystemInfo",
                  "/temporal.api.workflowservice.v1.WorkflowService/ListWorkflowExecutions",
                  "/temporal.api.workflowservice.v1.WorkflowService/CountWorkflowExecutions",
                  "/temporal.api.workflowservice.v1.WorkflowService/DescribeWorkflowExecution",
                  "/temporal.api.workflowservice.v1.WorkflowService/GetWorkflowExecutionHistory"],
 "methods": ["POST"], "clientCertificate": {"mount": "gatehouse", "path": "vendors/workflow-reads"},
 "pools": ["<pool agent ID>"]}
```

Those five methods are every call the Temporal Python SDK and the Temporal CLI make to connect, list, count, describe a workflow and read its history; starting, signalling and terminating a workflow are refused. Store the certificate and key with `vault kv put gatehouse/vendors/workflow-reads cert=@client.pem key=@client.key`.

- **What is presented:** the first certificate in `cert`, with any that follow as its chain, and the matching `key` (RSA, ECDSA or Ed25519, as PKCS #1, PKCS #8 or SEC 1 PEM). A CA certificate is refused as `client_cert_invalid`: its key can sign new certificates, which a broker presenting one identity never needs. Ask whoever issues the service's client certificates for an end-entity certificate made for this entry.
- **One certificate per entry:** each certificate gets connections of its own. A connection opened with one certificate never carries a request that should present another, and a host whose entries name no certificate never receives one. Entries on different hosts can carry different certificates. An entry may also carry a header key, for a service that asks for both.
- **Rotation without a restart:** write a new KV version with both fields. The broker reads each certificate at most once a minute and presents the new one from its next connection, including a new chain under the same certificate and key, such as a renewed intermediate; calls in flight finish on the old one. A TLS alert from the host refusing the certificate, or a 401, 403, `UNAUTHENTICATED` or `PERMISSION_DENIED` answer, drops the cached copy, so a fixed certificate is read on the next call.
- **Never to the worker:** the key signs the handshake inside the broker and is sent nowhere else, so no response can echo it. Neither field is logged or written to the audit trail, and errors name what is wrong, never the value.
- **Clients:** gRPC needs a plain `http://` hop to the broker, as above. Temporal's Python SDK takes one as `http_connect_proxy_config` and trusts the broker's CA through `TLSConfig(server_root_ca_cert=...)`, with no client certificate of its own; the Temporal CLI takes `HTTPS_PROXY` and `--tls-ca-path`.

| Refusal | When | Status |
| --- | --- | --- |
| `client_cert_unavailable` | Vault could not be read and no cached copy is under five minutes past its minute. | 503 with `Retry-After` (`UNAVAILABLE`) |
| `client_cert_deleted` | The secret, its current version, or either field is deleted or empty. | 503 (`FAILED_PRECONDITION`) |
| `client_cert_invalid` | Not a PEM certificate with its matching key, over 64 KiB (16 KiB for the key), or a CA certificate. | 503 (`FAILED_PRECONDITION`) |
| `client_cert_expired` | The certificate has expired or is not yet valid. | 503 (`FAILED_PRECONDITION`) |
| `client_cert_rejected` | The host refused the certificate in the handshake, for example one from a CA it does not trust. | 503 (`FAILED_PRECONDITION`) |

Under TLS 1.3 a host refuses a certificate just after the handshake. When the connection closes before the broker reads that refusal, the call fails as `upstream_error` (502) instead, and the cached certificate is read again within a minute as usual.

Grant the broker read on each certificate path, as for keys. A broker older than this field leaves out any entry that lists it, so deploy the broker before the catalog change.

## Minted tokens (OAuth client credentials)

Some APIs take no long-lived key: a caller exchanges an OAuth client's ID and secret for an access token that lasts hours, with the client-credentials grant (RFC 6749, section 4.4), as Auth0 machine-to-machine applications do. An entry's `clientCredentials` names the client in Vault and where to exchange it. The broker mints the token, keeps it, and sends it in `Authorization` as it would a stored key. The worker sends the placeholder as its Bearer token, or nothing, and holds neither the client nor the token.

```json
{"name": "internal-api", "host": "api.example.com", "pathPrefixes": ["/v1/internal/"], "methods": ["GET", "POST"],
 "header": "Authorization", "scheme": "Bearer", "placeholder": "__vault_INTERNAL_API__",
 "clientCredentials": {"tokenHost": "auth.example.com", "audience": "https://api.example.com",
                       "client": {"mount": "gatehouse", "path": "vendors/internal-api"}},
 "pools": ["<pool agent ID>"]}
```

Store the client with `vault kv put gatehouse/vendors/internal-api client_id=... client_secret=...`.

| Field | Rule |
| --- | --- |
| `tokenHost` | The authorization server's exact DNS name. The broker's token requests go to port 443 there and nowhere else, and never follow a redirect. |
| `tokenPath` | Default `/oauth/token`. |
| `audience`, `scope` | Sent as the `audience` and `scope` parameters when set. Auth0 needs `audience`, the API's identifier. |
| `client` | A KV version 2 secret under the same prefix as `key`, with fields `client_id` and `client_secret`. |

- **One token per entry:** the broker mints when it has none, keeps it until a quarter of its life remains, and shares one mint among concurrent calls, so a token that lasts a day is minted about once every 18 hours. Token issuers count and may limit what each client mints.
- **Rotation and revocation:** the client is read from Vault at most once a minute, like a key. A new KV version mints a new token from the next read, and a deleted or emptied client refuses the entry as `key_deleted` even while a token is held. A 401 or 403 from the API drops the token, but only once it is a minute old, so a worker cannot make the broker mint on every call.
- **Failures:** a refused or malformed mint (not 200, no `access_token`, a `token_type` other than Bearer, under two minutes of life, or a token that cannot go in a header) refuses calls as `token_unavailable` (503 with `Retry-After`), and the broker asks again no sooner than ten seconds later. The issuer's error text is not passed on.
- **Never to the worker:** responses that echo the token are cut off, as for a key. The client secret goes only to `tokenHost`.

A broker older than this field leaves out any entry that lists it, so deploy the broker before the catalog change.

## Cursor key exchange

Cursor's SDK first posts its key to `/auth/exchange_user_api_key` on its API host and then sends every call with the access token it gets back, so a placeholder key alone would leave each call carrying a token the broker cannot vouch for. With `cursorKeyExchange: true`, the broker answers that exchange itself with the placeholder as both `accessToken` and `refreshToken`, so the worker's later calls carry the placeholder too, and the broker swaps in a real access token it exchanged for the key in Vault.

```json
{"name": "cursor", "host": "api2.cursor.sh", "http2": true, "pathPrefixes": ["/auth/exchange_user_api_key", "/agent.v1."], "methods": ["POST"],
 "header": "Authorization", "scheme": "Bearer", "placeholder": "__vault_CURSOR_KEY__",
 "key": {"mount": "gatehouse", "path": "vendors/cursor", "field": "key"}, "cursorKeyExchange": true,
 "pools": ["<pool agent ID>"]}
```

- **The worker** sets its Cursor API key to the placeholder. It may send the placeholder or nothing as its Bearer token; any other value is refused as `credential_header`. Only `POST` reaches the exchange path, and it never goes upstream.
- **The broker** exchanges the key at the entry's own host on port 443, never following a redirect, and keeps the access token until a quarter of its life remains (read from the token's `exp` claim, else ten minutes). A 401 or 403, or a gRPC unauthenticated status, drops the token once it is a minute old.
- **Failures:** a refused or malformed exchange (not 200, no `accessToken`, under two minutes of life, or a token that cannot go in a header) refuses the exchange and every call as `cursor_exchange_failed` (503 with `Retry-After`), and the broker asks again no sooner than ten seconds later. A deleted key refuses as `key_deleted`.

A broker older than this field leaves out any entry that lists it, so deploy the broker before the catalog change.

## Guarantees

- **No key to the worker.** A placeholder anywhere other than the catalog header, including the body or query, is refused, so it can never reach the vendor verbatim. Responses stream to the worker, including server-sent events, but the broker holds back any tail that could be the start of the key. A response that echoes the key in any of nine encodings is cut off before that part is sent, and is recorded as `secret_echo`.
- **Signed audit.** Each call records an `http_request` row before the vendor is contacted and an `http_response` row with the status and outcome. Each refusal records a `denied` row with its reason: `unlisted`, `method`, `pool`, `request_shape`, `placeholder_misplaced` and the rest. Rows name the pool, the Pod, the binding, the method, the path once the caller is authenticated (never the query, and never on a browser-session host), and a request ID returned to the worker as `X-Request-Id`.
- **Fail closed.** No catalog entry, no pool grant, no key or client certificate from Vault, or an overdue audit checkpoint: the call is refused before the vendor is contacted.

For `basicPairs`, the signed `binding` field is `<entry name>/<selected binding name>` after selection, including credential failures. It contains configured non-secret names, never the stored pair or password. Refusals before selection name only the entry, when matched. Key caching, rotation and vendor-triggered invalidation use the selected Vault reference and leave other bindings' references alone.

## Keys and rotation

For `basicPairs`, changing the public user also requires updating its catalog binding and the worker's selector. Coordinate those changes with the new stored pair; a cache refresh alone cannot complete a public-key rotation.

The broker reads each key from Vault at most once a minute and shares that read across concurrent requests. A new KV version takes effect within a minute, or at once when the vendor answers 401 or 403, which drops the cached key. Deleting the key in Vault revokes it within a minute: deleting or destroying the current version, deleting the secret, or removing or emptying the field makes the next read refuse the destination as `key_deleted` and drop the cached key. Only when Vault does not answer (unreachable, sealed, a server error or permission denied) does a cached key keep working, for five minutes past its minute, then calls are refused as `key_unavailable`. A stored key with a byte outside printable ASCII (0x21 to 0x7e), such as a trailing newline or a space, or longer than 8192 bytes, is refused the same way as a deleted one but recorded as `key_not_header_safe`, so the fix is to rewrite the value. Every refusal names its reason to the agent in the `X-Gatehouse-Refusal` header. `key_unavailable` is passing (503 with `Retry-After`); `key_deleted`, `key_not_header_safe` and, for a `basicPair` entry, `key_not_basic_pair` answer 503 without it, since only an operator can clear them (see the agent protocol page).

Grant the broker read on each key path, for example `gatehouse/data/vendors/*`.

## Requirements

`GATEHOUSE_CREDENTIAL_PROXY=true`, workload identity, a Vault client and `GATEHOUSE_AUDIT_CHAIN` (see the signed audit guide). The broker refuses to start with a catalog but without any of these.
