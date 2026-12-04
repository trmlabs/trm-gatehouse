<p align="center">
  <img src="docs/gatehouse/images/hero.png" width="720" alt="An agent's request carries the placeholder __vault_API_KEY__. Gatehouse replaces it with the real key outside the agent's sandbox.">
</p>

<h1 align="center">Gatehouse</h1>

<p align="center"><strong>A credential proxy. Agents, scripts and CI jobs never hold the real credential.</strong></p>

<p align="center">
  <a href="#try-it-in-5-minutes">Try it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#security-model">Security model</a> ·
  <a href="docs/gatehouse/developer-guide.md">Developer guide</a> ·
  <a href="SECURITY.md">Report a vulnerability</a>
</p>

<p align="center">
  <a href="https://github.com/trmlabs/trm-gatehouse/actions/workflows/ci.yml"><img src="https://github.com/trmlabs/trm-gatehouse/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/status-pre%20release-orange.svg" alt="Status: pre-release">
</p>

An AI agent that holds an API key, database password or token can be tricked
into leaking it. A file, web page or issue the agent reads can carry hidden
instructions, and no one has a reliable way to stop a model from following
them.

Gatehouse takes the credential out of the agent. The agent sends its request
with a placeholder where the credential would go. Gatehouse checks who is
calling and whether the destination is allowed, swaps in the real credential
from your secrets manager, and records the request in a tamper-evident audit
trail. A hijacked agent has nothing to leak, and anything the catalog does not
allow is refused.

> **Built on Infisical's Agent Vault.** Gatehouse is a fork of
> [Infisical/agent-vault](https://github.com/Infisical/agent-vault), MIT
> licensed. Its contributors built the proxy this project starts from, and we
> offer generic fixes back. Gatehouse is maintained by TRM Labs. It is not an
> Infisical product, and Infisical has not reviewed or endorsed it.

## Is Gatehouse right for you?

Use it when a program that acts on its own, such as an AI coding agent, an
automation or a CI job, needs to reach a database, a web API, a GitHub
repository or a Cloud Storage prefix, and you do not want it to hold the
password or key. It fits best when the destinations are known in advance and a
reviewer can approve each one.

It is not a fit when the program needs to read the secret itself, for example
to sign something locally, or when it must reach arbitrary destinations that
no one has reviewed. It also adds one hop to every request, and it is
pre-release (see Status below).

## Status

**Pre-release. Not yet recommended for production.** There is no tagged
Gatehouse release, and no version is supported for security fixes yet
([SECURITY.md](SECURITY.md)). This repository publishes no release artifacts;
deployments build from source.

## Try it in 5 minutes

For an interactive local challenge with a browser shell, run `make playground`.
See the [playground guide](examples/playground/README.md) for the missions,
break-it rules and what the demo proves.

One container brings a test secrets manager and a test PostgreSQL database,
runs with no network access, and checks the core behavior. You need Docker and
nothing else.

```sh
git clone https://github.com/trmlabs/trm-gatehouse && cd trm-gatehouse
docker build -f examples/credential-proxy/Dockerfile -t credential-proxy-verification .
docker run --rm --network none credential-proxy-verification
```

The build takes about a minute and a half and the run about three. The run
ends with `PASS: local HTTP and PostgreSQL fixtures.`, a list of what it
proved, and a reminder that a real deployment needs more checks. A nonzero exit is a failure. A skip line asking for extra settings
covers a setup the container does not include.

What the run proves. The HTTP checks use rules that name each key, as the
strict profile does, not catalog entries, which differ where noted. The reply,
audit and method checks use test doubles; the rest run against the real
secrets manager and database:

- A placeholder is swapped for the real key only for the configured host and path, and only on GET or HEAD. Everything else is refused.
- A key rotated or deleted in the secrets manager takes effect on the next request. Catalog entries read each key at most once a minute, so there it takes effect within a minute ([keys and rotation](docs/gatehouse/http-header-adapter.md#keys-and-rotation)).
- A reply that echoes the key back, in plain text or a common encoding, is cut off.
- Every attempt is recorded before the request leaves, and a dropped connection is recorded as an unknown outcome, never replayed.
- Without pooling (the default), every database connection gets a fresh login that is removed when it closes, even after the broker crashes.
- A broker that loses its own login to the secrets manager stops serving and closes running queries.

<details>
<summary>Behind a corporate proxy that inspects TLS?</summary>

The build downloads Go modules. If it fails with
`x509: certificate signed by unknown authority`, pass your proxy's CA
certificate to the build:

```sh
docker build --secret id=demo_ca,src=/path/to/proxy-ca.pem \
  -f examples/credential-proxy/Dockerfile -t credential-proxy-verification .
```

The certificate is used only during the build and is not kept in the image.
</details>

## How it works

<p align="center">
  <img src="docs/gatehouse/images/seven-checks.png" width="720" alt="Gatehouse runs seven checks in order on every request. The first failure refuses the request with a named reason.">
</p>

The agent runs with an ordinary proxy setting and connection string. Where a
credential would go, it sends a placeholder such as `__vault_API_KEY__`:

```sh
export API_KEY=__vault_API_KEY__   # all the agent ever holds
curl -H "X-Api-Key: $API_KEY" https://api.example.com/v1/search
```

Gatehouse runs seven checks in order, and the first failure stops the request
before anything reaches the destination:

1. **Verify the caller.** Something outside the sandbox proves which workload is calling, and when there is one, which person started it.
2. **Check the request.** Cookies and headers the entry does not allow are dropped, and a placeholder anywhere but the entry's own header is refused.
3. **Match the catalog and fetch the key.** The host, path and method must match an entry granted to the caller's pool.
4. **Swap in the key.** The placeholder is replaced in the one header the entry names.
5. **Log the attempt.** The audit record is written before anything leaves.
6. **Forward the request and screen the reply.** A reply that contains the key is cut off. Gatehouse never follows a redirect with the credential, so a credential never reaches a new host. The one redirect it follows, to GitHub's signed download links for Actions logs and artifacts, carries no token.
7. **Log the outcome.** The result is recorded before the agent gets the reply.

Every destination is one entry in one reviewed catalog. This is a whole entry
for an HTTP API:

```yaml
- name: catalog-search
  host: api.example.com
  pathPrefixes: [/v1/search]
  methods: [GET]
  header: X-Api-Key
  placeholder: __vault_API_KEY__
  key: {mount: gatehouse, path: vendors/catalog-search, field: key}
  pools: [research-agents]
```

For source-only repository reviews, [`source.read` and an Automation’s `github` limit](docs/gatehouse/github-source-reads.md) restrict catalog-paired GitHub endpoints to named repositories and read operations. Deploy broker support and repin the validator before applying the catalog change.

An Automation can use its own stored key on a shared read-only HTTP route
through [`httpKeys`](docs/gatehouse/broker-catalog.md#per-automation-http-keys).
The broker selects it only after verifying the Automation and authorizing the
route; other callers retain the route's default key. A missing dedicated key
stops that request without falling back to the shared key.

Many Automations can share one Slack entry, each posting as its own bot to its
own channels, through
[`slackBindings`](docs/gatehouse/broker-catalog.md#an-automations-own-slack-bot).

The broker reloads the catalog every 30 seconds. An entry that fails validation
is left out and logged while the rest applies, so a bad edit takes that entry
offline. A catalog that cannot be read at all, or whose remaining entries still
fail validation as a whole, keeps the last good one in force. The agent cannot
widen an entry; only the next reviewed change can. Check a catalog before you propose it (`--environment` names the
environment every database role must be for, and is required when the catalog
has database entries):

```sh
./agent-vault broker-catalog validate --require-pools --environment staging catalog.yaml
```

## What agents can reach

| Destination | The agent sends | Gatehouse adds |
|---|---|---|
| HTTP APIs | A placeholder in the key header | The real key, for the entry's host, paths and methods only |
| PostgreSQL | A placeholder password | A short-lived database login: by default a fresh one per connection, removed when it closes; with [pooling](docs/gatehouse/postgres-pooling.md) on, one shared login per pool and database that rotates in the background |
| GitHub repositories (clone, push) | Nothing | A short-lived GitHub App token for one repository. Pushes can be limited to branch prefixes |
| GitHub pull requests, Actions runs, checks and deployments | A placeholder token, or none | The same App token, limited to the operations the entry lists: the pull request API and, where the catalog grants them, Actions, check run, commit status and deployment reads |
| Google Cloud Storage and BigQuery | A placeholder token | A short-lived token narrowed to one bucket prefix, or to one service account |
| Web apps that sign in with Auth0 | Nothing | A sign-in as a test or service account. The browser holds only placeholders, and cookies never pass |

## Who is calling

The agent holds nothing, so it cannot prove who it is. Something outside the
sandbox vouches for it instead, using tokens that Kubernetes and Cursor
already sign, or, where a platform cannot issue one, a per-agent token:

| Agent runtime | How it reaches Gatehouse | Who the audit names |
|---|---|---|
| Kubernetes Pods | A sidecar on the Pod's loopback address presents the Pod's own service account token. Gatehouse checks the live Pod, the controller it declares and its exact image. That declaration is only as trustworthy as the admission policy a deployment must add (see [Running it](#running-it)) | The pool, or the person when the runtime signs a session token that names them |
| Shared sandbox clusters | A relay outside the sandboxes matches each connection to a live sandbox Pod. The sandbox holds no identity token at all | The person who started the sandbox, or the pool |
| Cursor self-hosted workers | The sidecar adds Cursor's short-lived token for the task, accepted only from the worker running that task | The person who started the task, on a person pool; the Automation and its owning team for an Automation's run; otherwise the pool |
| Clients with no Kubernetes identity | A per-agent bearer token on a private-link listener only; it always expires within 90 days (see [agent tokens](docs/gatehouse/agent-tokens.md)) | The agent |

Each runtime is declared in the catalog as a harness. A new runtime is a new
catalog entry, and needs code only if it brings a new kind of identity proof.
See the [broker catalog reference](docs/gatehouse/broker-catalog.md).

## Security model

**What Gatehouse protects.** The credential. An agent that is fully under an
attacker's control still cannot read, copy or redirect a credential, because
the credential never enters its sandbox. Each attempt to get it back ends at a
check:

| The hijacked agent tries to | Stopped at |
|---|---|
| Send the placeholder to its own server | Catalog match: no entry for that host |
| Ask an approved API to echo the key back | Reply screening, in plain text or common encodings |
| Follow a redirect to a new host | Gatehouse never follows a redirect with the credential, and the new host needs its own entry |
| Use its own credential or a chosen database password | Refused. The database accepts connections only from Gatehouse |

**What it does not protect.** Whatever an approved destination sends back,
the agent can read. Grant each entry only what the agent's task needs. Gatehouse
is one layer: it assumes the sandbox's network is locked down so the agent can
reach destinations only through Gatehouse.

**Every failure ends in a refusal.**

- **Secrets manager unreachable.** A key read in the last minute keeps working for up to five more minutes, then every call is refused.
- **Audit storage unavailable.** The request is refused and nothing is sent.
- **Connection dropped mid-request.** The outcome is recorded as unknown and never replayed.
- **A database login may be left behind.** Gatehouse revokes it, and closes that database only if revocation fails. It reopens by itself once a later check is clean.

**Audit trail.** Every request and database session is one record in a
hash-chained log. Checkpoints are signed by a key that stays in your secrets
manager. See [signed audit](docs/gatehouse/signed-audit.md).

## Running it

Gatehouse runs as a broker in Kubernetes, separate from the agents. A
production deployment needs:

- **A secrets manager.** Gatehouse ships with HashiCorp Vault support, using
  its key-value, database, Transit and PKI engines.
- **PostgreSQL** for the broker's own state when running more than one replica.
  A single replica can use SQLite.
- **Kubernetes** service account tokens for workload identity.
- **A locked-down agent network** that can reach only Gatehouse and approved DNS.
- **An admission policy** that lets only the pool controller create Pods in
  agent namespaces, and stops anyone changing their owner references or
  requester annotation afterwards. Gatehouse reads those fields but does not
  ship the policy, and namespace permissions alone do not enforce it.

Start with the [developer guide](docs/gatehouse/developer-guide.md), then the
[deployment requirements](examples/credential-proxy/README.md#deployment-requirements).

## Documentation

| Read this | To learn |
|---|---|
| [Developer guide](docs/gatehouse/developer-guide.md) | Add a destination, connect an agent and read refusals. Start here |
| [Broker catalog](docs/gatehouse/broker-catalog.md) | The catalog format, pools, tiers and harnesses |
| [Agent tokens](docs/gatehouse/agent-tokens.md) | A per-agent token for a client with no Kubernetes identity |
| [HTTP API keys](docs/gatehouse/http-header-adapter.md) | Keys behind placeholders |
| [GitHub](docs/gatehouse/git-adapter.md) | Clone, push and pull requests with GitHub App tokens |
| [Google Cloud](docs/gatehouse/gcp-tokens.md) | Narrowed tokens for Cloud Storage and BigQuery |
| [Artifactory](docs/gatehouse/artifactory.md) | Read-only package installs with a short-lived token |
| [Browser sign-in](docs/gatehouse/browser-session.md) | Web apps signed in as a service account |
| [People sign-in](docs/gatehouse/person-sign-in.md) | Web app sign-in through an OpenID Connect provider, and turning local passwords off |
| [Signed audit](docs/gatehouse/signed-audit.md) | The audit chain, checkpoints and verification |
| [Acceptance kit](docs/gatehouse/acceptance-kit.md) | One command that checks a deployment from inside a worker |
| [Task relay](examples/credential-proxy/task-relay/README.md) | Sandboxes that hold no identity token |
| [Workload identity](examples/credential-proxy/kubernetes/README.md) | Kubernetes identity setup and fixtures |
| [Running a fleet](docs/gatehouse/broker-fleet.md) and [database recovery](docs/gatehouse/database-recovery.md) | Several replicas, and recovery of interrupted database logins |

The rest of [docs/](docs/) is inherited documentation. It covers
the inherited features: vaults, the web UI, the CLI and the TypeScript SDK.

## Repository layout

The binary, Go module path and environment variables keep the upstream
`agent-vault` and `AGENT_VAULT_` names so upstream changes merge cleanly.

| Path | What it is |
|---|---|
| `cmd/`, `internal/` | The broker and CLI |
| `examples/credential-proxy/` | The local demo, the strict profile, and the Kubernetes and task relay fixtures |
| `docs/gatehouse/` | Gatehouse guides |
| `docs/`, `web/`, `sdks/` | Inherited from Agent Vault |
| `.github/workflows/release-node-sdk.yml` | Inherited from Agent Vault. The SDK release workflow runs only in the upstream repository |

## Telemetry

Gatehouse sends no usage data. The inherited code can send anonymous usage
events, but only when a telemetry key is compiled in at build time, and builds
from this repository set none. To be explicit, set `AGENT_VAULT_TELEMETRY=false`.

## Development

Requires Go 1.26 and Node.js.

```sh
make build            # the web UI and the agent-vault binary
go test -race ./...   # the full test suite
```

A test refuses known internal hostnames and project names, and only those.
Use `example.com` style placeholders.

## Contributing

Issues are welcome; pull requests are not accepted. See [CONTRIBUTING.md](CONTRIBUTING.md).
Fixes that help any Agent Vault user are offered upstream as well.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Do not open a public issue with exploit details.

## License

MIT. [LICENSE](LICENSE) names Infisical Inc. and TRM Labs, Inc. as copyright
holders. [NOTICE](NOTICE) carries the fork's attribution and the note from
Infisical's original license on which files it covers. Gatehouse is
maintained by [TRM Labs](https://trmlabs.com).
