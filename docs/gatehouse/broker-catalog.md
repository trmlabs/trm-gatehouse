# Broker catalog

The broker catalog is the one list of everything workers may reach through the broker: databases, HTTP services, git repositories and the GitHub pull request API, each granted to named worker pools. Adding a destination is one entry in one reviewed file. Your deployment pipeline writes the catalog to Vault, and the broker picks up the new version within 30 seconds, with no restart.

## Where it lives and how it loads

- **Source:** a YAML file in a reviewed repository, ideally next to the Vault roles and key paths its entries use, so one pull request creates both. Validate it in CI and write it as JSON to a KV version 2 secret, field `catalog`.
- **Broker:** `AGENT_VAULT_CATALOG_VAULT_PATH=<mount>/<path>`, for example `gatehouse/agents-catalog`. The broker polls every 30 seconds. A new version replaces the old one atomically, and the next request or connection uses it. See [When a catalog is bad or Vault is down](#when-a-catalog-is-bad-or-vault-is-down) for what happens to a bad entry and to a start without Vault.
- **One secret per entry:** `AGENT_VAULT_CATALOG_VAULT_PREFIX=<mount>/<prefix>` reads the same catalog split so no single secret holds all of it, which is how a catalog grows past Vault's size limit for one secret. The layout is below. Set this or `AGENT_VAULT_CATALOG_VAULT_PATH`, never both; the single document stays accepted while catalogs move.
- **Fixed file:** `AGENT_VAULT_HTTP_CATALOG_FILE` still works for local fixtures. It is read once at start.

## Format

```yaml
pools:
  - {name: example-agents, namespace: example-agents, serviceAccount: example-worker}
entries:
  - name: appdb                       # the database name a worker connects to
    kind: postgres
    host: db.example.com
    pools: [example-agents]
    postgres: {database: app, mount: database, role: staging.us.example.app-readonly}
  - name: search-api
    host: api.example.com
    pathPrefixes: [/search]
    methods: [GET]
    header: X-Api-Key
    placeholder: __vault_SEARCH_KEY__
    key: {mount: gatehouse, path: vendors/search-api, field: key}
    pools: [example-agents]
```

Entry kinds: `postgres` (port 5432 by default; `sslmode` is `verify-full`, the only mode the catalog accepts; `access` is `read` by default and must be `write` exactly for a `-readwrite` role; the broker needs `AGENT_VAULT_CATALOG_ENVIRONMENT`, and `validate` needs `--environment`, such as `staging`, and every role must then be `staging.<region>.<cluster>.<name>-readonly` or `-readwrite`, or that name prefixed `gatehouse-`; `AGENT_VAULT_CATALOG_ROLE_PATTERN` (`validate --role-pattern`) replaces that naming rule with a regular expression for the role before its suffix, which must contain `{environment}`, and a role must still be a plain Vault name ending in `-readonly` or `-readwrite`; with no environment set, a catalog with any `postgres` entry is refused), `memgraph` (port 7687 by default; `access` is `read` by default or `write`, through one broker login in Vault; see the graph databases guide), HTTP (no kind; see the HTTP header adapter guide), `git` and `github-api` (see the git adapter guide). When `pools` is defined, an entry can grant only defined pool names. Grants match the scope's pool, which the broker's attestation sets from the worker Pod's approved controller. The agent ID stays the broker's own identifier for revocation, Vault roles, cleanup and audit. A scope with no pool matches no grant. Audit rows carry both `pool` and `agent`.

## External pools

A pool with `ceiling: external` is below T0: its workers serve people outside the company, so it reaches nothing. The catalog refuses any entry that grants it, and an external pool takes no verified identity. It exists so a harness for customer-facing sandboxes can be declared before entries can be scoped to a tenant.

## Harness profiles

A harness is one kind of agent runtime: Cursor workers, Claude sessions, agent-sandbox. Each is one `harnesses` entry that answers three questions: how its agents prove who they are, how they reach the broker, and whether access is decided for the pool, for the person, or for the Automation that started the run. A new runtime needs a new entry, and code only if it brings a new identity kind. A harness carries the identity kind, not the pool: a pool that decides per Automation may have its Kubernetes harness and, beside it, one [static agent token](agent-tokens.md) harness, so adding a platform to that pool is one catalog edit.

```yaml
harnesses:
  - name: cursor
    trustDomain: {issuer: https://container.googleapis.com/v1/projects/P/locations/L/clusters/C, keys: in-cluster, audience: gatehouse}
    identity: {kind: pod-token, ownerKind: ReplicaSet, namespaces: [example-agents], imageDigests: [sha256:...]}
    path: {kind: sidecar}
    authorization: {mode: pool, poolName: example-agents}
    client: {proxyEnv: GATEHOUSE_HTTPS_PROXY, caFileEnv: GATEHOUSE_CA_FILE, caSpkiEnv: GATEHOUSE_CA_SPKI}
```

| Field | Values |
|---|---|
| `trustDomain` | `issuer` (HTTPS), `keys` (`in-cluster`: the broker's own cluster API; `remote`: the issuer's published keys; `pinned`: the issuer's public keys held in the broker's identity configuration, no fetch), `audience` |
| `identity.kind` | `pod-token` (the Pod's own token, live Pod and source address), `session-jwt` (the same, plus a runner session naming the person, pinned to its first Pod), `proxy-attested` (a shared proxy in the agent's cluster checks the Pod and presents its own token), `service-token` (a service's own Pods, admitted by service account with no controller rule; see [Services](#a-services-own-pods)), `static-token` (a per-agent bearer token with no Kubernetes proof; see [Agent tokens](agent-tokens.md)), `signed-token` (a platform's signed ID token, checked by the rules in `identity.token`; see [Signed-token platforms](agent-tokens.md#signed-token-platforms-add-one-by-config)) |
| `identity` | `ownerKind` (the controller kind that must own the agent Pod; none for service-token), `namespaces`, `imageDigests`, optional `imagePrefix` (proxy-attested and service-token only: a repository or tenant path ending in `/` under `AGENT_VAULT_IMAGE_REGISTRY`; `imageDigests` may then be empty or list platform containers; two harnesses may not overlap), optional `requester` (`session-jwt` for Claude, `cursor-oidc` for Cursor, `pod-annotation` for agent-sandbox in person mode, or `signed-assertion`) |
| `path` | `kind` (`sidecar`, `shared-proxy`, or `direct` for `static-token` and `service-token`), `crossCluster` (the agents run in another cluster than the broker; see [Sidecars in another cluster](#sidecars-in-another-cluster)) |
| `authorization` | `mode` (`pool`, `person` or `automation`), `poolName` |
| `client` | Environment variable names the worker render sets: `proxyEnv` (Gatehouse's proxy URL), `caFileEnv` (its CA file), optional `caSpkiEnv` (the CA's SPKI hash, for a browser launched with a trust flag). Cursor keeps `HTTPS_PROXY` for its own gateway, so it uses the `GATEHOUSE_` names; harnesses that leave the standard names free use `HTTPS_PROXY` and `SSL_CERT_FILE`. Every harness sets `caSpkiEnv` to `GATEHOUSE_CA_SPKI`, because Chromium on Linux trusts only its own certificate store: browsers trust Gatehouse by key hash everywhere, with no `certutil` in the image. The broker does not read these |

Every field is required except `requester`, `crossCluster` and `caSpkiEnv`, and the catalog is refused when an entry is incomplete or contradictory: a `pod-token` harness runs a sidecar and decides for the pool; `session-jwt` decides for the person; `service-token` takes no `ownerKind`, reaches the broker directly from its own cluster, names no requester and decides for the pool; `proxy-attested` runs a shared proxy, and decides for the person exactly when its requester is `pod-annotation`; a cross-cluster path uses remote (or pinned) keys, and a sidecar on it is admitted only where the broker reads that cluster's Pods (below); `person` needs a requester. `automation` is a `session-jwt` sidecar with requester `cursor-oidc` or, for a Claude owner's sessions, `session-jwt`. `signed-assertion` is refused until the broker verifies assertions. Once a catalog declares harnesses, each pool belongs to exactly one (except that a pool deciding per Automation may add one `static-token` harness beside its Kubernetes harness, and a `cursor-session` or `cursor-automation` pool that names a `ccpoolID` may add one Claude runner harness, requester `session-jwt`, beside its Cursor one), its namespace is listed (a `static-token` harness lists none), and its `identity` agrees with the mode (`claude-session`, `cursor-session` or `attested-person` exactly for `person`, `cursor-automation` exactly for `automation`), and a person pool's requester is its own kind's (`session-jwt` for `claude-session`, `cursor-oidc` for `cursor-session`, `pod-annotation` for `attested-person`). A catalog without harnesses keeps today's behavior: each pool's profile is derived from its `identity`.

### A service's own Pods

A `service-token` harness admits the Pods of one service into a pool by Kubernetes service account, with no controller or lifetime rule, so the service can use the pool's entries without a sidecar. It names the namespaces the service runs in and the images its Pods may run: an `imagePrefix` ending in `/`, or `imageDigests`. A binding in the broker's workload identity file joins the service account to the pool (`service: true`, with `imageDigests` or an explicit `allowUnpinnedImages`).

```yaml
  - name: example-service
    trustDomain: {issuer: https://container.googleapis.com/v1/projects/P/locations/L/clusters/C, keys: in-cluster, audience: gatehouse}
    identity: {kind: service-token, namespaces: [example-service], imagePrefix: registry.example.com/example-project/example-service/}
    path: {kind: direct}
    authorization: {mode: pool, poolName: example-service}
    client: {proxyEnv: HTTPS_PROXY, caFileEnv: SSL_CERT_FILE}
```

Because every live Pod of the account is admitted, who may create those Pods is the boundary. Deploy an admission policy that lets only the service's own controllers create Pods under the account, with images under the prefix, and refuses exec into them, before the broker opens the listener.

No default listener admits `service-token`. The broker refuses to start without the HTTP catalog, and admits a service Pod only under a declared `service-token` harness. Set `AGENT_VAULT_SERVICE_TOKEN_PORT` to open the service-token listener: 127.0.0.1 only, behind a TLS front in the same Pod that sends a PROXY header, HTTP CONNECT only, and admitting nothing but this kind. A service session ends when its token expires or after `maxServiceSessionSeconds` (default one hour), and the Pod then proves itself again with a fresh token. The pod-token and session-jwt kinds stay closed to `imagePrefix` and to the direct path.

### Sidecars in another cluster

A broker serves sidecars in another cluster when its workload identity configuration lists that cluster as a trust domain with `pods`: the cluster's API server, named by host (for GKE, its DNS-based control-plane endpoint), and a credential the broker reads Pods with (`google`, the broker's own Google identity, which needs only permission to get Pods there; or `token-file`, a bearer token file re-read on every call). Pool bindings in that domain then admit the cluster's sidecars as the broker's own cluster's are admitted: the Pod's token verified by the cluster's keys, then its live Pod read on every connection and recheck (UID, controller, images, worker container, deadline and the Cursor run the spawn hook recorded). The connection's source address is not compared with the Pod's, because across clusters it is a load balancer's; the Pod must still be running for its token to admit, and the token's lifetime (at most the domain's `maxTokenLifetimeSeconds`) bounds a replay from anywhere else. A domain without `pods` admits only shared proxies. Sidecars in another cluster connect to the broker's ordinary listeners; the cross-cluster listener stays for shared proxies.

### Who a Claude session names

A `session-jwt` harness verifies the Claude runner's session token (`CLAUDE_CODE_SESSION_ACCESS_TOKEN`, `sk-ant-cc-` prefix) against Anthropic's published keys, as Anthropic's [Verify session identity in self-hosted environments](https://code.claude.com/docs/en/self-hosted-environments-identity) describes: issuer `ccr`, role `session_worker`, the runner pool's `ccpool_` ID in the audience. The creator is in `act`: `act.sub` is `user:<id>` for a person or `agent:<id>` for the organization's service identity, and `act.email` is the person's address when the creating surface recorded one. `act.attested_by` is reserved by Anthropic and not read.

A session names a person only when `act.sub` is `user:<id>` and its email is in a domain listed in `AGENT_VAULT_RUNNER_PERSON_DOMAINS`: `act.email`, or, when `act` records none and `act.sub` is `user:` followed by `ccr:account_id`, the top-level `account_email`. The person is that email, which the directory looks up as the Entra user principal name; an email the directory does not know is refused (`not_in_directory`). A session without either email, with an email in another domain, or with no domains configured names no person. An `agent:` session never names a person. Any other `sk-ant-` token, such as a hosted session's, is refused.

A runner Pod the spawn hook starts carries the account it serves in the `gatehouse.trmlabs.com/claude-account` annotation, written from `CLAUDE_RUNNER_ACCOUNT_ID` (the session cannot change its own Pod). On such a Pod the token's `ccr:account_id` (or `act.sub`) must equal the annotation (`session_run`), the Pod is pinned to its first owner for a day (`session_pod_owner`), a request with no session token is refused (`session_missing`), and a session that names no person is refused at every tier (`no_person`). A Pod carrying both this and the Cursor run annotation is refused on any pool (`session_run`). Each token is also pinned to the first Pod that presents it. A Pod on a `claude-session` pool without the annotation keeps that token pin alone and gets T0 entries only when no person is named.

A `cursor-session` pool serves Claude runners too when it names its `ccpoolID` and lists a second harness, requester `session-jwt`, beside its Cursor one. The annotation decides which harness a Pod must match and which token it must present: a Pod marked as a Claude runner is admitted only on the Claude harness's images, and any other Pod only on the Cursor harness's (`catalog_profile`). A Pod with both the Cursor and the Claude annotation is refused (`session_run`). Push prefixes belong to the pool's entries, not to a harness, so both vendors' runs may push under every prefix the pool is granted; listing `refs/heads/cursor/<pool>/{requester}/` and `refs/heads/claude/<pool>/{requester}/` keeps the names apart by convention only. `{requester}` is the person's email for a Claude run, and for a Cursor run the email or, with a people file, the Entra object ID, so one person can have two branch namespaces.

Every verified Claude token for the pool's environment whose claims include one the broker does not read is logged once per session at info, naming the claims and the pool, never a value, so a new claim (a routine or trigger id, for example) is seen when Anthropic adds it.

A run token is a bearer that any code in the session can replay until it expires, so nothing the broker opens on it outlives it: a CONNECT tunnel carrying a Claude token closes at its `exp`, and so does a database session. Rows record `run` (`ccr:session_id`) and `tokenID` (`jti`) beside the token's SHA-256.

### Who a Cursor run names

A `session-jwt` harness with requester `cursor-oidc` and a `cursor-session` pool verify the Cursor run's identity token, as Cursor's [OIDC tokens](https://cursor.com/docs/cloud-agent/identity) page describes. A self-hosted worker started with `--identity-socket` serves one socket per claimed run, and Cursor fills the token's claims from that run, so code on the worker cannot mint a token for another run or another owner. The sidecar mints the token itself, for each connection, from the one socket under the worker's `<data dir>/identity/` (relay settings `sessionSocketDir` and `sessionAudience`), so the agent never chooses which token is sent. It reuses a token until a minute before it expires; connections that open together share one mint, and a refresh that fails leaves the token in hand to be sent until it expires. No claim, or two sockets, sends nothing. The sidecar logs a failed mint with the socket's status (`cursor_mint_failed`) and the directory turning to no socket or several (`cursor_claim_unavailable`), never a token.

The broker checks the RS256 signature against Cursor's published keys (`https://api.cursor.com/keys`), issuer `https://api.cursor.com`, an audience exactly equal to `AGENT_VAULT_CURSOR_AUDIENCE` (Cursor does not allowlist audiences), `agent_runtime: self_hosted`, a `team_id` in `AGENT_VAULT_CURSOR_TEAM_IDS`, a `cloud_agent_id`, and a lifetime of at most an hour (Cursor's is five minutes). A run names a person only when `sub` is `user:<id>` and `owner_email` is in a domain listed in `AGENT_VAULT_CURSOR_PERSON_DOMAINS`; the person is that email, looked up as the Entra user principal name. A `service_account:` run never names a person. On a `cursor-session` pool every request must name a person, T0 included: a request with no run token is refused (`session_missing`), and so is one whose run names no person, such as a service account's, an owner without a known email or in another domain, or any run when no domains are configured (`no_person`). A run an Automation started is refused too (`automation_on_person_pool`) unless the pool opts in; see [What an Automation's run may use](#what-an-automations-run-may-use). The refusal is that one request's: other Pods, and later requests that carry a good token, are decided on their own. `CURSOR_USER_ID` in the worker's environment is never read: the agent can rewrite it.

To name a person by immutable IDs instead of email, set `AGENT_VAULT_CURSOR_PEOPLE_FILE` to a JSON file of Cursor user ID to Entra object ID, the same map the Cursor runner admits by (`{"<cursor user id>": "<entra object id>"}`; keep the two in agreement). A `user:<id>` run then names a person only when `<id>` is in the map: the person is the mapped object ID, which the directory looks up as an object ID, and `owner_email` and `AGENT_VAULT_CURSOR_PERSON_DOMAINS` are ignored. An unmapped user names no person (`no_person`), so entries above T0 are refused. The audit row's `requester` and a `{requester}` branch segment then hold the object ID, not an email. The file is read once at start: change it, then restart the broker. Startup fails if the file is missing, is not one JSON object, holds an ID that is not plain, an object ID that is not a lower-case GUID, or a duplicate ID or object ID. Unset, owner_email is used as described above.

When a verified run token names no person on a pool that needs one, or carries a claim value the broker does not know (a `sub` prefix other than `user:` and `service_account:` for Cursor, or `user:` and `agent:` for Claude; a Cursor `source` other than `WEBSITE`, `API`, `SLACK` and `AUTOMATIONS`), the broker writes one JSON line to standard output with `"type":"gatehouse.identity_drift.v1"` and the fields `platform` (`cursor`, `claude` or `sandbox`), `pool`, `runSource`, `kind` (`no_person` or `new_claim`) and `reason` (such as `service_account`, `agent`, `owner_email_missing`, `owner_email_domain`, `user_unmapped`, `subject_prefix_unknown`, `source_unknown` or, for a sandbox login outside `AGENT_VAULT_SANDBOX_PERSON_DOMAINS`, `login_not_work_email`). It is written once per run and reason an hour and never holds a token, email, login or run ID. It decides nothing: a run refused before is refused the same way, and the `no_person` refusal's text tells the agent how its person can start a run the broker can serve, such as starting a Cursor agent from cursor.com/agents.

Any process on a worker can mint a token for that worker's run, and a token copied elsewhere would otherwise still verify. So a token counts only on the Pod the spawn hook created for its run: its `cloud_agent_id` must equal the Pod's `gatehouse.trmlabs.com/cursor-request-id` annotation, which the hook writes from `CURSOR_REQUEST_ID` (the same `bc-` ID; the worker cannot change its own Pod) and the broker reads from the live Pod at each admission. A Pod without that annotation names nobody (`session_run`). Each token is also pinned to the first Pod that presents it, and, since runs on one Pod share its workspace, each Pod to its first run owner (`sub`) for a day: a run by anyone else on that Pod is refused (`session_pod_owner`).

### What an Automation's run may use

A pool with `identity: cursor-automation` (harness mode `automation`) decides each request for the Cursor Automation that started the run, not for the pool or a person. Its access is what the Automation's own grants allow: one `automations` block per Automation lists the entries it may use, and the reviewed change that adds the block is the approval. A new Automation needs no pool, image or deployment.

```yaml
automations:
  - id: <automation_id from the run token>
    name: explorer                 # a label for audit rows
    owner: platform-team           # the accountable team: a group's name or object id
    entries: [tracker, repo]       # entries it may use; each also granted to the pool
    write: [repo]                  # optional: where it may push and change pull requests; [] fetches and reads only
    settings: {API_BASE: https://api.example.com/v1}   # optional: plain configuration for its runs' shells; see below
    subagents: 25                  # optional: how many subagent runs each of its runs may register; absent, none
```

The run token is verified exactly as on a `cursor-session` pool (run, Pod and run-owner pins included). Then every request on the pool, T0 included, must come from an Automation the catalog lists and use an entry listed for it:

| Check | Refusal |
|---|---|
| `source` is `AUTOMATIONS` with an `automation_id`, so a person's run routed here gets nothing, unless the run is a subagent an Automation's run registered or a listed service account's API run (both below) | `not_automation` |
| The id is listed | `automation_unlisted` |
| The entry is one the Automation lists, even when the pool is granted it | `automation_not_granted` |
| The entry's tier is within the pool's `ceiling` (the catalog also refuses such a grant at load) | `pool_ceiling` |
| A push, or a GitHub operation that changes something, on a `git` or `github-api` entry the Automation lists when its `write` list does not name it | `automation_read_only` |

An optional Automation `github` map narrows repositories and operations on GitHub API entries and their paired Git clone endpoints, including Git-only repositories. Unrelated Git endpoints keep their existing entry, pool and write checks. `source.read` grants Git-object GETs and bounded REST commit lists/details with a contents-read token, with the paired git entry still required. Commit messages and patches on these routes enter the same optional prompt-injection screen as PR reads. See [source-only reviews](github-source-reads.md) for the map, routes and required broker/validator rollout order.

A `git` or `github-api` entry gives a pool one write grant: the push prefixes of a `git` repository and the `poolOperations` of a `github-api` repository. `write` is optional and says which Automations get it. A block without the key keeps the pool's grant on every entry it lists, so a broker that reads `write` changes nothing until a catalog sets it. A block with the key, an empty list included, gets exactly the entries it names. On a `git` or `github-api` entry an Automation lists but a `write` list does not name, it fetches and reads only: no push (the `git-receive-pack` advertisement included), and over REST and GraphQL only `source.read`, `pr.read`, `pr.list`, `actions.read`, `deployments.read` and `graphql`. Every other operation is a write and needs the grant, an operation added later included: `pr.open`, `pr.comment`, `pr.edit`, `pr.label`, `pr.ready`, `dispatch`, `pr.update_branch`, `actions.rerun` and `actions.rerun_failed`. A GraphQL read of a repository's labels needs `pr.label`, so it is a write too. A CI restart reaches no further than a push, so it needs `write` on the `git` entry that holds its branch as well as on the `github-api` entry. The refusal is made after the entry's authorization, and its audit row names the Automation. Over git and REST it comes before any token is minted or GitHub asked. A GraphQL request that names a pull request by node ID, where the Automation names some of the entries that could serve it but not the one the pull request is in, is first looked up with a read-only token, and refused once the entry is known. The pool's own prefixes and operations stay the ceiling: `write` never gives an Automation more than its pool has, and a pool that does not name an Automation's entry gives it nothing. Each name in `write` must be one of the Automation's `entries` and a `git` or `github-api` entry, or the catalog refuses the block (a tolerant load drops that Automation, so its runs are refused). A requester that is not an Automation, such as a person on a `cursor-session` pool, is unaffected.

Deploy a broker that reads `write` to every replica before any block carries it. An older broker reading Vault drops a block with a field it does not know, so that Automation is refused entirely. An older broker started on a catalog file, and a catalog validator pinned to an older commit, are stricter: each refuses the whole catalog, and the broker does not start. So repin the validator, and deploy the new broker to anything that reads a catalog file, before a catalog uses `write`. A catalog that sets no `write` behaves the same on either broker, so the deploy changes nothing an Automation may do. Before rolling back to a broker that predates `write`, remove the key from every block, in Vault and in any catalog file, and let every replica load that version (a catalog in Vault is polled every 30 seconds); then repin the validator and the broker. A broker that old drops each block that still has the key, so those Automations are refused until the catalog changes. Without the key every Automation has the pool's grant again, so one that must not push in the meantime should lose its `git` and `github-api` entries in the same version.

Nothing about a person is checked, at any tier: no groups, no account, no directory lookup, so an automation pool needs no directory configured. The person the run token names, if any, is recorded and decides nothing: a run whose token names a service account (`sub` `service_account:`), or a user outside the configured domains, is served the same entries. A token that names neither a user nor a service account is refused (`session_token`). An entry's `requires` groups apply to the person and workload pools that share it, never to an Automation. An allowed request records `t0` at T0 and `automation_granted` above it.

The broker cannot see who edited an Automation or set off its trigger, and the run's person does not limit it, so anyone who can edit or trigger an Automation in Cursor can use its entries. List only what its task needs, and keep editing and triggering with the owning team. To stop an Automation, remove its block, or remove an entry from its list to stop just that one: once every replica loads that version (a catalog in Vault is polled every 30 seconds; a fixed file needs a restart), its runs are refused (`automation_unlisted` or `automation_not_granted`), and an open database session ends at its next recheck.

`owner` names the team accountable for the Automation, for audit rows and alerts: a directory group's name (up to 128 letters, digits, `.`, `_` and `-`, starting with a letter or digit; an audit row holds no space, so a group whose name has one is named by its object id) or object id. The broker does not look it up, and it decides no access. A catalog written before owners named teams may still give a person's lower-case email; it is read as the team's contact and gates nothing.

`runnerGroup` is refused at load: who sets off a run decides nothing, so a group of allowed runners would limit no one.

An Automation's run on a `cursor-session` (person) pool is refused (`automation_on_person_pool`), so by default an Automation is never served a person's access. A pool that names no person, such as `example-agents` above, cannot tell an Automation's run from anyone else's: it serves every run its T0 entries. A run counts as an Automation's when its token's `source` is `AUTOMATIONS` or it carries an `automation_id`; a new automated source that sets neither would be served as its person. A pool opts in to serving them with `automationRunsAsPerson: true` (`cursor-session` pools only; on any other pool the catalog refuses it): an Automation's run there is then served as the person its token names, with every entry that pool grants and that person's groups, not the Automation's list. A person's own run, from the web, Slack or the API, is unaffected.

Every audit row from a Cursor run that reaches the authorization check (one for a matched entry or database) records the token's `source` and `automation`, on any pool and on refusals; on an automation pool, a listed Automation's `automationName` and `automationOwner` (its owning team) too, and `requester` is the person the run's token names, or is absent when it names none. Such a row records `tier` and `decision` (such as `t0`, `automation_granted`, `automation_not_granted` or `pool_ceiling`), and no `groups`, `cacheAgeSec`, `requesterOID` or `requesterDepartment`. Automations are indexed by id at load, so a lookup costs the same at 100,000 as at one. An `id`, `name` and entry names are plain identifiers; `owner` is a plain identifier or a lower-case email. A tolerant load drops an Automation that is invalid, repeats another's id, or names an entry that was dropped, and keeps the rest.

### An Automation's private HTTP keys

`httpKeys` maps an Automation's existing GET/HEAD plain-header entry grants to
its own broker-held KV key. Declare the private document only in that
Automation's map, never in entry defaults or another Automation's block.

```yaml
automations:
  - id: nightly-review
    name: nightly-review
    owner: platform-team
    entries: [project-flags, project-audit]
    write: []
    httpKeys:
      project-flags: {mount: gatehouse, path: vendors/nightly-review, field: key}
      project-audit: {mount: gatehouse, path: vendors/nightly-review, field: key}
```

One private key may serve its owner's explicit profiles when they share host,
port, header, scheme, pools, tier, required groups and expiry. Each request still
passes its profile's paths, filters, screening and limits. Private-key aliases
through entry defaults or other credential types, another field or another
Automation are refused. Existing shared defaults are unchanged; reusing those
credentials in `httpKeys` is outside this private-key feature.

A plain-header GET/HEAD entry may omit its default `key` when an Automation's
`httpKeys` supplies it. A request without that binding is refused before reading
a key. This keeps a private audit route's key solely in its owner's map. A shared
flag route retains its original default; only the verified owner selects its
private replacement. Missing private keys never fall back to that default.

Workers keep using the assigned URL and placeholder. The broker selects from
verified identity, and upstream 401/403 invalidates only the selected key.
Signed request, response and refusal rows append `/automation` for a private
selection, without logging a secret path or value. Matching, authorization and
key selection use one catalog snapshot.

Tolerant loading drops an Automation that claims its entry’s existing default
without disturbing that route or its other users. Unknown metadata reserves
recoverable private references. Ownership conflicts across different entries
and Automations, or undecodable references, reject the reload and retain the
last good catalog instead of choosing an owner.
Deploy support to every replica and validate the rendered catalog with that
build before applying `httpKeys` or an entry without a default key. For rollback,
remove affected owner grants, defaultless entries and private maps together
before reverting the broker. Removing only a shared profile's selection restores
its existing default.

### An Automation's own Slack bot

One Slack entry on a pool can serve any number of Automations, each posting as
its own bot to its own channels. `slackBindings` maps a Slack entry the
Automation lists to that Automation's own bot token and channel list:

```yaml
automations:
  - id: weekly-report # the Cursor Automation's id
    name: weekly-report
    owner: platform-team
    entries: [slack-write]
    write: []
    slackBindings:
      slack-write:
        key: {mount: gatehouse, path: vendors/slack-weekly-report, field: key}
        channels: [C0123456789] # the private channel the bot is invited to
```

The broker picks the binding from the Automation the run token proves, never
from anything the worker sends, and the worker keeps sending the entry's
placeholder. On that entry the binding's token replaces the entry's `key`, and
its `channels` replace the entry's `channel` values in `requestFields`: the
Automation reaches its own channels and none of the entry's, and every other
caller keeps the entry's default token and channels. The entry's paths, methods,
other request fields, tier, groups and screening still apply, so a binding
cannot reach a Slack method the entry does not list. A private channel works once
the bot is invited to it. Use a bot for that channel only, and bind it to a write
entry (such as one listing `/api/chat.postMessage`) when the Automation only
posts.

A Slack entry may leave out `key` and its `channel` field: then only Automations
with a binding reach it, and any other caller is refused (`credential_owner`)
before a key is read. A Slack entry with a `key` still lists its own channels.
Every request to a Slack entry is held to a channel list, the entry's or the
binding's, so a write never goes out without one.

Each token belongs to one binding. The catalog refuses a binding whose Vault
document is an entry's credential, another Automation's binding or `httpKeys`, or
a second binding of the same Automation. A tolerant load drops just the
Automations that share a document and keeps the rest, and a dropped block's
token stays reserved so no other block can take it over in the same version. A
binding's key lies under the key prefix on the entry's KV mount (any mount if
the entry has no key), its channels are channel IDs (`C...`), and an entry takes
`slackBindings` or `httpKeys` from one Automation, not both. `httpKeys` on a
Slack entry needs the entry's own channels.

`GATEHOUSE_CATALOG_AUTOMATION_KEYS_MAX` (default 100, at most 10000;
`validate --automation-keys-max`) caps how many `httpKeys` and `slackBindings`
one Automation lists together and how many channels one binding lists. The
checks are one pass over every binding, so a reload grows linearly: 20,000
Automations with their own bot load in about a quarter of a second on a developer
laptop in the package's scale test.

Signed rows name a binding's selection as `/automation`, as for `httpKeys`. A
401 or 403 from Slack invalidates only the binding's token. Deploy a broker that
reads `slackBindings` to every replica, and repin the validator, before a
catalog uses it: an older broker drops a block that carries it, and an older
validator or file-backed broker refuses the catalog. To roll back, remove every
binding and any Slack entry without a `key` first.

Pool workloads can take the same shape later: a binding keyed by pool name and
chosen from the pool's verified workload identity, under the same ownership
checks. Slack Socket Mode app tokens can join a binding the same way.

### A Claude owner's Automation

A scheduled Claude routine runs as the person who created it (`act.sub` is `user:<id>`), and its token names no routine or trigger. So on an automation pool, a block is keyed on that person, its owner: every Claude session the owner runs in the pool's Claude environment gets the block, and a person no block names gets nothing. Name the owner in the block's `claudeOwner`:

```yaml
automations:
  - id: nightly-report           # any short id; no Cursor run reaches this block
    name: nightly-report
    owner: security-team
    entries: [slack-bot, n8n]
    claudeOwner: alice@example.com   # one person's lower-case work email
```

The pool names its Claude environment (`ccpoolID: ccpool_...`) and lists a harness with `session-jwt` identity, requester `session-jwt` and mode `automation`, beside its Cursor one or alone. A Pod the spawn hook started with the `gatehouse.trmlabs.com/claude-account` annotation presents a Claude token, verified and pinned as on a person pool (environment, account annotation, Pod and owner pins). Then:

| Check | Refusal |
|---|---|
| The token names a person, by an email in `GATEHOUSE_RUNNER_PERSON_DOMAINS`; an `agent:` session or one without a work email gets nothing | `no_person` |
| A block's `claudeOwner` equals that email | `claude_owner_unlisted` |
| Above T0, the owner's directory account exists and is enabled (looked up as for a person, with no group checked) | `not_in_directory`, `account_disabled` |

From there the session is that block's, exactly as a Cursor Automation's run: its `entries`, `write` and `settings`, the `automation-<id>` branch segment, and `automation_not_granted` or `automation_read_only` past them. Its audit rows record `source` `CLAUDE_OWNER`, the block's id in `automation`, its `automationName` and `automationOwner`, and the owner's email as `requester`. It registers no subagents. A Cursor run token naming the block's id is refused (`automation_unlisted`), so the two vendors never share a block. `claudeOwner` names one person, and one person owns at most one block; a block with `tokenSHA256`, `gumloop`, `googleServiceAccount`, `signedToken`, `cursorServiceAccount` or `subagents` cannot set it, and a tolerant load drops both blocks that name one owner. Every session the owner runs in that environment gets the block, interactive ones included, so use the environment for routines only. The catalog refuses an automation pool whose `ccpoolID` any other pool also names, automation or not, and a tolerant load drops every such automation pool, its Cursor Automations included, and keeps the other pools. An entry that grants a dropped pool is dropped too, even when it also grants other pools, and so is every Automation block that names that entry. Blocks belong to the catalog, not to a pool, so an owner's block serves them on every automation pool with a Claude harness, each on its own environment. Who may run sessions in the environment is set in the Claude console, so adding an owner is a catalog block plus that membership. The block decides access up to T1, so it keeps working while the owner changes team; the T2 gate is the entry's groups, which the owner must be in (`not_entitled` otherwise). Remove an owner's block when they leave the team that runs it. Above T0 it stops as soon as the directory disables the owner's account, and at every tier when the block is removed or the owner can no longer run sessions in the environment.

Deploy a broker that reads these fields to every replica, and repin the validator, before the pool names a `ccpoolID` or a Claude automation harness, not only before a block carries `claudeOwner`: an older broker refuses a `ccpoolID` on an automation pool, so its tolerant load drops the whole pool and every Cursor Automation on it, and an older validator refuses the catalog. Before rolling back to an older broker, remove `claudeOwner`, the Claude automation harness and the pool's `ccpoolID`, and let every replica load that version.

### A Cursor service account's Automation

A program that starts Cursor agents through the API or the Agent SDK gets no `automation_id`: to Cursor the run is just an agent the API key's owner started, and the run token's `sub` names that owner. So on an automation pool, a block can name a Cursor service account, and every run started with that account's key gets the block:

```yaml
automations:
  - id: ciao-b2b                 # any short id; no run token reaches this block by id
    name: ciao-b2b
    owner: devex-team
    entries: [b2b-repo, b2b-github]
    write: [b2b-repo, b2b-github]
    cursorServiceAccount: sa-1234  # the service account's id, without the service_account: prefix
```

The run token is verified and pinned exactly as for an Automation's run (configured team, audience, run, Pod and owner pins). Then:

| Check | Refusal |
|---|---|
| `sub` is `service_account:<id>`, `source` is `API` and there is no `automation_id`; a person's own API key never reaches a block | `not_automation` |
| A block's `cursorServiceAccount` equals that id | `not_automation` |

From there the run is that block's, exactly as a Cursor Automation's run: its `entries`, `write` and `settings`, the `automation-<id>` branch segment, and `automation_not_granted` or `automation_read_only` past them. Its audit rows record `source` `CURSOR_SERVICE_ACCOUNT`, the block's id in `automation`, its `automationName` and `automationOwner`, and `service_account:<id>` as `requester`. It registers no subagents. A run token naming the block's id is refused (`automation_unlisted`), and a run carrying an `automation_id` is decided as an Automation's run, whatever its `sub`. A run an Automation's run registered as its subagent stays that Automation's, even when its account names a block, and while the registry cannot be read such a run is refused (`subagent_unavailable`). An unlisted account's run is refused `not_automation`, as an unregistered subagent is, since the broker cannot tell the two apart. On a pool where any block sets `subagents`, a Pod's first requests wait up to two minutes for a parent to register the run before the Pod is served as the block, because a subagent's clone can arrive before its parent and the broker cannot tell it from an API run; the choice is then pinned for the Pod, so later requests do not wait. `cursorServiceAccount` names one account, and one account belongs to at most one block; a block with `tokenSHA256`, `gumloop`, `googleServiceAccount`, `signedToken`, `claudeOwner` or `subagents` cannot set it, and a tolerant load drops both blocks that name one account.

Whoever holds the account's key can start runs with the block's access, the same trust as whoever can edit an Automation. Create one service account for each block, never name a shared one such as the account Cursor runs Slack, Linear or GitHub agents or Automations under, keep the key in Vault or a protected CI secret, and have the block's owning team rotate it. To stop the agent, remove its block or revoke the key in Cursor.

Deploy a broker that reads `cursorServiceAccount` to every replica, and repin the validator, before any block carries it: an older broker's tolerant load drops a block with the field, and an older validator refuses the catalog. Before rolling back, remove the field from every block and let every replica load that version.

### Plain settings for an Automation's runs

An Automation's runs often need configuration that is not a credential, such as an API's base URL or the ids of its own agents. A vendor's secret sync could deliver it, but it copies every team secret onto the worker, so Gatehouse workers never turn it on. Instead the Automation's block lists `settings`, and its runs get them as environment variables in the agent's shells:

```yaml
automations:
  - id: <automation_id from the run token>
    name: explorer
    owner: platform-team
    entries: [tracker]
    settings:
      API_BASE: https://api.example.com/v1
      AGENT_USER_IDS: explorer-agent
```

The worker's sidecar (relay setting `automationSettings`) asks the broker once the run's identity socket or session file is up, and writes the answer as `export` lines to a file in a directory the worker mounts read-only. The worker points `BASH_ENV` at a loader that reads the file, so every non-interactive bash the agent runs has the settings before its first command. The broker answers `GET /v1/automation-settings` on the listener the sidecar already reaches it on, with the same Pod proof as a CONNECT and the run's token, and resolves the requester exactly as for a request through the proxy: the token must be for the run the live Pod was started for, pinned to that Pod, and the Pod to one run owner. Nothing in the request names an Automation, so a worker reads only its own run's settings. A requester that is not an Automation, on any pool, gets an empty set. Any refusal is a bare 403, with its reason in the audit row. Each answer writes an `automation_settings` audit row naming the settings served, never a value.

Settings are never secrets, and the catalog refuses anything that looks like one. A tolerant load leaves that Automation out, so its runs are refused until the block is fixed:

| Refused | Why |
|---|---|
| A name with `TOKEN`, `KEY`, `SECRET`, `PASSWORD`, `PASSWD`, `CREDENTIAL` or `PRIVATE` in it, in any case | It reads as a credential's. A credential stays in Vault, behind a placeholder |
| A value holding `__vault_`, in any case | A placeholder belongs only in a request through the broker |
| A value shaped like a credential: a PEM block, a GitHub, Slack, AWS or API key, a JWT, or a URL carrying a password | The same |
| A name the shell, the worker's runtime or Gatehouse sets, or one that changes how programs run: `PATH`, `HOME`, `USER`, `SHELL`, `ENV`, `BASH_ENV`, `IFS`, `PS1` to `PS4`, `PROMPT_COMMAND`, `TMPDIR`, `NODE_OPTIONS`, the CA bundle and interpreter path variables, the Go toolchain's (`GOFLAGS`, `GOPROXY`, `GOPRIVATE`, `GONOSUMDB`, `GOINSECURE` and the like), `PERLLIB`, any name ending `_PROXY`, and any name starting `GATEHOUSE_`, `AGENT_VAULT_`, `CURSOR_`, `BASH_`, `LD_`, `DYLD_`, `GIT_`, `SSL_`, `KUBERNETES_`, `PIP_`, `UV_`, `NPM_CONFIG_`, `NODE_TLS_`, `XDG_` or `PYTHON`, in any case | A setting only adds configuration; it never redirects traffic, trust or code |
| A name that is not letters, digits and `_`, starts with a digit or is over 128 characters, or a value with a control character such as a newline | Each setting is one shell variable on one line |
| More than `AGENT_VAULT_CATALOG_SETTINGS_MAX_BYTES` bytes of names and values together (default 65536, at most 1048576; `validate --settings-max-bytes`) | The values become a process's environment |

The sidecar's `automationSettings` takes `file` (absolute, in a directory of its own), `waitSeconds` (default 180, at most 3600) and `refreshSeconds` (default 300, 30 to 86400). The file is replaced whole each time (written beside it, then renamed), so a shell reads the old file or the new one. It exists within `waitSeconds` of the sidecar starting, so a shell waiting for it waits no longer: without the broker's answer by then, or when the broker refuses the run, the file sets nothing and prints one line on stderr saying the settings are unavailable, and the sidecar keeps asking (after a failure within 30 seconds, after a refusal at the next refresh); a later answer replaces it. The sidecar asks again every `refreshSeconds`, so a catalog change reaches shells started after it. It logs `settings_written` with the names and how long after it started, `settings_refused`, `settings_unavailable` and `settings_wait_expired`, never a value. Only a sidecar that relays a run's token, a Cursor worker's (`sessionSocketDir`) or a Claude runner's (`sessionFile`), accepts the setting, and an older relay refuses a configuration that has it, so update the relay image and its configuration together.

Deploy a broker that reads `settings` to every replica, and repin the catalog validator, before any block carries it. An older broker reading Vault drops a block with a field it does not know, so that Automation is refused, and an older validator refuses the whole catalog. A catalog without `settings` behaves the same on either broker. Before rolling back to an older broker, remove `settings` from every block and let every replica load that version.

### A finished run's transcripts

Cursor keeps an agent's transcripts on the worker's own disk, so they go when the worker Pod does. A broker with `GATEHOUSE_RUN_TRANSCRIPT_BUCKET` keeps them; it also needs `GATEHOUSE_MITM_PROXY_PROTOCOL` and a workload identity file, and refuses to start without them. The worker's sidecar (relay setting `transcripts`) reads the worker's Cursor projects directory, mounted read-only, when it is told to stop; a relay that exits on its own sends nothing. Kubernetes stops a native sidecar only after the worker container has exited. The sidecar sends every regular file under an `agent-transcripts` directory as one gzip-compressed tar to `POST /v1/run-transcripts`, with the Pod proof alone: the worker is gone, so no run token can be minted. Links and every other file stay behind.

The broker admits that request only from a pool Pod whose worker container has exited: the same token, address, owner and image checks as a CONNECT, without the Pod's lifetime, and a Pod being deleted still counts. A completed Pod (phase `Succeeded` or `Failed`) does not: its address may already belong to another Pod. Kubernetes keeps the phase `Running` until the sidecar itself stops. It stores the body as `<run>/<pod-uid>.tar.gz`, where the run is the `bc-` id the live Pod was started for. Nothing in the request names a run, so a Pod can store only its own. A second upload for the same Pod answers 409 and leaves the first. Each object has a `run_transcript` audit row naming the run, Pod and pool: outcome `stored`, or `already_stored` when a retry after a lost answer finds the object already written. A refusal is a `denied` row with operation `run.transcripts`. Neither the broker nor the sidecar logs any transcript content. Transcripts can hold database results, so keep the bucket readable by the security team alone.

The sidecar's `transcripts` takes `dir` (absolute), `maxBytes` (default 32 MiB, at most 64 MiB, the broker's default limit; a file that would pass it is left out and counted as `tooLarge`, an entry it cannot read as `skipped`, and an archive over 64 MiB is not sent) and `timeoutSeconds` (default 20, at most 300; keep it inside the Pod's termination grace period). It streams the archive rather than holding it in memory, so the relay's memory limit need not grow. Reading the files counts against the timeout. It retries a 503, 429 or 403 (the broker can read the worker as running for a moment after it exits) until the timeout, and logs `transcripts_stored` with file and byte counts, a warning `transcripts_partial` (stored, but files left out for size) or `transcripts_too_large` (every transcript was over the limit, so nothing was sent), `transcripts_none` (nothing to keep), `transcripts_refused` and `transcripts_not_stored`. Only a Cursor worker's sidecar (`sessionSocketDir`) accepts the setting, and an older relay refuses a configuration that has it, so update the relay image and its configuration together.

### An Automation's subagents

An Automation's run may start subagents. Each is a Cursor run of its own, with its own `bc-` id, on its own worker Pod, and its first request is usually the clone of its repository. Cursor's token for a subagent's run names no Automation and nothing about the run that started it, so on its own it is refused (`not_automation`). The parent proves the link instead: its run registers each subagent's run with the broker, and the subagent's run is then served as the same Automation, with exactly that Automation's block (its `entries` and `write`), while the parent's run is live.

An Automation opts in with `subagents`, the most subagent runs one of its runs may register (1 to 10,000). Without it, its runs register none. A block with `tokenSHA256` cannot set it: a static-token agent has no run to vouch for. Nor can a block with `cursorServiceAccount`: every run its account starts through the API already gets the block.

To register a subagent, the parent's run sends `POST https://subagents.gatehouse.invalid/v1/subagents/<bc- id>`, with no body, through the same proxy as every other request, as soon as it learns the subagent's id. The host is the broker's own on a pool that decides per Automation and is under `.invalid`, so nothing on it goes upstream. A run registers each subagent once; a repeat by the same run is accepted. The answer is JSON naming the subagent's `run`, the `parentRun`, the `automation` and when the registration `expires`: the parent Pod's deadline.

```sh
curl -sS -X POST --proxy "$GATEHOUSE_HTTPS_PROXY" --cacert "$GATEHOUSE_CA_FILE" \
  "https://subagents.gatehouse.invalid/v1/subagents/$SUBAGENT_ID"
```

| Check, at registration | Refusal |
|---|---|
| The caller is a listed Automation's own run, verified by its run token on its own Pod, as for any request | the usual refusal, such as `not_automation` |
| The caller is not itself a subagent | `subagent_nested` |
| The Automation's block sets `subagents` | `subagents_not_granted` |
| The id is a `bc-` run id other than the caller's | `request_shape` |
| No other run registered it first | `subagent_taken` |
| The caller has registered fewer subagents than its block allows | `subagent_limit` |

| Check, on each of the subagent's requests | Refusal |
|---|---|
| Its run is registered (the request waits for it, below) | `not_automation` |
| Its token's owner (`sub`) and team equal the parent's, it is on the parent's pool, and it names no other Automation | `subagent_mismatch` |
| The Automation is still listed and still sets `subagents` | `automation_unlisted` or `subagents_not_granted` |
| The parent's Pod has not reached its deadline and, read live from its cluster, is the same Running Pod with its worker container running and still serving the parent's run | `subagent_parent_gone` |

The subagent's token is verified as any run's is, with the run, Pod and run owner pins. Every replica reads the same registrations from the broker's store, and a registry the broker cannot read or write is refused as `subagent_unavailable` (503 with `Retry-After`). A subagent's clone can arrive before its parent has registered it, so a run's Pod waits for the registration from its first request, up to `AGENT_VAULT_SUBAGENT_WAIT_SECONDS` (default 120, at most 600) when the pool has an Automation that sets `subagents`; after that its requests are decided at once.

The link holds because the parent vouches for it, not because Cursor states it. A parent can lend its grant only to a run of the same Cursor owner and team, on the same pool, while the parent's own run is live, and never more than its own block. A parent whose agent is misled can lend the grant to another such run, which could then do what the parent itself could.

Every row also records `user`, `agentIdentity` and `workloadIdentity` as described in the signed audit doc, each only when verified. Every row from a verified Cursor run records `run`, the run's `cloud_agent_id`. A subagent's rows also record `parentRun`, the registering run, and name the Automation in `automation`, `automationName` and `automationOwner`; `source` stays what the subagent's own token said. A registration's rows (`binding: subagents`, `operation: subagent.register`) name the registering run in `run` and the subagent's run in `path`.

Deploy a broker that reads `subagents` to every replica before any block sets it: an older broker reading Vault drops a block with a field it does not know, and one started on a catalog file refuses the whole catalog, as for `write`.

### Who an agent-sandbox Pod names

A `proxy-attested` harness with requester `pod-annotation` and an `attested-person` pool take the person from the shared proxy's attestation. For a namespace listed in the proxy's `requesterNamespaces`, the proxy reads the agent Pod's `gatehouse.trmlabs.com/requester` annotation and attests it as `requester`. Admission policy sets that annotation to the login of whoever created the Sandbox and freezes it, and the controller copies it onto the Pod. The proxy admits no Pod there without one, and ends an open connection if it changes.

The person is that login, looked up as the Entra user principal name, when its domain is listed in `AGENT_VAULT_SANDBOX_PERSON_DOMAINS`. A login in another domain names no person and gets T0 only. With no domains configured, every request on such a pool is refused (`requester_unverifiable`). A person-mode pool whose attestation carries no requester is refused (`requester_missing`). A requester attested for any other pool, pool-mode agent-sandbox namespaces included, is refused (`requester_unexpected`), so a proxy fault cannot lend a person to a pool.

## Validation

`agent-vault broker-catalog validate catalog.yaml --require-pools --environment staging --allowed-host-suffix .example.com` runs the broker's own parser (`--environment` is required when the catalog has database entries, and `--image-registry`, which defaults to `AGENT_VAULT_IMAGE_REGISTRY`, when a harness names an `imagePrefix`). It checks the schema, exact hosts with no wildcards or IP addresses, unique routes, methods, key locations and pool grants, and keeps every host inside the allowed domains. Run it in CI before the catalog is written to Vault. For CI without access to this repository, `Dockerfile.catalog-validator` builds the same command into a small image (glibc base with a shell, so it can serve as a CI job container), at the broker's reviewed commit; pin it by digest.

## Egress

The broker's network policy allows the approved data-plane ranges once. Inside the broker, `AGENT_VAULT_EGRESS_RANGES` (comma-separated CIDRs) confines every resolved destination address to those ranges, public or private. An unparseable value allows nothing. A destination is reachable only when its host is in the catalog and its address is in these ranges. A new database in an existing range needs no network change. Only a new range needs a second change, in the broker's network policy.

For hosts whose addresses move (a SaaS API behind a CDN), `AGENT_VAULT_EGRESS_RANGES_FILE` names a file of single addresses (one per line, or comma or space separated, `#` comments) that also count as egress ranges. The broker re-reads it at most every 5 seconds, so a job that resolves the catalog's host names can keep it current without a restart or an address in the deployment's configuration. A missing file adds nothing until the first good read, and the broker logs one warning naming its path, so a mistyped path shows; a file with no address, or with anything but single addresses (a range, a name), is refused whole and the last good set stays. After a good read, removing or emptying the file revokes nothing while the broker runs: revoke by writing a shorter list. To revoke every address, empty the file and restart the broker, which reads it fresh. Replace the file atomically (write a temporary file and rename it; a Kubernetes ConfigMap mounted as a directory does, but a `subPath` mount never receives updates), since the broker cannot tell a file cut off mid-write from a whole one. Setting only the file confines egress to it. The private and metadata blocks apply to these addresses as to every other. As with a new range, the broker's network policy must also admit them.

## One secret per entry

Under `AGENT_VAULT_CATALOG_VAULT_PREFIX=<mount>/<prefix>`:

| Secret | Field | Holds |
|---|---|---|
| `<prefix>/head` | `catalog` | The catalog document without `entries`, for example the `pools` list. |
| `<prefix>/head` | `entries_sha256` | SHA-256, lowercase hex, over every entry in byte order of name: the name, a newline, the stored entry JSON, a newline. |
| `<prefix>/head` | `entries_names` | Optional. The entry names, as a JSON array (or a string holding one). When present, the broker reads and digests only these entries, so a stray document under `entries/` (one a cancelled apply left behind) is ignored instead of failing every reload. Without it, the broker lists `entries/` as before. |
| `<prefix>/entries/<name>` | `entry` | One entry's JSON. Its `name` must equal `<name>`. |
| `<prefix>/head` | `automations_buckets` | Optional. Bucket name to the SHA-256, lowercase hex, of that bucket's stored `automations` field, as a JSON object (or a string holding one). When present, the head's `catalog` must not carry `automations`; without it, the head's `catalog` may carry them, bounded by the size limit for one secret. |
| `<prefix>/automations/<bucket>` | `automations` | A string holding a JSON array of Automations (Terraform's `jsonencode` of the list); the head's digest is over that string. Put each in a bucket by a hash of its id (for example the first byte of its SHA-256, 256 buckets), so one change rewrites one bucket. |

Write every changed entry first and the head last. The head's KV version is the catalog version: each poll reads only the head, and reads every entry only when that version changes. Buckets are read incrementally: a new head rereads only the buckets whose digest changed, so changing one Automation costs the head, the entries and one bucket. Write changed buckets before the head. If the entries read do not hash to the head's digest, because an apply is part way through, the broker logs `broker catalog version rejected`, keeps the last good catalog and tries again at the next poll. A head that carries `entries` is refused. An entry whose current version is deleted or destroyed is out of the catalog, so removing an entry needs no metadata cleanup; leave it out of the digest.

A broker that predates Automations knows neither the `cursor-automation` identity nor the `automation` mode. Reading Vault, it drops a `cursor-automation` pool as an unknown identity, with its harness and every entry that grants the pool, including an entry the pool shares with person pools, so those people lose that entry too. A file catalog, and a catalog validator pinned to an older commit, refuse the whole catalog. An older broker also refuses any catalog document that carries `automations`, including the copy the broker stores for a Vault outage. A new broker puts bucketed Automations in that stored copy whether or not any pool uses them. An older broker also drops a pool that sets `automationRunsAsPerson`, as an unknown field, with every entry that grants it. So deploy a broker that reads them to every replica, and repin the catalog validator, before the catalog gets its first `cursor-automation` pool, `automation` harness, Automation or `automationRunsAsPerson`, and write Automations only in buckets: an older broker reading Vault ignores `automations_buckets`. An earlier broker that decides an Automation on its owner's account accepts only an email `owner`: it drops an Automation whose `owner` names a team, and a catalog validator pinned to that commit refuses the catalog. Name owners by team only after every replica, and the validator, run a broker that reads them. Until every replica runs this broker, an older replica still refuses a run that is not the owner's or names no person; before rolling back to such a broker, set every owner back to an email. Once this broker is deployed, an Automation's run on a `cursor-session` pool is refused until that pool sets `automationRunsAsPerson`, which can be written only after every replica runs this broker. To roll back, first remove every `cursor-automation` pool, `automation` harness, Automation and `automationRunsAsPerson` from the catalog (an older broker serves none of them anyway) and let every replica load that version. Rolling back is then safe while Vault answers, because an older replica's first load rewrites the stored copy; one that starts during a Vault outage before then cannot read the copy and refuses every destination until Vault answers.

## When a catalog is bad or Vault is down

One bad input never stops the broker or freezes the catalog, and nothing fails open:

| Event | What the broker does |
|---|---|
| One entry fails validation (an unknown field from a newer format, a bad host, grant or tier) | Leaves that entry out and logs `broker catalog part left out` with the version, kind, name and reason. The rest of the version applies, so removals in it take effect. The left-out entry is unreachable. |
| Entries conflict (a duplicate name, a route two entries share in one pool (header entries may share a route across pools; other kinds may not), a shared host, test user or repository, entries on one host and port that disagree on `http2`, or a `github-api` entry's pull request prefix on a push prefix, in any `git` entry listing the repository, that a pool it reaches cannot push to, or on a `{requester}` one, or a repository listed by two `git` entries when either gives it `{requester}` push prefixes) | Leaves every entry in the conflict out; it never picks a winner. |
| A pool or harness fails validation or conflicts | Leaves it out with every entry that grants that pool. When the catalog lists harnesses, a pool left without one is left out too, so the harness check is never switched off. |
| The document cannot be decoded at all (truncated, or a new top-level section) | Logs `broker catalog version rejected` and keeps the last good catalog. |
| Vault cannot serve the catalog at startup | Starts from the last version this store accepted (each accepted version is kept in the `broker_catalog` table) and reloads from Vault when it answers. With no stored copy, it starts with an empty catalog that refuses everything, reports `catalog` not ready on `GET /readyz`, and loads the first version Vault serves. A reload that fails later keeps the last good catalog and stays ready. |
| The Vault login or audit key read fails at startup, or during a restart | When the deployment needs Vault (the credential proxy, the database broker with its postgres listener, or a Vault-held catalog is configured; the audit chain counts only through those), starts unready and retries with backoff capped at 10 s until Vault answers, never exiting for a Vault outage. While it waits, `GET /health` answers 200 (so a liveness probe does not restart it) and `GET /readyz` answers 503 `waiting for vault`; no request is served until the login, audit key and catalog are loaded. After `AGENT_VAULT_STARTUP_RETRY_SECONDS` (default 120) the retries log at error level, `startup step still failing after the retry window; staying unready and retrying`. `0` tries once and exits. A deployment that does not need Vault gives up after the window and starts without a client, as before. A missing or invalid setting, or a Vault answer that waiting cannot fix (a 400, 403 or 404, or a missing or malformed audit key), fails at once. Point the startup and liveness probes at `GET /health` and readiness at `GET /readyz`. |

Alert on `broker catalog part left out` and `broker catalog version rejected`. A stored copy is used only while Vault is unreachable, and every grant it holds still needs Vault at request time for its key or credential.

The broker's Vault policy needs `read` on `<mount>/data/<prefix>/head` and `<mount>/data/<prefix>/entries/*`, and `list` on `<mount>/metadata/<prefix>/entries`; with Automations in buckets, also `read` on `<mount>/data/<prefix>/automations/*`. Reads run 64 at a time; that sets reload speed, not how many entries the catalog may hold. The tests load 20,000 entries.
