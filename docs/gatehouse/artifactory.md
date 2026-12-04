# Artifactory package reads

A worker can install packages through a JFrog Artifactory repository without
holding any credential. The worker sends at most a placeholder. Gatehouse
proves its own Google identity to Artifactory, receives a short-lived token and
adds it to the request. Artifactory's own policies, such as curation and
vulnerability scanning, still decide what may be installed.

Entries are read-only by construction. The broker forwards `GET` and `HEAD`
only, and only under the path prefixes the entry lists. Any other method, or a
path outside those prefixes, is refused and recorded like any other refusal.

## How the token is made

1. The broker mints a Google ID token for the entry's `serviceAccount`, with the entry's `audience`. This is the identity mode described in [Google Cloud tokens](gcp-tokens.md); the service account can be the broker's own.
2. The broker posts it to `https://<host>/access/api/v1/oidc/token` as a token exchange for the OIDC integration named `providerName`. `tokenAudience`, when set, is the audience asked of the Artifactory token.
3. The Artifactory token is cached per entry and used until a minute is left. It is never kept longer than an hour, and a token that expires in under two minutes is refused.
4. A `401` from Artifactory drops that token if it is still the cached one, so the next request exchanges again. A `403` is Artifactory's own answer and keeps it.

The exchange never follows a redirect. Failures are logged with the failing step and no token. Concurrent requests share one exchange, failure included. If the Google token or the exchange fails, the request is refused with a
`token_unavailable` answer (503). The Google token is never sent to
Artifactory as a bearer, and nothing is sent without an Artifactory token.

## Catalog entry

```json
{"name": "npm-read", "kind": "artifactory", "host": "artifactory.example.com", "tier": "T0",
 "placeholder": "__vault_ARTIFACTORY__", "pools": ["claude"],
 "pathPrefixes": ["/artifactory/api/npm/npm-virtual/"],
 "artifactory": {"serviceAccount": "gatehouse-broker@example-project.iam.gserviceaccount.com",
                 "audience": "https://artifactory.example.com", "providerName": "gatehouse",
                 "address": "private.example.net"}}
```

- **Off until listed:** the broker builds its Google identity only when the catalog holds a `gcp` or `artifactory` entry. No entry, no exchange.
- **Tier:** unlike `gcp` entries, an `artifactory` entry may be T0, so a pool with no person behind it can install packages. T1 and T2 work as for any entry.
- **Methods:** leave `methods` unset. Listing anything but `GET` and `HEAD` is refused when the catalog loads, and the broker enforces read-only in code whatever the entry says.
- **Paths:** `pathPrefixes` is required. Each starts and ends with `/`, for example one virtual repository.
- **Host:** the Artifactory host. A Google host is refused. The `audience` must be an `https` URL naming this same host, so the ID token cannot be replayed at another service.
- **Path prefixes:** repository content only, as `/artifactory/api/<npm|pypi|go|maven|gradle>/<repo>/` or `/artifactory/<repo>/`. Anything else is refused at load, including `/ui/`, `/xray/`, `/mc/`, `/access/`, `/artifactory/api/v2/`, `/artifactory/api/plugins/`, a repository named `api`, and any `auth` segment. Npm package metadata (`<pkg>`, `@scope/<pkg>`) is allowed only under `/artifactory/api/npm/`.
- **Allowed requests:** inside a prefix only repository reads pass: npm package metadata (`<pkg>`, `@scope/<pkg>`), npm version metadata as Corepack and `npm view <pkg>@<version>` fetch it (`<pkg>/<version>` or `@scope/<pkg>/<version>`, where the version is an exact semver or a dist-tag of letters, digits and `-`, under `/artifactory/api/npm/` only), and tarballs (`<pkg>/-/<file>.tgz`, and Artifactory's scoped form `@scope/<pkg>/-/@scope/<pkg>-<version>.tgz`), Artifactory's redirect for a package a remote repository hosts (`download/@scope/<pkg>/<version>/<40 hex sha1>`, npm only), pypi `simple/` pages, pypi wheel core metadata (`<wheel>.whl.metadata`, under `/artifactory/api/pypi/` only), Go proxy routes (`@v/list`, `@v/<version>.info`, `.mod`, `.zip`, `@latest`), Go checksum database reads at the repository root (`latest`, `lookup/<module>@<version>`, and `tile/<H>/<L or data>/<N>` with an optional `.p/<W>`, for example under `golang-sumdb-remote`, used as `GOSUMDB="sum.golang.org <host>/artifactory/golang-sumdb-remote"`), `maven-metadata.xml`, and package archives (`.whl`, `.tar.gz`, `.tgz`, `.zip`, `.egg`, `.jar`, `.pom`, `.module`, `.aar`, `.war`) with their checksum and signature files. Everything else, including npm login, token, `auth` and search routes, is refused with `path_shape`. `api` and `auth` are refused as the first segment after the repository, where Artifactory's own routes sit, and allowed deeper as package or module names (`@scope/api`, `google.golang.org/api`), including in archive paths (`<pkg>/auth/<file>.tgz`). A segment starting with `-`, `_` or `.` is refused at every depth, including a tarball file name; the only exception is the npm tarball `-` separator. Go module path elements starting with `_` or `-` are legal in Go but refused here. An encoded slash (`%2f`) is refused with `request_shape` (400) except once inside an `@scope` segment, as npm sends `@scope%2f<pkg>`. A request with any query string, even a bare `?`, is refused with `query` (400) before a token is minted, because package reads send none. Docker registries are not supported.
- **Address:** optional `address`, an IP or host with an optional port, for a private endpoint with no DNS record. The broker connects there for both the token exchange and the reads, while the Host header, TLS server name and certificate check keep using `host`. The certificate must name `host`; a mismatch refuses the request and sends nothing. Artifactory entries on one host and port must name the same address, and a changed address takes effect once idle connections expire (up to 90 seconds). The broker's usual egress checks still apply to the address.
- **Forwarded headers:** `Accept`, `User-Agent`, `Npm-Command`, `Pip-Cache-Control`, `If-None-Match` and `If-Modified-Since` pass, plus any `forwardHeaders` the entry lists. `Range` and `If-Range` are never forwarded. The worker's `Authorization` must be absent, `Bearer <placeholder>`, or a Basic pair with any user and the placeholder as the password (pip, Go, Maven and Gradle send that form). Anything else is refused, and the broker always sends its own Bearer token.
- **Responses:** every response is screened for the Artifactory token, and `maxResponseBytes` defaults to 1 GiB.

## Artifactory and Google Cloud setup

1. Create an OIDC integration in Artifactory named `providerName`, with the Google issuer. Its audience is the entry's `audience`.
2. Add an identity mapping that accepts only the service account's email claim and grants a token read access to the repositories the entry lists, nothing else.
3. Grant the broker's service account `roles/iam.serviceAccountOpenIdTokenCreator` on `serviceAccount` alone. When they are the same account, the grant is on itself.

## Worker setup

Give the package manager the placeholder as its token and send HTTPS through
the Gatehouse sidecar, as in [Google Cloud tokens](gcp-tokens.md#worker-setup).
For npm, set the registry to the entry's repository URL and `_authToken` to the
placeholder. For pip, Go, Maven and Gradle, use any user name and the placeholder as the password.
