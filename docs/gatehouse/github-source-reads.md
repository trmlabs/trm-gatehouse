# Source-only GitHub reviews

Grant `source.read` to read Git objects and bounded commit history without pull request, Actions or deployment access. It uses an installation token with contents and metadata read only. The paired git entry must authorize both the pool and requester.

The object GET routes are `git/ref/heads/<branch>`, `git/commits/<sha>`, `git/trees/<sha>` and `git/blobs/<sha>`, below `/repos/<owner>/<repo>/`. A branch is one plain segment. Object IDs are full lower-case SHA-1 values. Among these routes, only trees accept a query: optional `recursive=1`, once. Other methods, queries and request bodies are refused. Callers remain responsible for complete-tree checks, object hashes and collection budgets.

Commit discovery also permits GET `commits/<sha>` without a query and GET `commits` with exactly four query fields: a full lower-case `sha`, a valid RFC 3339 UTC `since` ending in `Z`, `per_page` from 1 to 20 and `page` from 1 to 10000. Duplicate fields and other filters are refused. Responses contain source; paired-git authorization and contents-read tokens remain required. Clients must bound the time, responses and pages they consume.

## Limit an Automation on shared entries

An optional `github` map narrows the repositories and operations an Automation may use. It grants nothing its entries and pool do not already grant:

The map applies to `github-api` entries and their paired Git clone endpoints. Every Git repository at a paired endpoint is limited, including a repository listed only in a Git entry and not in any API entry. Repositories at unrelated Git endpoints retain their existing entry, pool and write checks. Repository names in the map apply across the configured GitHub API hosts; separate entry grants control which endpoints an Automation reaches.

```yaml
automations:
  - id: reviewed-automation-id
    name: source-review
    owner: platform-team
    entries: [repo-git, repo-api]
    write: []
    github:
      example-org/reviewed-app: [source.read, git.fetch]
```

Every other repository and operation, other reads included, is refused with `automation_github_scope` before a token is minted. `git.fetch` and `git.push` name smart-HTTP operations. API operation names use the existing vocabulary. `write` remains an independent requirement for writes. GraphQL needs `graphql` and its selected operations on a listed repository, checked before node lookup.

An omitted map preserves existing grants. A present map needs one to 100 lower-case repositories, each with distinct, known operations. Null, empty, duplicate-key or malformed maps are refused; tolerant loading drops that block.

## Rollout and rollback

Deploy this broker support and repin the catalog validator before applying `source.read` or `github`. An older broker drops an entry with an unknown operation and a block with an unknown field. Adding `source.read` to a shared entry too early can interrupt its other Automations.

Before rolling back the broker, remove the affected Automation blocks and `source.read` from shared entries, then let every replica load the catalog. Do not remove only `github` from a live block: omission restores its entry grants.

This broker change creates no credential, pool, repository installation or live grant. Catalog owners review and apply those separately.
