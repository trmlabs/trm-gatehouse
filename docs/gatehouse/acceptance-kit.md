# Acceptance kit

`agent-vault acceptance` checks a running deployment from inside one of its workers and prints a verdict for each of four properties. It reuses the same behaviours the CI fixtures exercise: git through the broker with no token, a read-only catalog entry, and the signed audit rows. It takes everything about the deployment as flags, so it names no host, repository or account of its own.

## Run it

Run it as the worker, after the worker's proxy settings are in place. Export the audit rows afterwards if your sink does not write them to a file the worker can read, then point `--audit-file` at them.

```sh
agent-vault acceptance \
  --broker "$HTTPS_PROXY" --ca-file /path/to/broker-ca.pem --pool example-pool \
  --allowed-repo example-org/app --allowed-repo example-org/docs \
  --denied-repo example-org/private \
  --langfuse-base-url https://langfuse.example.com \
  --langfuse-header 'Authorization: Basic __vault_LANGFUSE__' \
  --audit-file ./audit-export.jsonl
```

Each check prints one line, `PASS name: reason` or `FAIL name: reason`. The command exits 1 if any check fails, and 0 only when all four pass. The flags are in the [CLI reference](../reference/cli.mdx).

## What each check does

| Check | Passes when | Fails when |
| --- | --- | --- |
| `repositories` | Every `--allowed-repo` clones through the broker with no credential, and `--denied-repo`, a repository that exists but is not in the catalog for the pool, does not clone and is answered with the broker's refusal header | An allowed repository does not clone, or the denied one clones or fails without a broker refusal |
| `no-credential` | The scan completes and no environment variable or file under `--scan-dir` holds a known credential shape (GitHub tokens, private keys, Langfuse secret keys, cloud access key ids), a `.git-credentials` or `.netrc` file with content, or a non-placeholder value in a variable named `*_TOKEN`, `*_SECRET`, `*_PASSWORD` or `*_API_KEY` | Any of those is found, or a scan directory cannot be read or the scan is cut short. The report names the variable or file and the kind of credential, never the value |
| `langfuse` | A GET of the read path returns 2xx and a POST to the write path is refused with a 4xx that carries the broker's refusal header, so an answer from Langfuse itself does not count | The read is not 2xx, or the write is anything but a broker 4xx refusal, including a transport error |
| `audit` | The export holds, since the run began, a completed `git.fetch` row for each allowed repository (matched on the exact repository) and at least two refusal rows from the same pods, each with a sequence number and MAC | A row is missing or has no sequence number or MAC, or a sequence number repeats within a chain |

The `audit` check proves the rows were retained and readable. It does not prove they are untampered: run `agent-vault audit verify` on the same export for that, as described in [signed audit](signed-audit.md).

## Notes

- Pick `--denied-repo` carefully. A repository that does not exist fails to clone for the wrong reason, so the check would pass without the broker refusing anything.
- The Langfuse headers are sent as given. Use the placeholder the catalog entry defines, never a real key.
- `--audit-wait` (default 30 seconds) lets a slow log sink catch up before the audit check gives up.
- The kit runs `git` from the worker's `PATH` with a throwaway home directory, so no worker git configuration or credential helper takes part in the clone checks.
