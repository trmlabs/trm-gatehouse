#!/usr/bin/env bash
# Usage: verify-required.sh [unit|realvault]; with no argument it runs both, as the demo does.
set -euo pipefail
cd "$(dirname "$0")/../.."
for tool in go vault; do
  command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }
done
suite=${1:-all}
case "$suite" in all|unit|realvault) ;; *) echo "Unknown suite: $suite" >&2; exit 2 ;; esac
if [[ $suite != realvault ]]; then
  go test ./internal/brokercore/... ./internal/mitm/... ./internal/hashicorp/... ./internal/requestlog/... ./internal/workloadidentity/... -count=1
fi
if [[ $suite != unit ]]; then
  go test -tags realvault ./internal/mitm -run '^TestRealVault_HTTPAuthorization$' -count=1 -timeout 90s
  go test -tags realvault,credentialproxyacceptance ./internal/mitm -run '^TestRealVault_RequestTimeResolution$|^TestRealVault_StrictHTTPProfile$' -count=1 -v -timeout 90s
fi
