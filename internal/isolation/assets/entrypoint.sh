#!/bin/bash
# Runs as root (from tini/--init), sets up egress, drops to unprivileged
# claude user via gosu. gosu (not sudo) keeps signals + TTY clean.
set -euo pipefail

if [ "${GATEHOUSE_NO_FIREWALL:-${AGENT_VAULT_NO_FIREWALL:-0}}" = "1" ]; then
  echo "agent-vault: WARNING --no-firewall active, egress UNRESTRICTED" >&2
else
  /usr/local/sbin/init-firewall.sh
fi

# Install the MITM CA into the system trust store for clients that ignore SSL_CERT_FILE and similar variables.
cp /etc/agent-vault/ca.pem /usr/local/share/ca-certificates/agent-vault-mitm.crt
update-ca-certificates >/dev/null

# Remap the claude user's UID/GID to the invoking user so writes through a --share-agent-dir bind mount land correctly.
if [ -n "${HOST_UID:-}" ] && [ -n "${HOST_GID:-}" ]; then
  groupmod -g "$HOST_GID" claude
  usermod  -u "$HOST_UID" claude
  chown "$HOST_UID:$HOST_GID" /home/claude
fi

# Strip the internal plumbing vars so claude's env is clean.
unset VAULT_HTTP_PORT VAULT_MITM_PORT GATEHOUSE_NO_FIREWALL AGENT_VAULT_NO_FIREWALL HOST_UID HOST_GID

exec gosu claude "$@"
