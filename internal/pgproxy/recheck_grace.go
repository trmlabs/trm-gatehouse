package pgproxy

import (
	"log/slog"
	"strconv"
	"time"

	"github.com/Infisical/agent-vault/internal/envcompat"
)

// maxRecheckGrace caps how long a session may outlive its last confirmation.
const maxRecheckGrace = 10 * time.Minute

// recheckGraceFromEnv reads GATEHOUSE_DB_RECHECK_GRACE_SECONDS.
func recheckGraceFromEnv(logger *slog.Logger) time.Duration {
	return parseRecheckGrace(envcompat.Getenv("GATEHOUSE_DB_RECHECK_GRACE_SECONDS"), logger)
}

// parseRecheckGrace reads seconds; unset, 0 or a bad value keeps the fail-closed default.
func parseRecheckGrace(raw string, logger *slog.Logger) time.Duration {
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || time.Duration(n)*time.Second > maxRecheckGrace {
		logger.Warn("pgproxy: GATEHOUSE_DB_RECHECK_GRACE_SECONDS must be 0 to 600; sessions fail closed on an unanswered recheck")
		return 0
	}
	return time.Duration(n) * time.Second
}
