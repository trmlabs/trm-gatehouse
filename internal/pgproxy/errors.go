package pgproxy

import (
	"errors"

	"github.com/Infisical/agent-vault/internal/brokercore"
	"github.com/Infisical/agent-vault/internal/decoy"
)

var (
	// errCancelRequest is returned when the agent opens a Postgres CancelRequest
	// rather than a normal startup. The broker routes it using its session capability.
	errCancelRequest = errors.New("pgproxy: cancel request")
	// errMissingToken is returned when the agent presents an empty password. The
	// Agent Vault token is required to establish the vault scope.
	errMissingToken = errors.New("pgproxy: missing agent token")
)

const outcomeDecoy = "decoy_credential"

// It carries the decoy's label and surface, never the password.
type decoyError struct{ match decoy.Match }

func (e *decoyError) Error() string { return "pgproxy: decoy credential presented" }

const (
	outcomeStoreUnavailable = "store_unavailable"
	// sqlStateRetry is cannot_connect_now, the code PostgreSQL gives a login it cannot take yet.
	sqlStateRetry = "57P03"
	messageRetry  = "Agent Vault: could not confirm access just now; retry shortly"
)

// unansweredError is an identity check that got no answer, so the login is worth retrying.
type unansweredError struct{ err error }

func (e *unansweredError) Error() string { return "identity check unanswered: " + e.err.Error() }
func (e *unansweredError) Unwrap() error { return e.err }

// retryable reports a failed check that was an outage, not a refusal.
func retryable(err error) bool {
	return err != nil && (brokercore.DenialUnavailable(err) || brokercore.StoreUnavailable(err))
}

// refusalOutcome is the audit outcome for a login refused as transient or not.
func refusalOutcome(transient bool, outcome string) string {
	if transient {
		return outcomeStoreUnavailable
	}
	return outcome
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
