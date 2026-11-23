package pgproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"time"
)

// sessionPreamble opens the line an in-Pod sidecar sends, inside its TLS stream and before the PostgreSQL
// startup it authors, to carry the Claude runner session token: "GHSESS1 <token>\n".
const sessionPreamble = "GHSESS1 "

// attestationPreamble opens the line a shared proxy sends first, carrying its attestation of the agent Pod:
// "GHATTS1 <attestation>\n".
const attestationPreamble = "GHATTS1 "

// maxSessionBytes bounds each preamble line before authentication. The
// caller's startup deadline bounds how long it may take to arrive.
const maxSessionBytes = 8 * 1024

var errSessionPreamble = errors.New("malformed session preamble")

// readSessionPreamble returns the relayed session token and attestation (each empty when none) and a reader
// that yields the rest of the stream, including any bytes read while looking for a preamble.
func readSessionPreamble(conn net.Conn) (string, string, io.Reader, error) {
	head := make([]byte, len(sessionPreamble))
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", "", nil, err
	}
	attestation := ""
	if string(head) == attestationPreamble {
		line, err := readPreambleLine(conn)
		if err != nil {
			return "", "", nil, err
		}
		attestation = line
		if _, err := io.ReadFull(conn, head); err != nil {
			return "", "", nil, err
		}
	}
	if string(head) != sessionPreamble {
		return "", attestation, io.MultiReader(bytes.NewReader(head), conn), nil
	}
	session, err := readPreambleLine(conn)
	if err != nil {
		return "", "", nil, err
	}
	return session, attestation, conn, nil
}

// readPreambleLine reads one non-empty base64url line up to its newline.
func readPreambleLine(conn net.Conn) (string, error) {
	var token []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(conn, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			break
		}
		// A JWT or attestation is base64url and dots; anything else is not.
		if len(token) >= maxSessionBytes || !tokenByte(one[0]) {
			return "", errSessionPreamble
		}
		token = append(token, one[0])
	}
	if len(token) == 0 {
		return "", errSessionPreamble
	}
	// The string copy lives for the session, because every recheck verifies it
	// again; the read buffer does not.
	line := string(token)
	clear(token)
	return line, nil
}

func tokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}

type sessionKey struct{}

// WithSession carries a connection's relayed runner session token to the
// DatabaseResolver, which verifies it on admission and at every recheck.
func WithSession(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, sessionKey{}, token)
}

// Session returns the relayed runner session token, or "".
func Session(ctx context.Context) string {
	token, _ := ctx.Value(sessionKey{}).(string)
	return token
}

// Requester is who stands behind a connection and the decision on its database, as the resolver established
// it for the audit trail.
type Requester struct {
	// Subject is the verified identity the audit row names: the person, the
	// agent, or for an Automation the person its run token names, if any.
	Kind, Subject, ObjectID, TokenSHA256 string
	Tier, Decision, Groups               string
	Department                           string // directory department, audit only
	CacheAgeSec                          int64
	// A Cursor run's source and Automation, and the catalog's name and
	// owner for a listed Automation; audit only.
	Source, Automation, AutomationName, AutomationOwner string
	// Run and ParentRun (the registering Automation run for a subagent) are for audit only.
	Run, ParentRun string
	// User and AgentIdentity are the person and agent the audit row names; audit only.
	User, AgentIdentity string
	// TokenID is a Claude session token's jti, audit only; NotAfter is when the run token expires, which ends the session.
	TokenID  string
	NotAfter time.Time
}

type requesterKey struct{}

// WithRequesterRecord returns a context in which RecordRequester fills r, as
// an admission does; a resolver's own tests use it to read what it records.
func WithRequesterRecord(ctx context.Context, r *Requester) context.Context {
	return context.WithValue(ctx, requesterKey{}, r)
}

// RecordRequester lets a resolver report the requester and decision for the
// connection's audit event. Outside an admission it does nothing.
func RecordRequester(ctx context.Context, r Requester) {
	if rec, ok := ctx.Value(requesterKey{}).(*Requester); ok && rec != nil {
		*rec = r
	}
}

// RefusedError is a resolver's authorization refusal: the database exists and the pool is granted it, but
// this requester may not use it.
type RefusedError struct{ Outcome string }

func (e *RefusedError) Error() string { return "not authorized: " + e.Outcome }

// Transient reports a refusal made because a dependency gave no answer, so the login is worth retrying.
func (e *RefusedError) Transient() bool {
	switch e.Outcome {
	case "entitlement_unavailable", "entitlement_rate_limited", "subagent_unavailable", "session_missing", "session_bind_unavailable":
		return true
	}
	return false
}

// sessionEnd is the earlier of a Pod's deadline and its run token's expiry, either of which may be zero.
func sessionEnd(deadline, token time.Time) time.Time {
	if deadline.IsZero() || (!token.IsZero() && token.Before(deadline)) {
		return token
	}
	return deadline
}
