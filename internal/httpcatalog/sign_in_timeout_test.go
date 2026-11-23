package httpcatalog

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
)

type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "tls handshake timeout" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return true }

type deadlineTransport struct{ err error }

func (d deadlineTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, d.err }

func TestSignInDeadlineReportsTimeoutStage(t *testing.T) {
	for cause, err := range map[string]error{"deadline": context.DeadlineExceeded, "net timeout": timeoutNetError{}} {
		testSignInTimeout(t, cause, &http.Client{Transport: deadlineTransport{err}})
	}
}

func testSignInTimeout(t *testing.T, cause string, client *http.Client) {
	for name, tc := range map[string]struct {
		keys  *Keys
		entry func(*testing.T) *Entry
	}{
		"password realm": {&Keys{Vault: fieldVault{}}, func(t *testing.T) *Entry {
			c, _ := Parse([]byte(`{"entries":[` + browserEntryJSON("") + `]}`))
			return &c.Entries()[0]
		}},
		"automated auth": {&Keys{Vault: automatedVault{}}, automatedEntry},
	} {
		t.Run(cause+" "+name, func(t *testing.T) {
			failures := &signInFailures{}
			tokens := &Auth0Tokens{Keys: tc.keys, Client: client, AutomatedAuth: client, SignInFailed: failures.record}
			if _, err := tokens.Token(context.Background(), tc.entry(t)); !errors.Is(err, ErrBrowserLogin) {
				t.Fatalf("err=%v", err)
			}
			if !reflect.DeepEqual(failures.rows, []string{"staging-app timeout 0"}) {
				t.Fatalf("reported %v", failures.rows)
			}
		})
	}
}
