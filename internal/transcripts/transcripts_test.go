package transcripts

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func TestObjectNameTakesPlainIdentifiersOnly(t *testing.T) {
	if got := ObjectName("bc-0f3a", "pod-uid-1"); got != "bc-0f3a/pod-uid-1.tar.gz" {
		t.Fatalf("got %q", got)
	}
	for _, c := range [][2]string{{"", "pod"}, {"bc-1", ""}, {"../x", "pod"}, {"bc-1", "a/b"}, {"bc 1", "pod"}, {strings.Repeat("a", 129), "pod"}} {
		if got := ObjectName(c[0], c[1]); got != "" {
			t.Errorf("%q %q: got %q", c[0], c[1], got)
		}
	}
}

func TestValidBucketFollowsCloudStorageNaming(t *testing.T) {
	long := strings.Repeat("a", 63)
	for name, want := range map[string]bool{
		"abc": true, long: true, long + "a": false, long + "." + long: true, long + "a.b": false, "a..b": false,
		"ab": false, "Abc": false, "goog-x": false, "10.0.0.1": false, "a.-b": false, "a-.b": false, "a_b.c-d": true,
	} {
		if ValidBucket(name) != want {
			t.Errorf("%q: want %v", name, want)
		}
	}
}

func TestPutCreatesOnlyAndStreamsTheBody(t *testing.T) {
	var seen *http.Request
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		if r.URL.Query().Get("name") == "taken/pod.tar.gz" {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	s := &Store{Bucket: "transcripts-bucket", Tokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t0k"}), Client: srv.Client(), Endpoint: srv.URL}
	if err := s.Put(context.Background(), "bc-1/pod.tar.gz", strings.NewReader("archive-bytes-and-more"), 13); err != nil {
		t.Fatal(err)
	}
	q := seen.URL.Query()
	if seen.Method != http.MethodPost || seen.URL.Path != "/b/transcripts-bucket/o" || q.Get("ifGenerationMatch") != "0" || q.Get("uploadType") != "media" ||
		q.Get("name") != "bc-1/pod.tar.gz" || seen.Header.Get("Authorization") != "Bearer t0k" || seen.Header.Get("Content-Type") != ContentType || body != "archive-bytes" {
		t.Fatalf("request %s %s %v %q", seen.Method, seen.URL, seen.Header, body)
	}
	if err := s.Put(context.Background(), "taken/pod.tar.gz", strings.NewReader("x"), 1); !errors.Is(err, ErrExists) {
		t.Fatalf("existing object: %v", err)
	}
}

func TestPutFailsWithoutAToken(t *testing.T) {
	s := &Store{Bucket: "b-1", Tokens: failingTokens{}, Client: http.DefaultClient, Endpoint: "http://127.0.0.1:1"}
	if err := s.Put(context.Background(), "bc-1/pod.tar.gz", strings.NewReader("x"), 1); err == nil {
		t.Fatal("upload without a token")
	}
}

type failingTokens struct{}

func (failingTokens) Token() (*oauth2.Token, error) { return nil, errors.New("no identity") }
