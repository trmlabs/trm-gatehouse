package mitm

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/authorize/authorizetest"
	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/transcripts"
)

// finishedAttestor admits "<pool>/<pod>/<run>" only as finished; "running" is a live worker and "down" an outage.
type finishedAttestor struct{}

func (finishedAttestor) Attest(context.Context, string, netip.Addr) (*brokercore.ProxyScope, error) {
	return nil, brokercore.Denied("pod_not_admissible")
}

func (finishedAttestor) AttestFinished(_ context.Context, token string, _ netip.Addr) (*brokercore.ProxyScope, error) {
	switch token {
	case "down":
		return nil, brokercore.Unavailable("pod_lookup_unavailable")
	case "running":
		return nil, brokercore.Denied("pod_not_admissible")
	}
	parts := strings.Split(token, "/")
	if len(parts) != 3 {
		return nil, brokercore.ErrInvalidSession
	}
	return &brokercore.ProxyScope{VaultID: "vault-1", AgentID: "agent-1", Pool: parts[0], WorkloadID: parts[1], ClaimedRun: parts[2],
		IdentityKind: brokercore.KindPodToken}, nil
}

type memTranscripts struct {
	mu      sync.Mutex
	objects map[string][]byte
	fail    error
}

func (m *memTranscripts) Put(_ context.Context, name string, body io.Reader, size int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	if _, ok := m.objects[name]; ok {
		return transcripts.ErrExists
	}
	b, err := io.ReadAll(io.LimitReader(body, size))
	if err != nil {
		return err
	}
	m.objects[name] = b
	return nil
}

type transcriptFixture struct {
	proxy *url.URL
	audit *adapterAudit
	store *memTranscripts
}

func newTranscriptFixture(t *testing.T, store *memTranscripts) *transcriptFixture {
	t.Helper()
	catalog, err := httpcatalog.Parse([]byte(settingsCatalog))
	if err != nil {
		t.Fatal(err)
	}
	f := &transcriptFixture{audit: &adapterAudit{}, store: store}
	f.proxy, _, _ = setupProxy(t, &fakeSessionResolver{resolve: func(string, string) (*brokercore.ProxyScope, error) {
		t.Error("token review consulted for a transcript")
		return nil, brokercore.ErrInvalidSession
	}}, &fakeCredProvider{}, func(o *Options) {
		o.StrictCredentialProxy, o.Attestor = true, finishedAttestor{}
		adapter := &HeaderAdapter{Catalog: catalog, Keys: &adapterKeys{}, Audit: f.audit, Sessions: &authorizetest.MemBinder{}, MaxTranscriptBytes: 16}
		if store != nil {
			adapter.Transcripts = store
		}
		o.HeaderAdapter = adapter
	})
	return f
}

func (f *transcriptFixture) post(t *testing.T, path, proof, contentType, body string) int {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, "http://"+f.proxy.Host+path, bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	if proof != "" {
		r.Header.Set("Proxy-Authorization", "Bearer "+proof)
	}
	r.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// A finished worker's transcripts land under the run on its live Pod, once; the row names the run and never the content.
func TestTranscriptStoredUnderTheAttestedRun(t *testing.T) {
	f := newTranscriptFixture(t, &memTranscripts{objects: map[string][]byte{}})
	if status := f.post(t, transcripts.Path, "automations/pod-1/bc-1", transcripts.ContentType, "gzip-bytes"); status != http.StatusCreated {
		t.Fatalf("status %d", status)
	}
	if got := string(f.store.objects["bc-1/pod-1.tar.gz"]); got != "gzip-bytes" || len(f.store.objects) != 1 {
		t.Fatalf("objects %v", f.store.objects)
	}
	row := f.audit.last()
	if row.Event != auditchain.EventTranscript || row.Outcome != "stored" || row.Run != "bc-1" || row.PodUID != "pod-1" || row.Pool != "automations" ||
		row.Operation != "run.transcripts" || row.Status != http.StatusCreated || strings.Contains(row.Path+row.Decision, "gzip") {
		t.Fatalf("row %+v", row)
	}
	if status := f.post(t, transcripts.Path, "automations/pod-1/bc-1", transcripts.ContentType, "replacement"); status != http.StatusConflict {
		t.Fatalf("second upload %d", status)
	}
	if row := f.audit.last(); string(f.store.objects["bc-1/pod-1.tar.gz"]) != "gzip-bytes" || row.Event != auditchain.EventTranscript ||
		row.Outcome != "already_stored" || row.Run != "bc-1" || row.PodUID != "pod-1" {
		t.Fatalf("second upload replaced the first or left no row: %+v %+v", f.store.objects, row)
	}
}

func TestTranscriptRefusals(t *testing.T) {
	f := newTranscriptFixture(t, &memTranscripts{objects: map[string][]byte{}})
	for _, c := range []struct {
		name, proof, contentType, body, decision string
		status                                   int
	}{
		{"worker still running", "running", transcripts.ContentType, "x", "identity_pod_not_admissible", http.StatusForbidden},
		{"no proof", "", transcripts.ContentType, "x", "", http.StatusForbidden},
		{"pod with no run", "automations/pod-2/", transcripts.ContentType, "x", "no_run", http.StatusForbidden},
		{"too large", "automations/pod-3/bc-3", transcripts.ContentType, strings.Repeat("x", 17), "too_large", http.StatusRequestEntityTooLarge},
	} {
		if status := f.post(t, transcripts.Path, c.proof, c.contentType, c.body); status != c.status {
			t.Errorf("%s: status %d", c.name, status)
			continue
		}
		if row := f.audit.last(); row.Event != auditchain.EventDenied || row.Decision != c.decision || row.Operation != "run.transcripts" {
			t.Errorf("%s: row %+v", c.name, row)
		}
	}
	if status := f.post(t, transcripts.Path, "automations/pod-4/bc-4", "application/json", "x"); status != http.StatusBadRequest {
		t.Errorf("wrong type: %d", status)
	}
	if status := f.post(t, transcripts.Path, "down", transcripts.ContentType, "x"); status != http.StatusServiceUnavailable {
		t.Errorf("outage: %d", status)
	}
	if len(f.store.objects) != 0 {
		t.Fatalf("refused uploads stored: %v", f.store.objects)
	}
}

func TestTranscriptStoreFailureIsUnavailable(t *testing.T) {
	f := newTranscriptFixture(t, &memTranscripts{objects: map[string][]byte{}, fail: io.ErrUnexpectedEOF})
	if status := f.post(t, transcripts.Path, "automations/pod-1/bc-1", transcripts.ContentType, "x"); status != http.StatusServiceUnavailable {
		t.Fatalf("status %d", status)
	}
	if row := f.audit.last(); row.Outcome != "store_unavailable" || row.Run != "bc-1" {
		t.Fatalf("row %+v", row)
	}
}

// A broker that keeps no transcripts does not serve the route.
func TestTranscriptRouteNeedsAStore(t *testing.T) {
	f := newTranscriptFixture(t, nil)
	if status := f.post(t, transcripts.Path, "automations/pod-1/bc-1", transcripts.ContentType, "x"); status == http.StatusCreated {
		t.Fatal("stored without a store")
	}
}
