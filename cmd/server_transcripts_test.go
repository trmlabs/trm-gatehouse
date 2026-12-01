package cmd

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"

	"golang.org/x/oauth2"

	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/mitm"
	"github.com/trmlabs/trm-gatehouse/internal/transcripts"
)

func TestAttachTranscriptsSettings(t *testing.T) {
	saved := transcriptTokens
	t.Cleanup(func() { transcriptTokens = saved })
	transcriptTokens = func(context.Context) (oauth2.TokenSource, error) {
		return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "x"}), nil
	}
	env := func(values map[string]string) func(string) string { return func(k string) string { return values[k] } }
	logger := slog.New(slog.DiscardHandler)

	adapter := &mitm.HeaderAdapter{}
	if err := attachTranscripts(t.Context(), adapter, env(nil), logger); err != nil || adapter.Transcripts != nil {
		t.Fatalf("unset: %v %v", err, adapter.Transcripts)
	}
	for name, values := range map[string]map[string]string{
		"limit without a bucket": {"GATEHOUSE_RUN_TRANSCRIPT_MAX_BYTES": "1024"},
		"bucket with a path":     {"GATEHOUSE_RUN_TRANSCRIPT_BUCKET": "bucket/prefix"},
		"limit over 64 MiB":      {"GATEHOUSE_RUN_TRANSCRIPT_BUCKET": "run-transcripts", "GATEHOUSE_RUN_TRANSCRIPT_MAX_BYTES": "67108865"},
	} {
		if err := attachTranscripts(t.Context(), &mitm.HeaderAdapter{}, env(values), logger); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	adapter = &mitm.HeaderAdapter{}
	if err := attachTranscripts(t.Context(), adapter, env(map[string]string{"GATEHOUSE_RUN_TRANSCRIPT_BUCKET": "run-transcripts"}), logger); err != nil {
		t.Fatal(err)
	}
	store, ok := adapter.Transcripts.(*transcripts.Store)
	if !ok || store.Bucket != "run-transcripts" || adapter.MaxTranscriptBytes != transcripts.DefaultMaxBytes {
		t.Fatalf("store %+v limit %d", adapter.Transcripts, adapter.MaxTranscriptBytes)
	}
}

type plainAttestor struct{}

func (plainAttestor) Attest(context.Context, string, netip.Addr) (*brokercore.ProxyScope, error) {
	return nil, brokercore.ErrInvalidSession
}

type finishingAttestor struct{ plainAttestor }

func (finishingAttestor) AttestFinished(context.Context, string, netip.Addr) (*brokercore.ProxyScope, error) {
	return nil, brokercore.ErrInvalidSession
}

// A bucket the broker could never fill stops startup instead of refusing every upload.
func TestTranscriptsNeedTheFinishedAttestation(t *testing.T) {
	kept := &mitm.HeaderAdapter{Transcripts: &transcripts.Store{Bucket: "run-transcripts"}}
	for name, a := range map[string]brokercore.Attestor{"no attestor": nil, "no finished check": plainAttestor{}} {
		if transcriptsAttestable(kept, a) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if transcriptsAttestable(kept, finishingAttestor{}) != nil || transcriptsAttestable(&mitm.HeaderAdapter{}, nil) != nil || transcriptsAttestable(nil, nil) != nil {
		t.Fatal("refused a broker that can attest, or one with no bucket")
	}
}
