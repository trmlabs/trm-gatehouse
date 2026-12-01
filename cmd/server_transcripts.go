package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/trmlabs/trm-gatehouse/internal/brokercore"
	"github.com/trmlabs/trm-gatehouse/internal/mitm"
	"github.com/trmlabs/trm-gatehouse/internal/netguard"
	"github.com/trmlabs/trm-gatehouse/internal/transcripts"
)

// attachTranscripts keeps finished Cursor runs' transcripts in GATEHOUSE_RUN_TRANSCRIPT_BUCKET with the broker's Google identity; unset keeps none.
func attachTranscripts(ctx context.Context, adapter *mitm.HeaderAdapter, getenv func(string) string, logger *slog.Logger) error {
	bucket := getenv("GATEHOUSE_RUN_TRANSCRIPT_BUCKET")
	if bucket == "" {
		if getenv("GATEHOUSE_RUN_TRANSCRIPT_MAX_BYTES") != "" {
			return fmt.Errorf("GATEHOUSE_RUN_TRANSCRIPT_MAX_BYTES needs GATEHOUSE_RUN_TRANSCRIPT_BUCKET")
		}
		return nil
	}
	if !transcripts.ValidBucket(bucket) {
		return fmt.Errorf("GATEHOUSE_RUN_TRANSCRIPT_BUCKET must be a plain bucket name")
	}
	limit, err := boundedSetting(getenv, "GATEHOUSE_RUN_TRANSCRIPT_MAX_BYTES", int(transcripts.DefaultMaxBytes), int(transcripts.DefaultMaxBytes))
	if err != nil {
		return err
	}
	tokens, err := transcriptTokens(ctx)
	if err != nil {
		// Like gcp entries, a broker with no Google identity yet still starts; uploads answer 503 until it has one.
		logger.Warn("no default Google credentials for run transcripts; asking the metadata server", slog.String("error", err.Error()))
		tokens = oauth2.ReuseTokenSourceWithExpiry(nil, metadataTokens{scope: transcripts.Scope}, 225*time.Second)
	}
	adapter.Transcripts = &transcripts.Store{Bucket: bucket, Tokens: tokens, Client: &http.Client{Timeout: transcripts.UploadTimeout,
		Transport: &http.Transport{DialContext: netguard.SafeDialContext(netguard.AllowPrivateFromEnv()), TLSHandshakeTimeout: 5 * time.Second}}}
	adapter.MaxTranscriptBytes = int64(limit)
	logger.Info("run transcripts kept", slog.String("bucket", bucket), slog.Int("maxBytes", limit))
	return nil
}

// transcriptsAttestable refuses a transcript bucket the broker could never fill: only a pool Pod's attestation admits a finished worker.
func transcriptsAttestable(adapter *mitm.HeaderAdapter, attestor brokercore.Attestor) error {
	if adapter == nil || adapter.Transcripts == nil {
		return nil
	}
	if _, ok := attestor.(brokercore.FinishedAttestor); !ok {
		return fmt.Errorf("GATEHOUSE_RUN_TRANSCRIPT_BUCKET needs GATEHOUSE_MITM_PROXY_PROTOCOL and the workload identity resolver")
	}
	return nil
}

var transcriptTokens = func(ctx context.Context) (oauth2.TokenSource, error) {
	return google.DefaultTokenSource(context.WithoutCancel(ctx), transcripts.Scope)
}
