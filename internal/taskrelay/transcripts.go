package taskrelay

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/transcripts"
)

// TranscriptsConfig, self mode only, has a Cursor worker's sidecar hand the run's agent transcripts to the broker once, as it stops.
// Kubernetes stops a native sidecar only after the worker container has exited, and the broker refuses the hand-off before that.
type TranscriptsConfig struct {
	// Dir is the worker's Cursor projects directory, mounted read-only; only regular files under an agent-transcripts directory are sent.
	Dir string `json:"dir"`
	// MaxBytes bounds the files sent (default 32 MiB, up to the broker's 64 MiB default); a file that would pass it is left out.
	MaxBytes int64 `json:"maxBytes,omitempty"`
	// TimeoutSeconds bounds the hand-off, retries included (default 20, 1 to 300); keep it inside the Pod's grace period.
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
}

const (
	defaultTranscriptBytes   int64 = 32 << 20
	maxTranscriptBytes             = transcripts.DefaultMaxBytes
	defaultTranscriptTimeout       = 20
	transcriptDirName              = "agent-transcripts"
)

func (t *TranscriptsConfig) validate(c FixedConfig) error {
	// Only a Cursor worker's sidecar relays a run whose Pod names it.
	if !c.Self || c.Shared != nil || c.Connect == nil || c.Connect.Upstream.SessionSocketDir == "" {
		return errConfig
	}
	if !filepath.IsAbs(t.Dir) || filepath.Clean(t.Dir) != t.Dir || t.Dir == "/" || strings.ContainsAny(t.Dir, "\r\n") {
		return errConfig
	}
	if t.MaxBytes < 0 || t.MaxBytes > maxTranscriptBytes || t.TimeoutSeconds < 0 || t.TimeoutSeconds > 300 {
		return errConfig
	}
	return nil
}

func (t *TranscriptsConfig) maxBytes() int64 {
	if t.MaxBytes == 0 {
		return defaultTranscriptBytes
	}
	return t.MaxBytes
}

func (t *TranscriptsConfig) timeout() time.Duration {
	if t.TimeoutSeconds == 0 {
		return defaultTranscriptTimeout * time.Second
	}
	return time.Duration(t.TimeoutSeconds) * time.Second
}

// transcriptArchive counts what one pass over the transcripts wrote; size is the gzip-compressed tar's length.
type transcriptArchive struct {
	files, skipped, tooLarge int
	bytes, size              int64
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// archiveTranscripts streams the archive to w, reading dir through an os.Root so a link cannot reach outside it.
// The worker has exited, so each pass writes the same bytes: one to size the upload, one per attempt to send it.
func archiveTranscripts(ctx context.Context, dir string, limit int64, w io.Writer) (transcriptArchive, error) {
	var out transcriptArchive
	root, err := os.OpenRoot(dir)
	if err != nil {
		return out, err
	}
	defer func() { _ = root.Close() }()
	counted := &countingWriter{w: w}
	zw := gzip.NewWriter(counted)
	tw := tar.NewWriter(zw)
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// One unreadable entry is skipped and counted; only an unreadable root fails the walk.
			if name == "." {
				return walkErr
			}
			out.skipped++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !d.Type().IsRegular() || !slices.Contains(strings.Split(name, "/"), transcriptDirName) {
			return nil
		}
		f, err := root.Open(name)
		if err != nil {
			out.skipped++
			return nil
		}
		defer func() { _ = f.Close() }()
		info, err := f.Stat()
		if err != nil {
			out.skipped++
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if out.bytes+info.Size() > limit {
			out.tooLarge++
			return nil
		}
		if err = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: info.Size(), ModTime: info.ModTime(), Format: tar.FormatPAX}); err != nil {
			return err
		}
		if _, err = io.CopyN(tw, f, info.Size()); err != nil {
			return err
		}
		out.files++
		out.bytes += info.Size()
		return nil
	})
	if err != nil {
		return out, err
	}
	if err = tw.Close(); err != nil {
		return out, err
	}
	if err = zw.Close(); err != nil {
		return out, err
	}
	out.size = counted.n
	return out, nil
}

// handOverTranscripts sends the run's transcripts once, retrying a failed or unavailable answer until its timeout; it logs counts, never content.
func handOverTranscripts(parent context.Context, c FixedConfig, log *slog.Logger) {
	t := c.Transcripts
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), t.timeout())
	defer cancel()
	archive, err := archiveTranscripts(ctx, t.Dir, t.maxBytes(), io.Discard)
	switch {
	case errors.Is(err, fs.ErrNotExist) || err == nil && archive.files == 0:
		if archive.tooLarge > 0 {
			log.Warn("transcripts_too_large", "tooLarge", archive.tooLarge, "skipped", archive.skipped)
			return
		}
		log.Info("transcripts_none", "skipped", archive.skipped)
		return
	case ctx.Err() != nil:
		log.Warn("transcripts_not_stored", "error", "timed out reading the transcripts", "files", archive.files)
		return
	case err != nil:
		log.Warn("transcripts_unreadable", "error", err.Error())
		return
	case archive.size > transcripts.DefaultMaxBytes:
		log.Warn("transcripts_refused", "error", "archive over the broker's limit", "files", archive.files, "sent", 0)
		return
	}
	retry := time.Second
	for {
		status, err := postTranscripts(ctx, c.Connect.Upstream, archive.size, func(w io.Writer) error {
			_, err := archiveTranscripts(ctx, t.Dir, t.maxBytes(), w)
			return err
		})
		switch {
		case err == nil && status == http.StatusCreated:
			// Files left out for size are a loss an alert must see, not a footnote on a stored line.
			level, msg := slog.LevelInfo, "transcripts_stored"
			if archive.tooLarge > 0 {
				level, msg = slog.LevelWarn, "transcripts_partial"
			}
			log.Log(ctx, level, msg, "files", archive.files, "bytes", archive.bytes, "tooLarge", archive.tooLarge, "skipped", archive.skipped, "sent", archive.size)
			return
		case err == nil && status == http.StatusConflict:
			log.Info("transcripts_already_stored")
			return
		// A 403 is retried too: the broker may still read the worker as running for a moment after it exits.
		case err == nil && status != http.StatusServiceUnavailable && status != http.StatusTooManyRequests && status != http.StatusForbidden:
			log.Warn("transcripts_refused", "status", status, "files", archive.files, "sent", archive.size)
			return
		}
		select {
		case <-ctx.Done():
			log.Warn("transcripts_not_stored", "status", status, "error", errorText(err), "files", archive.files)
			return
		case <-time.After(retry):
			retry = min(retry*2, 5*time.Second)
		}
	}
}

// postTranscripts asks the broker to store body with the Pod's proof alone: the worker has exited, so no run token can be minted.
func postTranscripts(ctx context.Context, upstream UpstreamConfig, size int64, write func(io.Writer) error) (int, error) {
	proof, _, err := readProjectedProof(upstream)
	if err != nil {
		return 0, err
	}
	conn, err := dialUpstream(ctx, upstream)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	pr, pw := io.Pipe()
	go func() { _ = pw.CloseWithError(write(pw)) }()
	defer func() { _ = pr.Close() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+upstream.ServerName+transcripts.Path, pr)
	if err != nil {
		return 0, err
	}
	req.ContentLength = size
	req.Header.Set("Proxy-Authorization", "Bearer "+proof)
	req.Header.Set("Content-Type", transcripts.ContentType)
	req.Close = true
	if err = req.Write(conn); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
