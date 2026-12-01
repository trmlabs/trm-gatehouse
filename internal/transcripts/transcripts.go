// Package transcripts keeps a finished Cursor run's agent transcripts: its worker's sidecar hands them to the broker once,
// and the broker alone writes them to a bucket under the run it attested, never a run the caller names.
package transcripts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// Path is the broker's route for a worker's sidecar to hand over its run's transcripts.
const Path = "/v1/run-transcripts"

// ContentType is the one body the route accepts: a gzip-compressed tar of the run's transcript files.
const ContentType = "application/gzip"

// DefaultMaxBytes bounds one upload, and no sidecar sends more; GATEHOUSE_RUN_TRANSCRIPT_MAX_BYTES can only lower it.
const DefaultMaxBytes int64 = 64 << 20

// Scope is the narrowest OAuth scope that can create objects; IAM (objects create only) keeps the broker from reading them.
const Scope = "https://www.googleapis.com/auth/devstorage.read_write"

// ErrExists is a second upload for the same Pod: the first one stands.
var ErrExists = errors.New("this Pod's transcripts are already stored")

var (
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)
	ipAddress  = regexp.MustCompile(`^[0-9]+(\.[0-9]+){3}$`)
	objectPart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// ValidBucket reports a name Cloud Storage accepts: 3 to 63 characters, or up to 222 in dotted parts of at most 63 each.
func ValidBucket(name string) bool {
	if !bucketName.MatchString(name) || strings.HasPrefix(name, "goog") || ipAddress.MatchString(name) {
		return false
	}
	if !strings.Contains(name, ".") {
		return len(name) <= 63
	}
	for part := range strings.SplitSeq(name, ".") {
		if part == "" || len(part) > 63 || strings.HasPrefix(part, "-") || strings.HasSuffix(part, "-") {
			return false
		}
	}
	return true
}

// ObjectName is where a run's transcripts from one Pod are kept, or "" when either part is not a plain identifier.
func ObjectName(run, podUID string) string {
	if !objectPart.MatchString(run) || !objectPart.MatchString(podUID) {
		return ""
	}
	return run + "/" + podUID + ".tar.gz"
}

// Store writes objects to one Cloud Storage bucket with the broker's own identity.
type Store struct {
	Bucket string
	Tokens oauth2.TokenSource
	Client *http.Client
	// Endpoint is the JSON API upload root; empty is Google's.
	Endpoint string
}

const uploadEndpoint = "https://storage.googleapis.com/upload/storage/v1"

// Put streams exactly size bytes into a new object; an object of that name already stored is ErrExists and is left as it was.
func (s *Store) Put(ctx context.Context, name string, body io.Reader, size int64) error {
	token, err := s.Tokens.Token()
	if err != nil {
		return fmt.Errorf("transcripts: no Google token: %w", err)
	}
	endpoint := s.Endpoint
	if endpoint == "" {
		endpoint = uploadEndpoint
	}
	query := url.Values{"uploadType": {"media"}, "name": {name}, "ifGenerationMatch": {"0"}}
	target := endpoint + "/b/" + url.PathEscape(s.Bucket) + "/o?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, io.LimitReader(body, size))
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", ContentType)
	token.SetAuthHeader(req)
	resp, err := s.Client.Do(req)
	if err != nil {
		return fmt.Errorf("transcripts: upload failed: %w", err)
	}
	defer func() { _, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)); _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusPreconditionFailed:
		return ErrExists
	default:
		return fmt.Errorf("transcripts: Cloud Storage answered %d", resp.StatusCode)
	}
}

// UploadTimeout bounds the broker's write of one upload.
const UploadTimeout = 2 * time.Minute
