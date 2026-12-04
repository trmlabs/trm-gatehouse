package mitm

import (
	"bytes"
	"cmp"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
	"github.com/trmlabs/trm-gatehouse/internal/injection"
)

// injectionRoutes are the GitHub REST routes whose responses carry text outside authors wrote, including file patches and commit messages.
var injectionRoutes = map[string]bool{"read-pull": true, "list-pulls": true, "list-comments": true, "list-review-comments": true, "list-reviews": true, "list-review-thread-comments": true, "read-comment": true, "pull-files": true, "compare": true, "pull-commits": true, "source-commits": true, "source-commit": true, "git-commit": true}

// injectionOperation reports whether an HTTP row's operation reads Slack messages or a file's preview.
func injectionOperation(op string) bool {
	return op == "slack.conversations_history" || op == "slack.conversations_replies" || op == "slack.files_info" || strings.HasPrefix(op, "slack.search_")
}

// screenRoute returns the audit route for a screened response and whether it is screened.
func screenRoute(entry *httpcatalog.Entry, op string) (string, bool) {
	switch {
	case injectionOperation(op):
		return op, true
	case entry != nil && entry.ScreenResponses:
		return "entry:" + entry.Name, true
	}
	return "", false
}

// streamBatchBytes is the finished-event bytes a stream holds before they are queued.
const streamBatchBytes = 16 << 10

// streamFlushAfter is how long a quiet stream's buffered events wait before they are queued.
const streamFlushAfter = 5 * time.Second

// screenTap copies a bounded prefix of a response for the screener and never changes the worker's bytes.
type screenTap struct {
	io.ReadCloser
	flagger    *injection.Flagger
	event      auditchain.Event
	stream     bool
	rules      *injection.RuleSet
	flushAfter time.Duration

	mu        sync.Mutex
	buf       bytes.Buffer
	scanned   int
	run       int
	end       int
	over      bool
	cut       bool
	resync    bool
	closed    bool
	timer     *time.Timer
	gen       int
	lastRead  time.Time
	now       func() time.Time
	dropping  bool
	pendingCR bool
	midLine   bool
	forced    bool
	once      sync.Once
}

func (t *screenTap) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 {
		t.mu.Lock()
		switch {
		case t.closed:
		case t.stream:
			t.takeStream(p[:n])
		default:
			t.takeBody(p[:n])
		}
		t.mu.Unlock()
	}
	return n, err
}

func (t *screenTap) takeBody(b []byte) {
	if t.over {
		return
	}
	left := injection.MaxBodyBytes - t.buf.Len()
	if len(b) > left {
		t.cut = true
	}
	if room := min(len(b), left); room > 0 {
		if t.flagger.Reserve(room) {
			t.buf.Write(b[:room])
		} else {
			t.flagger.Release(t.buf.Len())
			t.buf.Reset()
			t.over = true
		}
	}
}

// takeStream queues finished events in batches and never latches off.
func (t *screenTap) takeStream(b []byte) {
	t.lastRead = t.clock()
	for len(b) > 0 {
		if t.resync {
			if t.pendingCR {
				b, t.pendingCR = append([]byte{'\r'}, b...), false
			}
			first := -1
			var at int
			at, t.run = scanBlankLines(b, 0, t.run, func(end int) bool { first = end; return false })
			if first < 0 {
				t.pendingCR = at == len(b)-1 && b[at] == '\r'
				return
			}
			t.resync, t.run = false, 0
			b = b[first:]
			continue
		}
		room := min(len(b), injection.MaxBodyBytes-t.buf.Len())
		reserve := t.flagger.Reserve
		if t.dropping {
			reserve = t.flagger.TryReserve
		}
		if !reserve(room) {
			t.dropping = true
			t.submitFinished()
			t.flagger.Release(t.buf.Len())
			t.resetBuf()
			t.resync, t.run = true, 0
			continue
		}
		t.dropping = false
		t.buf.Write(b[:room])
		b = b[room:]
		t.scan()
		if t.buf.Len() >= injection.MaxBodyBytes {
			if t.end == 0 {
				t.cut = true
				t.end = t.buf.Len()
				t.forced = true
			}
			t.submitFinished()
		}
	}
	if t.end >= streamBatchBytes {
		t.submitFinished()
	}
	if t.buf.Len() > 0 && t.timer == nil && !t.closed {
		t.arm(cmp.Or(t.flushAfter, streamFlushAfter))
	}
}

func (t *screenTap) arm(d time.Duration) {
	gen := t.gen
	t.timer = time.AfterFunc(d, func() { t.flush(gen) })
}

func (t *screenTap) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// scan records where the last finished event ends.
func (t *screenTap) scan() {
	t.scanned, t.run = scanBlankLines(t.buf.Bytes(), t.scanned, t.run, func(end int) bool { t.end = end; return true })
}

// scanBlankLines calls found with the offset past each blank line and returns where to resume.
func scanBlankLines(b []byte, i, run int, found func(end int) bool) (int, int) {
	for i < len(b) {
		switch {
		case b[i] == '\r' && i+1 == len(b):
			return i, run
		case b[i] == '\r' && b[i+1] == '\n':
			i += 2
		case b[i] == '\r' || b[i] == '\n':
			i++
		default:
			run = 0
			i++
			continue
		}
		if run++; run >= 2 && !found(i) {
			return i, run
		}
	}
	return i, run
}

func (t *screenTap) resetBuf() {
	t.buf.Reset()
	t.scanned, t.run, t.end = 0, 0, 0
	t.midLine, t.forced = false, false
	t.stopTimer()
}

func (t *screenTap) stopTimer() {
	t.gen++
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
}

// submitFinished queues the finished events at the front of the buffer and keeps the rest.
func (t *screenTap) submitFinished() {
	if t.end == 0 {
		return
	}
	b := t.buf.Bytes()
	done, rest := bytes.Clone(b[:t.end]), bytes.Clone(b[t.end:])
	t.buf.Reset()
	t.buf.Write(rest)
	t.scanned = max(t.scanned-t.end, 0)
	if t.end >= injection.MaxBodyBytes {
		t.scanned, t.run = 0, 0
	}
	t.end = 0
	t.stopTimer()
	cont := t.midLine
	last := done[len(done)-1]
	t.midLine, t.forced = t.forced && last != '\n' && last != '\r', false
	t.flagger.Submit(injection.Item{Event: t.event, Body: done, Rules: t.rules, Decode: t.decode(cont)})
}

func (t *screenTap) flush(gen int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if gen != t.gen || t.closed {
		return
	}
	t.timer = nil
	if t.buf.Len() == 0 {
		return
	}
	d := cmp.Or(t.flushAfter, streamFlushAfter)
	if idle := t.clock().Sub(t.lastRead); idle < d {
		t.submitFinished()
		if t.buf.Len() > 0 {
			t.arm(d - idle)
		}
		return
	}
	t.end = t.buf.Len()
	t.forced = true
	t.submitFinished()
}

func (t *screenTap) Close() error {
	t.once.Do(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.closed = true
		t.stopTimer()
		if t.cut && !t.over {
			t.flagger.NoteTruncated()
		}
		if !t.over && t.buf.Len() > 0 {
			t.flagger.Submit(injection.Item{Event: t.event, Body: t.buf.Bytes(), Rules: t.rules, Decode: t.decode(t.midLine)})
		}
	})
	return t.ReadCloser.Close()
}

// responseHook changes an upstream response before it is relayed.
type responseHook func(*http.Response)

// screenResponse returns the adjust step that taps a response for the screener, or nil when none is configured.
func (p *Proxy) screenResponse(route string, event auditchain.Event) responseHook {
	flagger := p.adapter.injection()
	if flagger == nil {
		return nil
	}
	event.Route = route
	return func(resp *http.Response) {
		if resp.StatusCode != http.StatusOK || resp.Body == nil {
			return
		}
		stream := strings.HasPrefix(strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))), "text/event-stream")
		resp.Body = &screenTap{ReadCloser: resp.Body, flagger: flagger, event: event, stream: stream, rules: injection.NewRuleSet()}
	}
}

// chainAdjust runs each non-nil step in order.
func chainAdjust(steps ...func(*http.Response)) responseHook {
	return func(resp *http.Response) {
		for _, s := range steps {
			if s != nil {
				s(resp)
			}
		}
	}
}

// decode is the worker-side text step for this response: stream events are joined as a client reads them.
func (t *screenTap) decode(continued bool) func([]byte) []byte {
	if !t.stream {
		return nil
	}
	return func(b []byte) []byte { return decodeSSE(b, continued) }
}

// sseData returns each event's data lines joined with a newline, one event per line, as a client reads them.
func sseData(b []byte) []byte { return decodeSSE(b, false) }

// decodeSSE is sseData for a piece that starts inside a data line when continued is true.
func decodeSSE(b []byte, continued bool) []byte {
	var out, event []byte
	have := false
	flush := func() {
		if have {
			out = append(append(out, event...), '\n')
		}
		event, have = event[:0], false
	}
	if continued {
		end := bytes.IndexAny(b, "\r\n")
		if end < 0 {
			end = len(b)
		}
		event, have, b = append(event, b[:end]...), true, b[end:]
	}
	for len(b) > 0 {
		end := bytes.IndexAny(b, "\r\n")
		line := b[:max(end, 0)]
		if end < 0 {
			line, b = b, nil
		} else {
			skip := 1
			if b[end] == '\r' && end+1 < len(b) && b[end+1] == '\n' {
				skip = 2
			}
			b = b[end+skip:]
		}
		switch {
		case len(line) == 0:
			flush()
		case line[0] == ':':
		default:
			name, value, _ := bytes.Cut(line, []byte(":"))
			if string(name) != "data" {
				continue
			}
			value = bytes.TrimPrefix(value, []byte(" "))
			if have {
				event = append(event, '\n')
			}
			event, have = append(event, value...), true
		}
	}
	flush()
	return out
}
