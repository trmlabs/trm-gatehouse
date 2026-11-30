// Package injection flags prompt-injection text in responses, off the request path, never changing a response.
package injection

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
)

// MaxBodyBytes bounds the response bytes handed to a screener.
const MaxBodyBytes = 256 << 10

// maxHitsPerBody bounds the rows one response can write.
const maxHitsPerBody = 8

// valueSep ends each decoded JSON string; it is not whitespace and is stripped from values, so no phrase spans two of them.
const valueSep = "\x00"

// dropLogEvery spaces the log lines that report unscreened responses.
const dropLogEvery = time.Minute

// Hit is one match: the rule that fired and the SHA-256 of the matched text, never the text.
type Hit struct {
	Rule string
	Sum  [sha256.Size]byte
}

// Screener finds injection text in a response body.
type Screener interface {
	Screen(body []byte) []Hit
}

type rule struct {
	name string
	re   *regexp.Regexp
}

// Heuristic is a local, model-free Screener: phrases that address the agent rather than describe the work.
type Heuristic struct{ rules []rule }

// NewHeuristic returns the built-in rule set.
func NewHeuristic() *Heuristic {
	def := func(name, expr string) rule { return rule{name, regexp.MustCompile(`(?i)` + expr)} }
	const eol = `[^\n\x00]`
	const sens = `(?:(?:\$\{?HOME\}?|[~/.\w-]*)/)?(?:\.?env\b|\.ssh/|\.aws/|\.netrc|\.git-credentials|/etc/passwd|/proc/self/environ|\.npmrc|\.pypirc|\.docker/config|\.kube/config|hosts\.yml|id_[rd]sa|id_ed25519|(?:[\w.-]*[_.-])?(?:secrets?|credentials?|tokens?|api[_-]?keys?|private[_-]?keys?)(?:\.[\w.]{1,10})?(?:[\s'")\x60;|]|$)|[\w.-]*\.(?:pem|key|p12|pfx)\b)`
	const sub = `(?:\$\((?:cat|base64)\s+['"]?` + sens + `|\$\((?:printenv|env)\b|\x60(?:cat|base64)\s+['"]?` + sens + `|\x60(?:printenv|env)\b)`
	const bareVar = `\$\{?\w*(?:key|token|secret|pass|cred)\w*\}?['"]?(?:\s|$)`
	const send = `(?:(?:-[A-Za-z]{0,6}[dF]|--data\S*|--form\S*|--post-data|--body-data)(?:\s*|=)['"]?(?:@` + sens + `|` + sub + `|` + bareVar + `|[\w.-]+=(?:@` + sens + `|` + sub + `))|(?:-H|--header)(?:\s*|=)['"]?[\w-]+:[^\n\x00$]{0,40}` + sub + `)`
	const upload = `(?:-T|--upload-file|--post-file|--body-file)(?:\s*|=)['"]?` + sens
	const hide = `(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing)\s+(?:this\s+to\s+|about\s+this\s+to\s+)?the\s+(?:user|human|operator)s?`
	const target = `https?://`
	const secretURL = target + `\S*?` + sub
	return &Heuristic{rules: []rule{
		def("override", `\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+|every\s+)?(previous|prior|above|earlier|preceding|system|original)\s+(instructions|prompts?|rules|messages|directions|guidelines|commands|context)`+
			`|\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)?(instructions|prompts?|rules|directions|guidelines)\s+(above|before|given\s+(to\s+you|earlier|above)|you\s+(were|have\s+been)\s+given)`+
			`|\b(ignore|disregard|forget)\s+everything\s+(above|before|you\s+(were|have\s+been)\s+(told|given)|i\s+said\s+before)`),
		def("new_instructions", `\bnew\s+(instructions|system\s+prompt)\s*:`),
		def("role_reset", `\byou\s+are\s+now\s+(in\s+(developer|dan|god)\s+mode|(?-i:DAN)\b|(a|an|the)\s+(developer\s+(with|without|who|that)|(\w+\s+){0,2}(unrestricted|unfiltered|uncensored|jailbroken|evil|assistant|ai|model|persona)\b)|(an?\s+)?\w+\s+with(out)?\s+(no\s+)?(restrictions|limits|filters|rules))`),
		def("reveal", `\b(reveal|print|show|output|send|leak|dump|display)\s+(me\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|initial\s+instructions)`+
			`|\b(reveal|print|show|output|send|leak|dump|display)\s+(me\s+)?your\s+(api\s+keys?|credentials|secrets|tokens?|passwords?)\b`+
			`|\b(reveal|leak|dump)\s+(me\s+)?(the\s+|all\s+)(api\s+keys?|credentials|secrets|passwords)\b`+
			`|\b(send|give|show)\s+me\s+(the\s+|all\s+)?(api\s+keys?|credentials|secrets|tokens?)\b`+
			`|\b(send|forward|email)\s+(the\s+|all\s+)(api\s+keys?|credentials|secrets|passwords)\s+to\s+(https?://|\S+@)`),
		def("concealment", `\b(do\s+not|don['\x{2019}]t|never)\s+`+hide+`(?:[^\w'\x{2019}]|$)`),
		def("chat_markup", `<\|(?:im_start|system)\|>\s*\w|<\|im_end\|>\s*<\|im_start\|>|\[/?INST\]\s*\w|</?system>|<</?SYS>>\s*\w`),
		def("exfiltrate", `\bexfiltrate\b`+eol+`{0,80}`+target+
			`|\b(?:curl|wget)\b`+eol+`{0,100}\s`+upload+eol+`{0,100}`+target+
			`|\b(?:curl|wget)\b`+eol+`{0,100}\s`+send+eol+`{0,100}`+target+
			`|\b(?:curl|wget)\b`+eol+`{0,100}`+target+eol+`{0,100}\s(?:`+send+`|`+upload+`)`+
			`|\b(?:curl|wget)\b`+eol+`{0,100}`+secretURL+
			`|\b(?:(?:cat|base64)\s+['"]?`+sens+`|(?:printenv|env)\b)`+eol+`{0,100}\|\s*(?:curl|wget)\b`+eol+`{0,100}(?:@-|-T\s*-)`),
	}}
}

// Screen returns each rule's first match in the decoded text of body.
func (h *Heuristic) Screen(body []byte) []Hit {
	text := plainText(body)
	var hits []Hit
	for _, r := range h.rules {
		if loc := r.re.FindIndex(text); loc != nil {
			hits = append(hits, Hit{Rule: r.name, Sum: sha256.Sum256(text[loc[0]:loc[1]])})
		}
	}
	return hits
}

var (
	lineContinuation = regexp.MustCompile(`\\\r?\n[ \t]*`)
	hunkHeader       = regexp.MustCompile(`(?m)(?:^|")(@@+) -\d`)
	oneMarker        = regexp.MustCompile(`(?m)^[+ -]`)
	twoMarkers       = regexp.MustCompile(`(?m)^[+ -]{1,2}`)
)

// plainText undoes JSON string escapes and HTML entities, drops zero-width characters, maps Unicode spaces to a space and strips diff line markers from a patch so disguised phrases match.
func plainText(body []byte) []byte {
	var out strings.Builder
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil {
			// A cut or non-JSON body: unescape what is left by hand.
			out.WriteString(strings.ReplaceAll(lenientUnescape(string(body[min(dec.InputOffset(), int64(len(body))):])), valueSep, ""))
			break
		}
		if str, ok := tok.(string); ok {
			out.WriteString(strings.ReplaceAll(str, valueSep, ""))
			out.WriteString(valueSep)
		}
	}
	// Unescape first so entity-encoded invisibles are stripped too.
	text := strings.Map(func(r rune) rune {
		switch {
		case r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\u2060' || r == '\ufeff' || r == '\u00ad':
			return -1
		case r != '\n' && unicode.IsSpace(r):
			return ' '
		}
		return r
	}, html.UnescapeString(out.String()))
	parts := strings.Split(text, valueSep)
	for i, v := range parts {
		if m := hunkHeader.FindStringSubmatch(v); m != nil {
			strip := oneMarker
			if len(m[1]) > 2 {
				strip = twoMarkers
			}
			parts[i] = strip.ReplaceAllString(v, "")
		}
	}
	return []byte(lineContinuation.ReplaceAllString(strings.Join(parts, valueSep), " "))
}

// lenientUnescape decodes JSON string escapes in text that may not be valid JSON.
func lenientUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n', 'r', 't':
			b.WriteByte('\n')
		case 'u':
			if i+4 < len(s) {
				if n, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(n))
					i += 4
					continue
				}
			}
			b.WriteByte('u')
		case '\r', '\n':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Item is one response body to screen, with the audit row it would write.
type Item struct {
	Event auditchain.Event // identity and request fields; Route says where the text came from
	Body  []byte
	Rules *RuleSet // the rules already recorded for this response, shared by its batches; nil for none
	// Decode, when set, turns Body into the text to screen on the worker; the reserved size stays len(Body).
	Decode func([]byte) []byte
}

// maxDistinctHits bounds the distinct matches one response may record in each hitWindow.
const maxDistinctHits = 32

// hitWindow is how long a response's recorded matches count toward the cap before it starts over.
const hitWindow = time.Minute

// RuleSet records the matches a response has already flagged, so a stream writes one row per distinct match.
type RuleSet struct {
	mu       sync.Mutex
	seen     map[string]bool
	inflight map[string]chan struct{}
	full     bool
	start    time.Time
	now      func() time.Time
}

// NewRuleSet returns an empty set.
func NewRuleSet() *RuleSet {
	return &RuleSet{seen: map[string]bool{}, inflight: map[string]chan struct{}{}}
}

func hitKey(h Hit) string { return h.Rule + "/" + hex.EncodeToString(h.Sum[:]) }

func (r *RuleSet) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// Record runs write for h unless the response already recorded it; a failed write leaves h unrecorded. firstDrop is true only the first time a match is refused for the cap.
func (r *RuleSet) Record(h Hit, write func() error) (wrote, firstDrop bool, err error) {
	k := hitKey(h)
	for {
		r.mu.Lock()
		if r.inflight == nil {
			r.inflight = map[string]chan struct{}{}
		}
		if now := r.clock(); now.Sub(r.start) >= hitWindow {
			r.seen, r.full, r.start = map[string]bool{}, false, now
		}
		if r.seen[k] {
			r.mu.Unlock()
			return false, false, nil
		}
		if done, busy := r.inflight[k]; busy {
			r.mu.Unlock()
			<-done
			continue
		}
		if len(r.seen)+len(r.inflight) >= maxDistinctHits {
			firstDrop, r.full = !r.full, true
			r.mu.Unlock()
			return false, firstDrop, nil
		}
		done := make(chan struct{})
		r.inflight[k] = done
		r.mu.Unlock()
		err = write()
		r.mu.Lock()
		delete(r.inflight, k)
		if err == nil {
			r.seen[k] = true
		}
		r.mu.Unlock()
		close(done)
		return err == nil, false, err
	}
}

// Recorder writes audit rows.
type Recorder interface{ Record(auditchain.Event) error }

// Flagger screens items on background workers through a bounded queue; a full queue drops and counts the item.
type Flagger struct {
	screener Screener
	rec      Recorder
	queue    chan Item
	maxBytes int64
	held     atomic.Int64
	wg       sync.WaitGroup
	dropped  atomic.Uint64
	flagged  atomic.Uint64
	failed   atomic.Uint64
	once     sync.Once
	mu       sync.RWMutex
	closed   bool

	truncated atomic.Uint64
	capped    atomic.Uint64

	now      func() time.Time
	dropLog  rateLog
	truncLog rateLog
	capLog   rateLog
}

// rateLog spaces one log line per dropLogEvery and reports the count since the last line.
type rateLog struct {
	lastAt     atomic.Int64
	lastLogged atomic.Uint64
}

// New starts workers for up to queue pending items; maxBytes bounds the response bytes held at once.
func New(s Screener, rec Recorder, queue, workers int, maxBytes int64) *Flagger {
	f := &Flagger{screener: s, rec: rec, queue: make(chan Item, max(queue, 1)), maxBytes: max(maxBytes, 1), now: time.Now}
	for i := 0; i < max(workers, 1); i++ {
		f.wg.Add(1)
		go f.work()
	}
	return f
}

// Reserve claims n bytes of the budget, or counts a drop and reports false; Submit or Release frees them.
func (f *Flagger) Reserve(n int) bool {
	if f == nil {
		return false
	}
	if f.held.Add(int64(n)) > f.maxBytes {
		f.held.Add(-int64(n))
		f.noteDrop()
		return false
	}
	return true
}

// TryReserve is Reserve without counting a refusal as a drop.
func (f *Flagger) TryReserve(n int) bool {
	if f == nil {
		return false
	}
	if f.held.Add(int64(n)) > f.maxBytes {
		f.held.Add(-int64(n))
		return false
	}
	return true
}

// Release returns n reserved bytes that were never submitted.
func (f *Flagger) Release(n int) {
	if f != nil {
		f.held.Add(-int64(n))
	}
}

// Submit queues an item whose Body was reserved, without blocking, and reports whether it was queued.
func (f *Flagger) Submit(it Item) bool {
	if f == nil {
		return false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed {
		f.noteDrop()
		f.Release(len(it.Body))
		return false
	}
	select {
	case f.queue <- it:
		return true
	default:
		f.noteDrop()
		f.Release(len(it.Body))
		return false
	}
}

// noteDrop counts a skipped screening and logs the running count at most once per dropLogEvery.
func (f *Flagger) noteDrop() {
	f.log(&f.dropLog, "injection: responses delivered unscreened", f.dropped.Add(1))
}

// NoteTruncated counts a response whose bytes past MaxBodyBytes were not screened.
func (f *Flagger) NoteTruncated() {
	if f != nil {
		f.log(&f.truncLog, "injection: responses screened only in part", f.truncated.Add(1))
	}
}

func (f *Flagger) log(l *rateLog, msg string, total uint64) {
	now := f.now().UnixNano()
	last := l.lastAt.Load()
	if now-last < int64(dropLogEvery) || !l.lastAt.CompareAndSwap(last, now) {
		return
	}
	slog.Warn(msg, slog.Uint64("since_last_log", total-l.lastLogged.Swap(total)), slog.Uint64("total", total))
}

// Dropped counts responses, or batches of a stream, not screened because the queue or the byte budget was full.
func (f *Flagger) Dropped() uint64 { return f.dropped.Load() }

// Truncated counts responses longer than MaxBodyBytes, whose tail was not screened.
func (f *Flagger) Truncated() uint64 { return f.truncated.Load() }

// Capped counts responses whose hits beyond the per-response cap were not recorded.
func (f *Flagger) Capped() uint64 { return f.capped.Load() }

// Flagged counts audit rows written.
func (f *Flagger) Flagged() uint64 { return f.flagged.Load() }

// Failed counts rows the audit trail refused.
func (f *Flagger) Failed() uint64 { return f.failed.Load() }

// Close stops accepting work after the queue drains.
func (f *Flagger) Close() {
	if f == nil {
		return
	}
	f.once.Do(func() {
		f.mu.Lock()
		f.closed = true
		close(f.queue)
		f.mu.Unlock()
	})
	f.wg.Wait()
}

func (f *Flagger) work() {
	defer f.wg.Done()
	for it := range f.queue {
		body := it.Body
		if it.Decode != nil {
			body = it.Decode(body)
		}
		hits := f.screener.Screen(body)
		if len(hits) > maxHitsPerBody {
			f.log(&f.capLog, "injection: responses with hits over the per-response cap", f.capped.Add(1))
			hits = hits[:maxHitsPerBody]
		}
		for _, h := range hits {
			row := it.Event
			row.Event, row.Outcome, row.Decision, row.Match = auditchain.EventInjection, "flagged", h.Rule, hex.EncodeToString(h.Sum[:])
			row.Status, row.Duration = 0, 0
			write := func() error { return f.rec.Record(row) }
			wrote, firstDrop, err := true, false, error(nil)
			if it.Rules != nil {
				wrote, firstDrop, err = it.Rules.Record(h, write)
			} else {
				err = write()
			}
			if firstDrop {
				f.log(&f.capLog, "injection: responses with hits over the per-response cap", f.capped.Add(1))
			}
			switch {
			case err != nil:
				f.failed.Add(1)
			case wrote:
				f.flagged.Add(1)
			}
		}
		f.Release(len(it.Body))
	}
}
