package httpcatalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// RequestField limits one request parameter of a header entry to listed values, exactly once. A Slack entry must limit "channel".
type RequestField struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

var (
	requestFieldName  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	requestFieldValue = regexp.MustCompile(`^[A-Za-z0-9_.:@/+-]{1,200}$`)
	// slackChannel admits only IDs starting with C, keeping out D (direct message), G (group) and U or W (a person); Slack's convention, not a guarantee.
	slackChannel = regexp.MustCompile(`^C[A-Z0-9]{8,20}$`)
)

// slackMethods are the only Slack Web API paths an entry may list, each with the parameters it takes; a listed field limits the methods that take it.
var slackMethods = map[string][]string{
	"/api/auth.test":           {},
	"/api/files.info":          {"file", "count", "cursor", "limit", "page"},
	"/api/users.info":          {"user", "include_locale"},
	"/api/users.lookupByEmail": {"email"},
	"/api/chat.delete":         {"channel", "ts", "as_user"},
	"/api/chat.postMessage": {"channel", "as_user", "attachments", "blocks", "current_draft_last_updated_ts", "icon_emoji", "icon_url",
		"link_names", "markdown_text", "metadata", "mrkdwn", "parse", "reply_broadcast", "text", "thread_ts", "unfurl_app_links",
		"unfurl_links", "unfurl_media", "username"},
	"/api/chat.update": {"channel", "ts", "as_user", "attachments", "blocks", "file_ids", "link_names", "markdown_text", "metadata",
		"parse", "reply_broadcast", "text", "unfurled_attachments"},
	"/api/reactions.add":         {"channel", "name", "timestamp"},
	"/api/reactions.remove":      {"channel", "name", "timestamp"},
	"/api/conversations.history": {"channel", "cursor", "include_all_metadata", "inclusive", "latest", "limit", "oldest"},
	"/api/conversations.replies": {"channel", "ts", "cursor", "include_all_metadata", "inclusive", "latest", "limit", "oldest"},
}

// Operation names a request for the audit row: the Slack Web API method a listed path names (such as "slack.conversations_history"), else "".
func (e *Entry) Operation(path string) string {
	if e == nil || !slackHost(e.Host) {
		return ""
	}
	if _, ok := slackMethods[path]; !ok {
		return ""
	}
	var b strings.Builder
	b.WriteString("slack.")
	for _, r := range strings.TrimPrefix(path, "/api/") {
		switch {
		case r == '.':
			b.WriteByte('_')
		case unicode.IsUpper(r):
			b.WriteByte('_')
			b.WriteRune(unicode.ToLower(r))
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// slackUnscopedReads read a file or person the channel rule cannot bound, so an entry lists them only with slackUnscopedReads set.
var slackUnscopedReads = map[string]bool{"/api/files.info": true, "/api/users.info": true, "/api/users.lookupByEmail": true}

var ErrRequestField = errors.New("request field not allowed")

func slackHost(host string) bool { return host == "slack.com" || strings.HasSuffix(host, ".slack.com") }

func (e *Entry) normalizeRequestFields() error {
	if e.SlackUnscopedReads && !slackHost(e.Host) {
		return errors.New("slackUnscopedReads applies to Slack entries only")
	}
	seen := map[string]bool{}
	for _, f := range e.RequestFields {
		if !requestFieldName.MatchString(f.Name) || seen[f.Name] {
			return fmt.Errorf("request field %q must be a distinct plain name", f.Name)
		}
		seen[f.Name] = true
		if len(f.Values) == 0 {
			return fmt.Errorf("request field %q lists no values", f.Name)
		}
		values := map[string]bool{}
		for _, v := range f.Values {
			if !requestFieldValue.MatchString(v) || values[v] {
				return fmt.Errorf("request field %q value %q must be distinct and plain", f.Name, v)
			}
			values[v] = true
			if slackHost(e.Host) && f.Name == "channel" && !slackChannel.MatchString(v) {
				return fmt.Errorf("slack channel %q must be a channel ID (C...), never a person, direct or group conversation", v)
			}
		}
	}
	if slackHost(e.Host) {
		if !seen["channel"] && !e.RequiresSlackBinding() {
			return errors.New("a Slack entry must limit channel to listed channel IDs (requestFields), or take them from slackBindings with no default key")
		}
		unscoped := false
		for _, p := range e.PathPrefixes {
			if _, ok := slackMethods[p]; !ok {
				return fmt.Errorf("slack path %q is not allowed; list only %s", p, strings.Join(slackMethodList(), ", "))
			}
			if slackUnscopedReads[p] && !e.SlackUnscopedReads {
				return fmt.Errorf("slack path %q reads outside the listed channels; set slackUnscopedReads to list it", p)
			}
			unscoped = unscoped || slackUnscopedReads[p]
		}
		for _, f := range e.RequestFields {
			if f.Name != "channel" && !slices.ContainsFunc(e.PathPrefixes, func(p string) bool { return contains(slackMethods[p], f.Name) }) {
				return fmt.Errorf("slack request field %q is taken by none of the entry's listed methods", f.Name)
			}
		}
		if e.SlackUnscopedReads && !unscoped {
			return errors.New("slackUnscopedReads is set but the entry lists none of /api/files.info, /api/users.info or /api/users.lookupByEmail")
		}
	}
	return nil
}

func (e *Entry) CheckRequestFields(path, rawQuery string, contentTypes []string, body []byte) error {
	if slackHost(e.Host) && len(channelValues(e)) == 0 {
		return ErrRequestField // a Slack entry's channels come from it or the caller's binding; with neither, nothing is allowed
	}
	if len(e.RequestFields) == 0 {
		return nil
	}
	if len(contentTypes) > 1 {
		return ErrRequestField
	}
	if _, listed := slackMethods[path]; slackHost(e.Host) && (!listed || (slackUnscopedReads[path] && !e.SlackUnscopedReads)) {
		return ErrRequestField // a Slack path must be exactly a listed method, since fields apply only to the methods that take them
	}
	contentType := ""
	if len(contentTypes) == 1 {
		contentType = contentTypes[0]
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ErrRequestField
	}
	var form url.Values
	var object map[string]json.RawMessage
	if len(bytes.TrimSpace(body)) > 0 {
		media, _, err := mime.ParseMediaType(contentType)
		switch {
		case err != nil:
			return ErrRequestField
		case media == "application/json":
			if object, err = uniqueObject(body); err != nil {
				return ErrRequestField
			}
		case media == "application/x-www-form-urlencoded":
			if form, err = url.ParseQuery(string(body)); err != nil {
				return ErrRequestField
			}
		default:
			return ErrRequestField
		}
	}
	// A vendor's parser may read a key as another name (PHP drops leading spaces, cuts at NUL), so Slack requests may use only their method's parameters.
	slack := slackHost(e.Host)
	allowed := slackMethods[path] // none for a path that is not exactly a listed method
	refused := func(key string) bool {
		return (slack && !contains(allowed, key)) || strings.ContainsFunc(key, foldedRune)
	}
	for _, values := range []url.Values{query, form} {
		for key := range values {
			if refused(key) {
				return ErrRequestField
			}
		}
	}
	for key := range object {
		if refused(key) {
			return ErrRequestField
		}
	}
	for _, f := range e.RequestFields {
		// A Slack field limits the methods that take it; any key a method does not take was refused above, so none can slip past.
		if slack && !contains(allowed, f.Name) {
			continue
		}
		var found []string
		found = append(found, query[f.Name]...)
		found = append(found, form[f.Name]...)
		if raw, ok := object[f.Name]; ok {
			var s string
			if json.Unmarshal(raw, &s) != nil {
				return ErrRequestField
			}
			found = append(found, s)
		}
		if len(found) != 1 || !contains(f.Values, found[0]) {
			return ErrRequestField
		}
	}
	return nil
}

func slackMethodList() []string {
	out := make([]string, 0, len(slackMethods))
	for p := range slackMethods {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func foldedRune(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r) || r == '[' || r == ']'
}

// uniqueObject decodes a JSON object with distinct top-level keys, since a vendor and the broker could read a repeated key differently.
func uniqueObject(body []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("bad key")
		}
		if _, dup := out[key]; dup {
			return nil, errors.New("duplicate key")
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out[key] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("not an object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return out, nil
}
