package httpcatalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// HTTPKeyOverrides selects broker-held keys for an Automation's existing read-only HTTP entries.
type HTTPKeyOverrides map[string]KeyRef

func (h *HTTPKeyOverrides) UnmarshalJSON(data []byte) error {
	fields, err := uniqueObject(data)
	if err != nil {
		return fmt.Errorf("httpKeys needs unique entry names: %w", err)
	}
	refs := make(HTTPKeyOverrides, len(fields))
	for name, raw := range fields {
		if _, err := uniqueObject(raw); err != nil {
			return fmt.Errorf("httpKeys %q needs a key reference with unique fields: %w", name, err)
		}
		var ref KeyRef
		if err := strictDecode(raw, &ref); err != nil {
			return err
		}
		refs[name] = ref
	}
	*h = refs
	return nil
}

func (a Automation) validateHTTPKeys() error {
	if limit := AutomationKeysMax(); len(a.HTTPKeys)+len(a.SlackBindings) > limit {
		return fmt.Errorf("httpKeys and slackBindings together list at most %d entry names", limit)
	}
	if a.HTTPKeys == nil {
		return a.validateSlackBindings()
	}
	if len(a.HTTPKeys) == 0 {
		return errors.New("httpKeys lists at least one existing entry name")
	}
	prefix, _ := keyPath()
	for name, ref := range a.HTTPKeys {
		if !idPattern.MatchString(name) || !a.Uses(name) {
			return fmt.Errorf("httpKeys %q must name one of the Automation's entries", name)
		}
		if !ref.valid() || !strings.HasPrefix(ref.Path, prefix+"/") || len(ref.Field) > 128 || !poolKeyField.MatchString(ref.Field) {
			return fmt.Errorf("httpKeys %q needs a key under %s/ with a plain field name", name, prefix)
		}
	}
	return a.validateSlackBindings()
}

func plainReadHTTPKey(e Entry) bool {
	if e.Kind != "" || !e.HeaderCredential() || e.Public || e.BasicUser || e.BasicPair || len(e.BasicPairs) > 0 ||
		e.ClientCertificate != nil || e.ClientCredentials != nil || e.CursorKeyExchange || e.BrowserSession != nil || e.SlackSocketMode != nil || len(e.Methods) == 0 {
		return false
	}
	for _, method := range e.Methods {
		if method != "GET" && method != "HEAD" {
			return false
		}
	}
	return true
}

// Include whole documents, so choosing another field cannot repurpose a credential.
func httpKeyCredentialDocs(e Entry) []KVRef {
	docs := []KVRef{{Mount: e.Key.Mount, Path: e.Key.Path}}
	for _, pair := range e.BasicPairs {
		docs = append(docs, KVRef{Mount: pair.Key.Mount, Path: pair.Key.Path})
	}
	if c := e.ClientCredentials; c != nil {
		docs = append(docs, c.Client)
	}
	if s := e.SlackSocketMode; s != nil {
		docs = append(docs, KVRef{Mount: s.Key.Mount, Path: s.Key.Path})
	}
	if c := e.ClientCertificate; c != nil {
		docs = append(docs, KVRef{Mount: c.Mount, Path: c.Path})
	}
	if m := e.Memgraph; m != nil {
		docs = append(docs, m.Login)
	}
	if b := e.BrowserSession; b != nil {
		docs = append(docs, b.User, b.Auth0.TokenClient)
		if b.AutomatedAuth != nil {
			docs = append(docs, b.AutomatedAuth.Key)
		}
	}
	return docs
}

func entryOwnsHTTPKey(e Entry, ref KeyRef) bool {
	return slices.Contains(httpKeyCredentialDocs(e), KVRef{Mount: ref.Mount, Path: ref.Path})
}

var errHTTPKeyOwnership = errors.New("ambiguous entry and Automation key ownership")

// privateKeys lists an Automation's httpKeys and slackBindings keys by entry name; slack marks a binding.
func (a Automation) privateKeys(yield func(name string, ref KeyRef, slack bool)) {
	for name, ref := range a.HTTPKeys {
		yield(name, ref, false)
	}
	for name, b := range a.SlackBindings {
		yield(name, b.Key, true)
	}
}

// Private keys belong only to their Automation, never an entry default or another Automation; one pass over every key, so a reload stays linear.
func checkHTTPKeys(entries map[string]Entry, autos map[string]Automation, reserved map[KVRef]bool) (map[KVRef]string, map[string]error, map[string]error) {
	owners := map[KVRef]string{}
	refs := map[KVRef]KeyRef{}
	profiles := map[KVRef]Entry{}
	slackDocs, seen := map[KVRef]bool{}, map[KVRef]bool{}
	covered := map[string]bool{}
	entryErrors, autoErrors := map[string]error{}, map[string]error{}
	for id, a := range autos {
		a.privateKeys(func(name string, ref KeyRef, _ bool) {
			if entryOwnsHTTPKey(entries[name], ref) {
				autoErrors[id] = errors.New("httpKeys and slackBindings cannot claim an entry's existing credential document")
			}
		})
	}
	for id, a := range autos {
		if autoErrors[id] != nil {
			continue
		}
		a.privateKeys(func(name string, ref KeyRef, slack bool) {
			doc := KVRef{Mount: ref.Mount, Path: ref.Path}
			if previous, ok := owners[doc]; ok && previous != id {
				autoErrors[id], autoErrors[previous] = errors.New("private HTTP key belongs to multiple Automations"), errors.New("private HTTP key belongs to multiple Automations")
			}
			owners[doc] = id
			if reserved[doc] {
				autoErrors[id] = errors.New("private HTTP key also belongs to a rejected Automation")
			}
			// A bot token serves one Slack entry, so no other grant can borrow its channels' reach.
			if (slack && seen[doc]) || slackDocs[doc] {
				autoErrors[id] = errors.New("a Slack binding's key serves only that one binding")
			}
			seen[doc], slackDocs[doc] = true, slackDocs[doc] || slack
			e, ok := entries[name]
			if slack {
				if !ok || !slackBindable(e) || (e.Key != (KeyRef{}) && e.Key.Mount != ref.Mount) {
					autoErrors[id] = fmt.Errorf("slackBindings %q needs a Slack Web API entry with an Authorization Bearer header on the same KV mount", name)
					return
				}
				// Socket Mode events follow the entry's own channels, so a binding with other channels would read past them.
				if e.SlackSocketMode != nil {
					autoErrors[id] = fmt.Errorf("slackBindings %q names an entry with slackSocketMode, whose events follow the entry's channels", name)
					return
				}
				covered[name] = true
				return
			}
			if !ok || !plainReadHTTPKey(e) || (e.Key != (KeyRef{}) && e.Key.Mount != ref.Mount) {
				autoErrors[id] = fmt.Errorf("httpKeys %q needs a GET/HEAD plain-header entry on the same KV mount", name)
				return
			}
			if slackHost(e.Host) && len(channelValues(&e)) == 0 {
				autoErrors[id] = fmt.Errorf("httpKeys %q names a Slack entry without channels; use slackBindings", name)
				return
			}
			covered[name] = true
			if previous, ok := profiles[doc]; ok && (refs[doc] != ref || !sameReadHTTPKeyBoundary(e, previous)) {
				autoErrors[id] = errors.New("one private HTTP key needs one field and profiles with the same authority and access restrictions")
			}
			profiles[doc], refs[doc] = e, ref
		})
	}
	for name, e := range entries {
		if (e.RequiresAutomationHTTPKey() || e.RequiresSlackBinding()) && !covered[name] {
			entryErrors[name] = errors.New("header entry without a default key needs an Automation httpKeys or slackBindings binding")
		}
		for _, doc := range httpKeyCredentialDocs(e) {
			if owner, ok := owners[doc]; (ok && autoErrors[owner] == nil) || reserved[doc] {
				entryErrors[name] = errHTTPKeyOwnership
			}
		}
	}
	return owners, entryErrors, autoErrors
}

func sameReadHTTPKeyBoundary(e, other Entry) bool {
	for _, pair := range [][2][]string{{e.Pools, other.Pools}, {e.Requires, other.Requires}} {
		left, right := slices.Clone(pair[0]), slices.Clone(pair[1])
		slices.Sort(left)
		slices.Sort(right)
		if !slices.Equal(left, right) {
			return false
		}
	}
	return plainReadHTTPKey(other) && e.Host == other.Host && e.Port == other.Port && e.Header == other.Header && e.Scheme == other.Scheme &&
		e.Tier == other.Tier && e.Expires == other.Expires
}

// isNull is a JSON null, which names no key, so a block holding one is dropped without refusing the reload.
func isNull(raw json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }

type namedKey struct {
	entry string
	ref   KeyRef
}

// Unknown metadata may be ignored for inventory; ambiguous references reject the reload.
func rejectedHTTPKeys(raw json.RawMessage) ([]namedKey, error) {
	fail := errors.New("cannot recover rejected HTTP key references")
	fields, err := uniqueObject(raw)
	if err != nil {
		return nil, fail
	}
	var recovered []namedKey
	for _, field := range []string{"httpKeys", "slackBindings"} {
		keys, ok := fields[field]
		if !ok || isNull(keys) {
			continue
		}
		refs, err := uniqueObject(keys)
		if err != nil {
			return nil, fail
		}
		for name, raw := range refs {
			if isNull(raw) {
				continue
			}
			if field == "slackBindings" {
				binding, err := uniqueObject(raw)
				if err != nil {
					return nil, fail
				}
				if raw, ok = binding["key"]; !ok || isNull(raw) {
					continue
				}
			}
			if _, err := uniqueObject(raw); err != nil {
				return nil, fail
			}
			var ref KeyRef
			if err := json.Unmarshal(raw, &ref); err != nil {
				return nil, fail
			}
			if ref.Mount != "" && ref.Path != "" {
				recovered = append(recovered, namedKey{name, ref})
			}
		}
	}
	return recovered, nil
}

func (a Automation) HTTPKey(entry string) (KeyRef, bool) {
	ref, ok := a.HTTPKeys[entry]
	return ref, ok
}
func (e Entry) RequiresAutomationHTTPKey() bool {
	return e.Key == (KeyRef{}) && plainReadHTTPKey(e)
}
func (c Catalog) HTTPKeyAutomation(ref KeyRef) string {
	return c.httpKeyOwners[KVRef{Mount: ref.Mount, Path: ref.Path}]
}
