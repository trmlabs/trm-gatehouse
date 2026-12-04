package httpcatalog

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

const (
	// AutomationKeysMaxEnv caps one Automation's httpKeys and slackBindings together, and one binding's channels; empty means the default.
	AutomationKeysMaxEnv     = "GATEHOUSE_CATALOG_AUTOMATION_KEYS_MAX"
	DefaultAutomationKeysMax = 100
	MaxAutomationKeysMax     = 10000
)

var automationKeysMax atomic.Int64 // 0 is DefaultAutomationKeysMax

// SetAutomationKeysMax sets the per-Automation private key and per-binding channel limit; empty restores the default.
func SetAutomationKeysMax(value string) error {
	if value == "" {
		automationKeysMax.Store(0)
		return nil
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 1 || n > MaxAutomationKeysMax {
		return fmt.Errorf("automation keys limit (--automation-keys-max or %s) must be a whole number from 1 to %d", AutomationKeysMaxEnv, MaxAutomationKeysMax)
	}
	automationKeysMax.Store(n)
	return nil
}

// AutomationKeysMax is the limit in force.
func AutomationKeysMax() int {
	if n := automationKeysMax.Load(); n != 0 {
		return int(n)
	}
	return DefaultAutomationKeysMax
}

// SlackBinding is one Automation's own bot token and channels on a Slack entry, replacing the entry's key and channel values for its runs.
type SlackBinding struct {
	Key      KeyRef   `json:"key"`
	Channels []string `json:"channels"`
}

// SlackBindings maps a Slack entry the Automation lists to its binding.
type SlackBindings map[string]SlackBinding

func (s *SlackBindings) UnmarshalJSON(data []byte) error {
	fields, err := uniqueObject(data)
	if err != nil {
		return fmt.Errorf("slackBindings needs unique entry names: %w", err)
	}
	out := make(SlackBindings, len(fields))
	for name, raw := range fields {
		if _, err := uniqueObject(raw); err != nil {
			return fmt.Errorf("slackBindings %q needs an object with unique fields: %w", name, err)
		}
		var b SlackBinding
		if err := strictDecode(raw, &b); err != nil {
			return err
		}
		out[name] = b
	}
	*s = out
	return nil
}

func (a Automation) validateSlackBindings() error {
	if a.SlackBindings == nil {
		return nil
	}
	if len(a.SlackBindings) == 0 {
		return errors.New("slackBindings lists at least one entry name")
	}
	prefix, _ := keyPath()
	for name, b := range a.SlackBindings {
		if !idPattern.MatchString(name) || !a.Uses(name) {
			return fmt.Errorf("slackBindings %q must name one of the Automation's entries", name)
		}
		if _, ok := a.HTTPKeys[name]; ok {
			return fmt.Errorf("slackBindings %q is also in httpKeys; an entry takes one private key", name)
		}
		if !b.Key.valid() || !strings.HasPrefix(b.Key.Path, prefix+"/") || len(b.Key.Field) > 128 || !poolKeyField.MatchString(b.Key.Field) {
			return fmt.Errorf("slackBindings %q needs a key under %s/ with a plain field name", name, prefix)
		}
		if len(b.Channels) == 0 || len(b.Channels) > AutomationKeysMax() {
			return fmt.Errorf("slackBindings %q lists from one to %d channels", name, AutomationKeysMax())
		}
		slices.Sort(b.Channels)
		for i, c := range b.Channels {
			if !slackChannel.MatchString(c) || (i > 0 && b.Channels[i-1] == c) {
				return fmt.Errorf("slackBindings %q channel %q must be a distinct channel ID (C...), never a person, direct or group conversation", name, c)
			}
		}
	}
	return nil
}

// slackBindable is a Slack Web API entry whose bot token an Automation's binding may supply.
func slackBindable(e Entry) bool {
	return e.Kind == "" && slackHost(e.Host) && e.Header == "Authorization" && e.Scheme == "Bearer" && !e.Public && !e.BasicUser && !e.BasicPair &&
		len(e.BasicPairs) == 0 && e.ClientCertificate == nil && e.ClientCredentials == nil && !e.CursorKeyExchange && e.BrowserSession == nil
}

// RequiresSlackBinding is a Slack entry with no default bot token: only an Automation's own binding (or httpKeys) serves it.
func (e Entry) RequiresSlackBinding() bool {
	return e.Key == (KeyRef{}) && slackBindable(e)
}

func channelValues(e *Entry) []string {
	for _, f := range e.RequestFields {
		if f.Name == "channel" {
			return f.Values
		}
	}
	return nil
}

// WithSlackChannels is a copy of the entry whose channel values are the binding's, so request checks hold the caller to its own channels.
func (e Entry) WithSlackChannels(channels []string) *Entry {
	fields := make([]RequestField, 0, len(e.RequestFields)+1)
	for _, f := range e.RequestFields {
		if f.Name != "channel" {
			fields = append(fields, f)
		}
	}
	fields = append(fields, RequestField{Name: "channel", Values: channels})
	e.RequestFields = fields
	return &e
}

func (a Automation) SlackBinding(entry string) (SlackBinding, bool) {
	b, ok := a.SlackBindings[entry]
	return b, ok
}
