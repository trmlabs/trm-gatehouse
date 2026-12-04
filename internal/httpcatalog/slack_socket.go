package httpcatalog

import (
	"errors"
	"fmt"
	"strings"
)

// SlackSocketHost is the name workers open a Socket Mode WebSocket to; the broker dials the host Slack names for each connection instead.
const SlackSocketHost = "wss.slack.com"

// SlackSocketOpenPath is the Web API method that hands out a Socket Mode URL; the broker answers it and calls Slack itself at upgrade time.
const SlackSocketOpenPath = "/api/apps.connections.open"

// SlackSocketPath is the only path a worker may open a Socket Mode WebSocket on.
const SlackSocketPath = "/link/"

// SlackSocketMode lets listed pools receive the entry's Slack app events over Socket Mode, limited to the entry's listed channels.
// Key is the app-level token, which only the broker reads; Placeholder is what a worker sends for it to apps.connections.open.
type SlackSocketMode struct {
	Placeholder string   `json:"placeholder"`
	Key         KeyRef   `json:"key"`
	Pools       []string `json:"pools"`
}

func (e *Entry) normalizeSlackSocketMode() error {
	s := e.SlackSocketMode
	if s == nil {
		return nil
	}
	switch {
	case e.Kind != "" || !slackHost(e.Host):
		return errors.New("slackSocketMode applies to header entries on a Slack Web API host only")
	case e.Header != "Authorization" || e.Scheme != "Bearer" || e.BasicUser || e.BasicPair || e.BasicPairs != nil || e.ClientCredentials != nil ||
		e.CursorKeyExchange || e.ClientCertificate != nil || e.Key == (KeyRef{}):
		return errors.New("slackSocketMode needs an Authorization Bearer entry with its own bot key")
	case len(e.SlackChannels()) == 0:
		return errors.New("slackSocketMode needs requestFields listing the channel IDs whose events reach the pool")
	case !placeholder.MatchString(s.Placeholder) || s.Placeholder == e.Placeholder:
		return errors.New("slackSocketMode placeholder must look like __vault_NAME__ and differ from the entry's")
	case !s.Key.valid() || s.Key == e.Key:
		prefix, _ := keyPath()
		return fmt.Errorf("slackSocketMode key needs a KV mount, a path under %s/ and a field, apart from the bot key", prefix)
	case len(s.Pools) == 0:
		return errors.New("slackSocketMode must list the pools it is granted to")
	}
	seen := map[string]bool{}
	for _, pool := range s.Pools {
		if seen[pool] || !contains(e.Pools, pool) {
			return fmt.Errorf("slackSocketMode pool %q must be listed once and be one of the entry's pools", pool)
		}
		seen[pool] = true
	}
	return nil
}

// SlackChannels are the channel IDs the entry's requestFields list.
func (e *Entry) SlackChannels() []string {
	return channelValues(e)
}

// checkSlackSockets gives each pool at most one Socket Mode entry and each app token one entry, since Slack sends an event to one socket.
func checkSlackSockets(entries []Entry) error {
	owner := map[string]string{}
	tokens := map[KeyRef]string{}
	for _, e := range entries {
		if e.SlackSocketMode == nil {
			continue
		}
		if other, ok := tokens[e.SlackSocketMode.Key]; ok {
			return fmt.Errorf("entries %q and %q both name one Slack app token for Socket Mode", other, e.Name)
		}
		tokens[e.SlackSocketMode.Key] = e.Name
		for _, pool := range e.SlackSocketMode.Pools {
			if other, ok := owner[pool]; ok {
				return fmt.Errorf("entries %q and %q both grant Slack Socket Mode to pool %q", other, e.Name, pool)
			}
			owner[pool] = e.Name
		}
	}
	return nil
}

// slackSocketClaims mirrors checkSlackSockets for the tolerant loader, so both entries in a conflict are dropped.
func slackSocketClaims(e Entry) []claim {
	s := e.SlackSocketMode
	if s == nil {
		return nil
	}
	k := s.Key
	claims := []claim{{key: "slack socket token " + k.Mount + "\x00" + k.Path + "\x00" + k.Field, reason: "names a Slack app token another entry also names for Socket Mode"}}
	for _, pool := range s.Pools {
		claims = append(claims, claim{key: "slack socket pool " + pool, reason: "grants Slack Socket Mode to a pool another entry also grants"})
	}
	return claims
}

// slackSocketEntry is the entry granting pool Socket Mode, or nil.
func (c Catalog) slackSocketEntry(pool string) *Entry {
	for i := range c.entries {
		if s := c.entries[i].SlackSocketMode; s != nil && contains(s.Pools, pool) {
			return &c.entries[i]
		}
	}
	return nil
}

func (c Catalog) anySlackSocket(match func(*Entry) bool) bool {
	for i := range c.entries {
		if c.entries[i].SlackSocketMode != nil && match(&c.entries[i]) {
			return true
		}
	}
	return false
}

// SlackSocketEntry is the current entry granting pool Socket Mode under name, so a reloaded catalog that drops or renames it ends the socket.
func (c Catalog) SlackSocketEntry(name, pool string) *Entry {
	if e := c.slackSocketEntry(pool); e != nil && e.Name == name && !e.Expired(entryClock()) {
		return e
	}
	return nil
}

// SlackSocketMatch reports whether a request is Socket Mode's: apps.connections.open on a Socket Mode entry's host, or anything on SlackSocketHost.
// The entry is the pool's; ErrPool, ErrUnlisted or ErrExpired say why there is none to serve.
func (c Catalog) SlackSocketMatch(host string, port int, path, pool string) (*Entry, bool, error) {
	host = strings.ToLower(host)
	socket := host == SlackSocketHost && port == 443
	open := path == SlackSocketOpenPath && c.anySlackSocket(func(e *Entry) bool { return e.Host == host && e.Port == port })
	if !socket && !open {
		return nil, false, nil
	}
	e := c.slackSocketEntry(pool)
	switch {
	case e == nil && socket && !c.anySlackSocket(func(*Entry) bool { return true }):
		return nil, true, ErrUnlisted
	case e == nil || (open && (e.Host != host || e.Port != port)):
		return nil, true, ErrPool
	case e.Expired(entryClock()):
		return e, true, ErrExpired
	}
	return e, true, nil
}
