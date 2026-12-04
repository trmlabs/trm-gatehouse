package httpcatalog

import (
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
)

const slackEntry = `{"name":"slack","host":"slack.com","pathPrefixes":["/api/chat.postMessage","/api/chat.update"],"methods":["POST"],
	"header":"Authorization","scheme":"Bearer","placeholder":"__vault_SLACK__","key":{"mount":"gatehouse","path":"vendors/slack","field":"key"},
	"pools":["pool-a"],"requestFields":[{"name":"channel","values":["C0123456789","C0987654321"]}]}`

func slackCatalog(t *testing.T) *Entry {
	t.Helper()
	c, err := Parse([]byte(`{"entries":[` + slackEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	return &e
}

func TestRequestFieldsLoadRules(t *testing.T) {
	slackCatalog(t)
	for name, doc := range map[string]string{
		"slack without a channel rule":  strings.Replace(slackEntry, `,"requestFields":[{"name":"channel","values":["C0123456789","C0987654321"]}]`, ``, 1),
		"slack with another rule only":  strings.Replace(slackEntry, `"name":"channel"`, `"name":"thread_ts"`, 1),
		"a direct message":              strings.Replace(slackEntry, `"C0987654321"`, `"D0987654321"`, 1),
		"a group conversation":          strings.Replace(slackEntry, `"C0987654321"`, `"G0987654321"`, 1),
		"a person":                      strings.Replace(slackEntry, `"C0987654321"`, `"U0987654321"`, 1),
		"a channel name":                strings.Replace(slackEntry, `"C0987654321"`, `"general"`, 1),
		"all of the Web API":            strings.Replace(slackEntry, `"/api/chat.postMessage","/api/chat.update"`, `"/api"`, 1),
		"the whole host":                strings.Replace(slackEntry, `"/api/chat.postMessage","/api/chat.update"`, `"/"`, 1),
		"a file upload":                 strings.Replace(slackEntry, `"/api/chat.update"`, `"/api/files.completeUploadExternal"`, 1),
		"an invite":                     strings.Replace(slackEntry, `"/api/chat.update"`, `"/api/conversations.invite"`, 1),
		"an ephemeral message":          strings.Replace(slackEntry, `"/api/chat.update"`, `"/api/chat.postEphemeral"`, 1),
		"a subdomain without the rule":  strings.Replace(strings.Replace(slackEntry, `"host":"slack.com"`, `"host":"api.slack.com"`, 1), `,"requestFields":[{"name":"channel","values":["C0123456789","C0987654321"]}]`, ``, 1),
		"a subdomain with another path": strings.Replace(strings.Replace(slackEntry, `"host":"slack.com"`, `"host":"api.slack.com"`, 1), `"/api/chat.update"`, `"/api/chat.postEphemeral"`, 1),
		"no values":                     strings.Replace(slackEntry, `"values":["C0123456789","C0987654321"]`, `"values":[]`, 1),
		"a repeated value":              strings.Replace(slackEntry, `"C0987654321"`, `"C0123456789"`, 1),
		"a repeated field":              strings.Replace(slackEntry, `}]}`, `},{"name":"channel","values":["C0123456789"]}]}`, 1),
		"on a non-header entry": `{"name":"g","kind":"git","host":"github.com","pools":["pool-a"],"requestFields":[{"name":"x","values":["y"]}],
			"git":{"appID":1,"installationID":2,"repos":[{"repo":"example-org/example-app","access":"read"}]}}`,
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	other := strings.NewReplacer(`"host":"slack.com"`, `"host":"api.linear.app"`, `"name":"channel"`, `"name":"teamId"`).Replace(slackEntry)
	if _, err := Parse([]byte(`{"entries":[` + other + `]}`)); err != nil {
		t.Errorf("non-Slack entry: %v", err)
	}
}

func TestRequestFieldsSlackMethodsOnly(t *testing.T) {
	c, err := Parse([]byte(`{"entries":[` + slackEntry + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/chat.postMessage", "/api/chat.update"} {
		if _, err := c.Match("slack.com", 443, "POST", path, "pool-a"); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	read := strings.Replace(slackEntry, `"/api/chat.postMessage","/api/chat.update"`,
		`"/api/reactions.add","/api/reactions.remove","/api/conversations.history","/api/conversations.replies"`, 1)
	rc, err := Parse([]byte(`{"entries":[` + strings.Replace(read, `"methods":["POST"]`, `"methods":["GET","POST"]`, 1) + `]}`))
	if err != nil {
		t.Fatalf("reaction and read methods: %v", err)
	}
	for _, path := range []string{"/api/reactions.add", "/api/reactions.remove", "/api/conversations.history", "/api/conversations.replies"} {
		if _, err := rc.Match("slack.com", 443, "GET", path, "pool-a"); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{"/api/files.completeUploadExternal", "/api/conversations.invite", "/api/chat.postEphemeral", "/api/chat.postMessageX", "/api"} {
		if _, err := c.Match("slack.com", 443, "POST", path, "pool-a"); !errors.Is(err, ErrUnlisted) {
			t.Errorf("%s: err=%v, want unlisted", path, err)
		}
	}
	sub := strings.Replace(slackEntry, `"host":"slack.com"`, `"host":"api.slack.com"`, 1)
	if _, err := Parse([]byte(`{"entries":[` + sub + `]}`)); err != nil {
		t.Errorf("subdomain with the rule and listed methods: %v", err)
	}
}

func TestSlackOperationNamesTheMethod(t *testing.T) {
	want := map[string]string{
		"/api/auth.test":             "slack.auth_test",
		"/api/chat.postMessage":      "slack.chat_post_message",
		"/api/chat.update":           "slack.chat_update",
		"/api/reactions.add":         "slack.reactions_add",
		"/api/reactions.remove":      "slack.reactions_remove",
		"/api/conversations.history": "slack.conversations_history",
		"/api/conversations.replies": "slack.conversations_replies",
		"/api/chat.delete":           "slack.chat_delete",
		"/api/files.info":            "slack.files_info",
		"/api/users.info":            "slack.users_info",
		"/api/users.lookupByEmail":   "slack.users_lookup_by_email",
	}
	if len(want) != len(slackMethods) {
		t.Fatalf("%d Slack methods, %d names checked", len(slackMethods), len(want))
	}
	slack := &Entry{Host: "slack.com"}
	for path := range slackMethods {
		got := slack.Operation(path)
		if err := (auditchain.Event{Event: auditchain.EventHTTPResponse, Operation: got}).Validate(); got != want[path] || err != nil {
			t.Errorf("%s: %q (%v), want %q", path, got, err, want[path])
		}
	}
	for name, got := range map[string]string{
		"unlisted method":  slack.Operation("/api/conversations.invite"),
		"below a method":   slack.Operation("/api/chat.postMessage/x"),
		"another host":     (&Entry{Host: "api.linear.app"}).Operation("/api/chat.postMessage"),
		"no entry matched": (*Entry)(nil).Operation("/api/chat.postMessage"),
	} {
		if got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestRequestFieldsCheckRequests(t *testing.T) {
	e := slackCatalog(t)
	json := []string{"application/json; charset=utf-8"}
	form := []string{"application/x-www-form-urlencoded"}
	for _, tc := range []struct {
		name, query string
		types       []string
		body        string
		ok          bool
	}{
		{"listed channel in JSON", "", json, `{"channel":"C0123456789","text":"run done"}`, true},
		{"second listed channel", "", json, `{"text":"x","channel":"C0987654321","blocks":[{"channel":"D1"}]}`, true},
		{"escaped key and value", "", json, `{"\u0063hannel":"\u0043\u0030123456789"}`, true},
		{"escaped unlisted value", "", json, `{"channel":"\u0044\u0030123456789"}`, false},
		{"escaped duplicate key", "", json, `{"channel":"C0123456789","\u0063hannel":"D0123456789"}`, false},
		{"listed channel in a form", "", form, "channel=C0123456789&text=hi", true},
		{"listed channel in the query", "channel=C0123456789", nil, "", true},
		{"other parameters the method takes", "channel=C0123456789&thread_ts=1700000000.000100&unfurl_links=false", nil, "", true},
		{"unlisted channel", "", json, `{"channel":"C1111111111"}`, false},
		{"a person", "", json, `{"channel":"U0123456789"}`, false},
		{"no channel", "", json, `{"text":"x"}`, false},
		{"duplicate JSON key", "", json, `{"channel":"C0123456789","channel":"D0123456789"}`, false},
		{"query and body", "channel=C0123456789", json, `{"channel":"C0123456789"}`, false},
		{"twice in a form", "", form, "channel=C0123456789&channel=D1", false},
		{"twice in the query", "channel=C0123456789&channel=C0123456789", nil, "", false},
		{"not a string", "", json, `{"channel":["C0123456789"]}`, false},
		{"not an object", "", json, `[{"channel":"C0123456789"}]`, false},
		{"trailing data", "", json, `{"channel":"C0123456789"}{"channel":"D1"}`, false},
		{"trailing garbage", "", json, `{"channel":"C0123456789"} x`, false},
		{"trailing bracket and object", "", json, `{"channel":"C0123456789"}]{"channel":"D0123456789"}`, false},
		{"trailing comma and object", "", json, `{"channel":"C0123456789"},{"channel":"D0123456789"}`, false},
		{"trailing NUL", "", json, "{\"channel\":\"C0123456789\"}\x00", false},
		{"trailing whitespace", "", json, "{\"channel\":\"C0123456789\"}\r\n\t ", true},
		{"multipart", "", []string{"multipart/form-data; boundary=x"}, "--x\r\n", false},
		{"no content type", "", nil, `{"channel":"C0123456789"}`, false},
		{"two content types", "", []string{"application/json", "application/x-www-form-urlencoded"}, `{"channel":"C0123456789"}`, false},
		{"semicolon query", "channel=C0123456789;channel=D1", nil, "", false},
		{"array key in the query", "channel=C0123456789&channel[]=D0123456789", nil, "", false},
		{"indexed key in a form", "", form, "channel=C0123456789&channel[0]=D0123456789", false},
		{"array key in the query beside a form", "channel[]=D0123456789", form, "channel=C0123456789", false},
		{"leading space in the query", "channel=C0123456789&%20channel=D0123456789", nil, "", false},
		{"plus as a leading space in the query", "channel=C0123456789&+channel=D0123456789", nil, "", false},
		{"leading tab in the query", "channel=C0123456789&%09channel=D0123456789", nil, "", false},
		{"trailing space in the query", "channel=C0123456789&channel%20=D0123456789", nil, "", false},
		{"NUL in the query", "channel=C0123456789&channel%00=D0123456789", nil, "", false},
		{"NUL and more in the query", "channel=C0123456789&channel%00x=D0123456789", nil, "", false},
		{"leading space in a form", "", form, "channel=C0123456789&%20channel=D0123456789", false},
		{"NUL in a form", "", form, "channel=C0123456789&channel%00=D0123456789", false},
		{"NUL and more in a form", "", form, "channel=C0123456789&channel%00x=D0123456789", false},
		{"a key differing only by case in the query", "channel=C0123456789&Channel=D0123456789", nil, "", false},
		{"an upper-case key in a form", "", form, "channel=C0123456789&CHANNEL=D0123456789", false},
		{"a key differing only by case in JSON", "", json, `{"channel":"C0123456789","Channel":"D0123456789"}`, false},
		{"only a differently cased key", "Channel=C0123456789", nil, "", false},
		{"trailing space in a form", "", form, "channel=C0123456789&channel%20=D0123456789", false},
		{"plus as a trailing space in a form", "", form, "channel=C0123456789&channel+=D0123456789", false},
		{"trailing space in a JSON key", "", json, `{"channel":"C0123456789","channel ":"D0123456789"}`, false},
		{"a .x suffix in the query", "channel=C0123456789&channel.x=D0123456789", nil, "", false},
		{"a .x suffix in a form", "", form, "channel=C0123456789&channel.x=D0123456789", false},
		{"a .x suffix in a JSON key", "", json, `{"channel":"C0123456789","channel.x":"D0123456789"}`, false},
		{"leading space in the query beside JSON", "%20channel=D0123456789", json, `{"channel":"C0123456789"}`, false},
		{"leading space in a JSON key", "", json, `{"channel":"C0123456789"," channel":"D0123456789"}`, false},
		{"NUL in a JSON key", "", json, `{"channel":"C0123456789","channel\u0000":"D0123456789"}`, false},
		{"a parameter the method does not take", "channel_name=x", json, `{"channel":"C0123456789"}`, false},
		{"a dot for an underscore", "channel=C0123456789&thread.ts=1700000000.000100", nil, "", false},
		{"a token parameter", "", form, "channel=C0123456789&token=x", false},
		{"another method's parameter in JSON", "", json, `{"channel":"C0123456789","timestamp":"1700000000.000100"}`, false},
	} {
		err := e.CheckRequestFields("/api/chat.postMessage", tc.query, tc.types, []byte(tc.body))
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrRequestField)) {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	unlimited := Entry{}
	if err := unlimited.CheckRequestFields("/", "a=1;b", []string{"x/y", "z"}, []byte("anything")); err != nil {
		t.Errorf("an entry with no request fields refused: %v", err)
	}
}

func TestRequestFieldsSlackMethodParameters(t *testing.T) {
	all := strings.NewReplacer(`"/api/chat.postMessage","/api/chat.update"`,
		`"/api/chat.postMessage","/api/chat.update","/api/reactions.add","/api/reactions.remove","/api/conversations.history","/api/conversations.replies"`,
		`"methods":["POST"]`, `"methods":["GET","POST"]`).Replace(slackEntry)
	c, err := Parse([]byte(`{"entries":[` + all + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	form := []string{"application/x-www-form-urlencoded"}
	for _, tc := range []struct {
		path, query, body string
		ok                bool
	}{
		{"/api/chat.update", "", "channel=C0123456789&ts=1700000000.000100&text=done", true},
		{"/api/reactions.add", "", "channel=C0123456789&name=white_check_mark&timestamp=1700000000.000100", true},
		{"/api/conversations.history", "channel=C0123456789&limit=20&cursor=dXNlcjpVMDYx&oldest=1700000000", "", true},
		{"/api/conversations.replies", "channel=C0123456789&ts=1700000000.000100&limit=50", "", true},
		{"/api/chat.postMessage", "", "channel=C0123456789&ts=1700000000.000100&text=x", false},
		{"/api/reactions.add", "", "channel=C0123456789&name=eyes&file=F0123456789", false},
		{"/api/reactions.remove", "", "channel=C0123456789&name=github-approved&timestamp=1700000000.000100", true},
		{"/api/reactions.remove", "", "channel=C0123456789&name=eyes&file_comment=Fc0123456789", false},
		{"/api/conversations.history", "channel=C0123456789&ts=1700000000.000100", "", false},
		{"/api/chat.postMessage/x", "", "channel=C0123456789&text=x", false},
		{"/api/chat.postMessage/", "", "channel=C0123456789&text=x", false},
	} {
		types := form
		if tc.body == "" {
			types = nil
		}
		err := e.CheckRequestFields(tc.path, tc.query, types, []byte(tc.body))
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrRequestField)) {
			t.Errorf("%s %q %q: err=%v, want ok=%v", tc.path, tc.query, tc.body, err, tc.ok)
		}
	}
}

func TestRequestFieldsSlackChannelFreeMethods(t *testing.T) {
	var free []string
	for path, params := range slackMethods {
		if !contains(params, "channel") {
			free = append(free, path)
		} else if params[0] != "channel" {
			t.Errorf("%s: a method naming a conversation lists channel first: %v", path, params)
		}
	}
	if sort.Strings(free); strings.Join(free, ",") != "/api/auth.test,/api/files.info,/api/users.info,/api/users.lookupByEmail" {
		t.Fatalf("channel-free methods: %v", free)
	}
	withAuth := strings.NewReplacer(`"/api/chat.postMessage","/api/chat.update"`, `"/api/auth.test","/api/chat.postMessage"`,
		`"methods":["POST"]`, `"methods":["GET","POST"]`).Replace(slackEntry)
	c, err := Parse([]byte(`{"entries":[` + withAuth + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"GET", "POST"} {
		if _, err := c.Match("slack.com", 443, verb, "/api/auth.test", "pool-a"); err != nil {
			t.Errorf("%s auth.test: %v", verb, err)
		}
	}
	for _, path := range []string{"/api/conversations.join", "/api/users.list", "/api/team.info", "/api/auth.revoke", "/api/auth.testX"} {
		if _, err := c.Match("slack.com", 443, "POST", path, "pool-a"); !errors.Is(err, ErrUnlisted) {
			t.Errorf("%s: err=%v, want unlisted", path, err)
		}
	}
	for name, doc := range map[string]string{
		"a join":                           strings.Replace(withAuth, `"/api/auth.test"`, `"/api/conversations.join"`, 1),
		"an unlisted channel-free method":  strings.Replace(withAuth, `"/api/auth.test"`, `"/api/users.list"`, 1),
		"a file upload":                    strings.Replace(withAuth, `"/api/auth.test"`, `"/api/files.upload"`, 1),
		"auth.test without a channel rule": strings.Replace(withAuth, `,"requestFields":[{"name":"channel","values":["C0123456789","C0987654321"]}]`, ``, 1),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	e := c.Entries()[0]
	form, json := []string{"application/x-www-form-urlencoded"}, []string{"application/json; charset=utf-8"}
	for _, tc := range []struct {
		path, query, body string
		types             []string
		ok                bool
	}{
		{"/api/auth.test", "", "", form, true},
		{"/api/auth.test", "", "", nil, true},
		{"/api/auth.test", "", "{}", json, true},
		{"/api/auth.test", "", "channel=C0123456789", form, false},
		{"/api/auth.test", "token=xoxb-other", "", nil, false},
		{"/api/auth.test", "", `{"team_id":"T0123456789"}`, json, false},
		{"/api/auth.test/x", "", "", nil, false},
		{"/api/chat.postMessage", "", "text=x", form, false},
	} {
		err := e.CheckRequestFields(tc.path, tc.query, tc.types, []byte(tc.body))
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrRequestField)) {
			t.Errorf("%s %q %q: err=%v, want ok=%v", tc.path, tc.query, tc.body, err, tc.ok)
		}
	}
}

// chat.delete names its one conversation like a post; files.info, users.info and users.lookupByEmail name none and take only their own parameters.
func TestRequestFieldsSlackDeleteAndReads(t *testing.T) {
	all := strings.NewReplacer(`"/api/chat.postMessage","/api/chat.update"`, `"/api/chat.delete","/api/files.info","/api/users.info","/api/users.lookupByEmail"`,
		`"methods":["POST"]`, `"methods":["GET","POST"]`, `"pools"`, `"slackUnscopedReads":true,"pools"`).Replace(slackEntry)
	c, err := Parse([]byte(`{"entries":[` + all + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	form := []string{"application/x-www-form-urlencoded"}
	for _, tc := range []struct {
		path, query, body string
		ok                bool
	}{
		{"/api/chat.delete", "", "channel=C0123456789&ts=1700000000.000100", true},
		{"/api/chat.delete", "", "channel=C1111111111&ts=1700000000.000100", false},
		{"/api/chat.delete", "", "channel=D0123456789&ts=1700000000.000100", false},
		{"/api/chat.delete", "", "ts=1700000000.000100", false},
		{"/api/chat.delete", "", "channel=C0123456789&ts=1700000000.000100&text=x", false},
		{"/api/files.info", "file=F0123456789", "", true},
		{"/api/files.info", "", "file=F0123456789&count=10&page=2", true},
		{"/api/files.info", "file=F0123456789&channel=C0123456789", "", false},
		{"/api/files.info", "file=F0123456789&token=xoxb-other", "", false},
		{"/api/users.info", "user=U0123456789&include_locale=true", "", true},
		{"/api/users.info", "user=U0123456789&channel=C0123456789", "", false},
		{"/api/users.info", "users=U0123456789", "", false},
		{"/api/users.lookupByEmail", "", "email=someone%40example.com", true},
		{"/api/users.lookupByEmail", "", "email=someone%40example.com&user=U0123456789", false},
		{"/api/users.lookupByEmail", "", "email=someone%40example.com&Email=other%40example.com", false},
	} {
		types := form
		if tc.body == "" {
			types = nil
		}
		err := e.CheckRequestFields(tc.path, tc.query, types, []byte(tc.body))
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrRequestField)) {
			t.Errorf("%s %q %q: err=%v, want ok=%v", tc.path, tc.query, tc.body, err, tc.ok)
		}
	}
}

func TestRequestFieldsOtherVendorKeys(t *testing.T) {
	other := strings.NewReplacer(`"host":"slack.com"`, `"host":"api.example.com"`, `"pathPrefixes":["/api/chat.postMessage","/api/chat.update"]`,
		`"pathPrefixes":["/v1"]`, `"name":"channel"`, `"name":"teamId"`).Replace(slackEntry)
	c, err := Parse([]byte(`{"entries":[` + other + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	json := []string{"application/json"}
	form := []string{"application/x-www-form-urlencoded"}
	for _, tc := range []struct {
		name, query string
		types       []string
		body        string
		ok          bool
	}{
		{"plain keys", "teamId=C0123456789&teamId_name=x&first=10", nil, "", true},
		{"plain JSON keys", "", json, `{"teamId":"C0123456789","query":"{ issues { id } }"}`, true},
		{"leading space", "teamId=C0123456789&%20teamId=C0987654321", nil, "", false},
		{"NUL", "", form, "teamId=C0123456789&teamId%00=C0987654321", false},
		{"array key", "teamId=C0123456789&teamId[]=C0987654321", nil, "", false},
		{"bracket in another key", "teamId=C0123456789&filter[state]=open", nil, "", false},
		{"leading space in a JSON key", "", json, `{"teamId":"C0123456789"," teamId":"C0987654321"}`, false},
	} {
		err := e.CheckRequestFields("/v1/graphql", tc.query, tc.types, []byte(tc.body))
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrRequestField)) {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// files.info and the users reads escape the channel rule, so a channel-limited entry reaches them only by opting in.
func TestRequestFieldsSlackUnscopedReadsNeedOptIn(t *testing.T) {
	for path := range slackUnscopedReads {
		listed := strings.Replace(slackEntry, `"/api/chat.update"`, `"/api/chat.update","`+path+`"`, 1)
		if _, err := Parse([]byte(`{"entries":[` + listed + `]}`)); err == nil || !strings.Contains(err.Error(), "slackUnscopedReads") {
			t.Errorf("%s without slackUnscopedReads: %v", path, err)
		}
		optIn := strings.Replace(listed, `"pools"`, `"slackUnscopedReads":true,"pools"`, 1)
		if _, err := Parse([]byte(`{"entries":[` + optIn + `]}`)); err != nil {
			t.Errorf("%s with slackUnscopedReads: %v", path, err)
		}
	}
	for name, doc := range map[string]string{
		"an opt-in listing no unscoped read": strings.Replace(slackEntry, `"pools"`, `"slackUnscopedReads":true,"pools"`, 1),
		"an opt-in on another vendor": strings.NewReplacer(`"host":"slack.com"`, `"host":"api.example.com"`, `"pathPrefixes":["/api/chat.postMessage","/api/chat.update"]`,
			`"pathPrefixes":["/v1"]`, `"name":"channel"`, `"name":"teamId"`, `"pools"`, `"slackUnscopedReads":true,"pools"`).Replace(slackEntry),
	} {
		if _, err := Parse([]byte(`{"entries":[` + doc + `]}`)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	e := slackCatalog(t)
	for path := range slackUnscopedReads {
		if err := e.CheckRequestFields(path, "file=F0123456789", nil, nil); !errors.Is(err, ErrRequestField) {
			t.Errorf("%s on an entry without slackUnscopedReads: %v", path, err)
		}
	}
}

// A Slack field limits the methods that take it: a listed user bounds users.info, and posts and auth.test still pass.
func TestRequestFieldsSlackFieldsLimitTheMethodsThatTakeThem(t *testing.T) {
	doc := strings.NewReplacer(`"/api/chat.postMessage","/api/chat.update"`, `"/api/users.info","/api/chat.postMessage","/api/auth.test"`, `"methods":["POST"]`, `"methods":["GET","POST"]`,
		`"pools"`, `"slackUnscopedReads":true,"pools"`,
		`{"name":"channel","values":["C0123456789","C0987654321"]}`, `{"name":"channel","values":["C0123456789"]},{"name":"user","values":["U0123456789"]}`).Replace(slackEntry)
	c, err := Parse([]byte(`{"entries":[` + doc + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries()[0]
	for _, tc := range []struct {
		path, query string
		ok          bool
	}{
		{"/api/users.info", "user=U0123456789", true},
		{"/api/users.info", "user=U1111111111", false},
		{"/api/users.info", "include_locale=true", false},
		{"/api/chat.postMessage", "channel=C0123456789&text=hi", true},
		{"/api/chat.postMessage", "channel=C0123456789&user=U0123456789", false},
		{"/api/auth.test", "", true},
	} {
		if err := e.CheckRequestFields(tc.path, tc.query, nil, nil); (err == nil) != tc.ok {
			t.Errorf("%s %q: err=%v, want ok=%v", tc.path, tc.query, err, tc.ok)
		}
	}
	unused := strings.Replace(slackEntry, `{"name":"channel","values":["C0123456789","C0987654321"]}`, `{"name":"channel","values":["C0123456789"]},{"name":"user","values":["U0123456789"]}`, 1)
	if _, err := Parse([]byte(`{"entries":[` + unused + `]}`)); err == nil || !strings.Contains(err.Error(), "taken by none") {
		t.Errorf("a field no listed method takes: %v", err)
	}
}
