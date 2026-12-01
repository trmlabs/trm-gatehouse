package mitm

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
)

// A refused path keeps the words of its names and replaces IDs, tokens and anything else that could hold a secret, with no query and a bounded length.
func TestShapePath(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"short names kept":      {"/aiserver/GetTeams/v1beta1", "/aiserver/GetTeams/v1beta1"},
		"20 bytes is an id":     {"/aiserver.v1.DashboardService/GetTeams", "/{id}/GetTeams"},
		"19 bytes is kept":      {"/workflowsandrecords", "/workflowsandrecords"},
		"mixed over 8 bytes":    {"/v1/base64Ids/base64Id", "/v1/{id}/base64Id"},
		"underscores kept":      {"/v1/payment_intents/list", "/v1/payment_intents/list"},
		"long camel case":       {"/aiserver.v1.AiService/StreamUnifiedChatWithTools", "/{id}/{id}"},
		"short humps kept":      {"/api/getUserById/getMe", "/api/getUserById/getMe"},
		"numbers":               {"/repos/acme/widgets/pulls/12345", "/repos/acme/widgets/pulls/{n}"},
		"uuid":                  {"/v1/runs/0b9e6f3a-1c2d-4e5f-8a9b-0c1d2e3f4a5b/logs", "/v1/runs/{uuid}/logs"},
		"commit sha":            {"/commits/4f1c2a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39", "/commits/{hex}"},
		"query dropped":         {"/v1/search?token=sk-live-123&q=x", "/v1/search"},
		"fragment dropped":      {"/v1/page#access_token=abc", "/v1/page"},
		"telegram bot token":    {"/bot123456:SECRET-TOKEN/sendMessage", "/{id}/sendMessage"},
		"real bot token":        {"/bot1234567890:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/getMe", "/{id}/getMe"},
		"webhook secret":        {"/services/T0123ABCD/B0123ABCD/XXXXXXXXXXXXXXXXXXXXXXXX", "/services/{id}/{id}/{id}"},
		"mixed token":           {"/hooks/B3n5d7HkT2pQ9wXz1yL4mN6r", "/hooks/{id}"},
		"lower digit token":     {"/v1/keys/a8f3k2j9x7q1", "/v1/keys/{id}"},
		"github token":          {"/x/ghp_abcdefABCDEF0123456789abcdefABCD", "/x/{id}"},
		"jwt":                   {"/v1/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "/v1/{id}"},
		"aws key":               {"/k/AKIAIOSFODNN7EXAMPLE", "/k/{id}"},
		"percent encoded":       {"/files/a%2Fb", "/files/{id}"},
		"base64 padding":        {"/blob/YWJjZGVm==", "/blob/{id}"},
		"email":                 {"/users/alice@example.com", "/users/{id}"},
		"long digits in a word": {"/orders/ord123456", "/orders/{id}"},
		"overlong segment":      {"/" + strings.Repeat("ab", 30), "/{id}"},
		"placeholder kept":      {"/v1/chat/__vault_LLM_KEY__/x", "/v1/chat/__vault_LLM_KEY__/x"},
		"shapes are stable":     {"/repos/{n}/{uuid}/{hex}/{id}/...", "/repos/{n}/{uuid}/{hex}/{id}/..."},
		"versions kept":         {"/v1beta1/projects/s3/oauth2/sha256", "/v1beta1/projects/s3/oauth2/sha256"},
		"unmatched passes":      {auditchain.PathUnmatched, auditchain.PathUnmatched},
		"empty passes":          {"", ""},
		"no leading slash":      {"*", "invalid"},
		"too many segments":     {strings.Repeat("/a", 20), strings.Repeat("/a", maxShapeSegments) + "/..."},
	} {
		if got := shapePath(tc.in, nil); got != tc.want {
			t.Errorf("%s: shapePath(%q) = %q, want %q", name, tc.in, got, tc.want)
		}
	}
}

// No random token of 20 or more characters survives, in any alphabet, all lower-case included.
func TestShapePathDropsRandomTokens(t *testing.T) {
	const lower, upper, digits = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
	for name, chars := range map[string]string{"lower": lower, "base62": lower + upper + digits, "lower and digits": lower + digits, "letters": lower + upper, "upper and digits": upper + digits, "base64url": lower + upper + digits + "-_"} {
		rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // seeded so a failing token reproduces
		for n := 0; n < 20000; n++ {
			b := make([]byte, 20+rng.IntN(60))
			for i := range b {
				b[i] = chars[rng.IntN(len(chars))]
			}
			if got := shapePath("/v1/"+string(b), nil); got != "/v1/{id}" {
				t.Fatalf("%s: token %q shaped %q, want /v1/{id}", name, b, got)
			}
		}
	}
	for _, token := range []string{"qwhzkxmvbtrlpdnfgsjc", "conversationshistoryx", "abcdefghijklmnopqrstuvwxyz"} {
		if got := shapePath("/"+token, nil); got != "/{id}" {
			t.Errorf("lower-case token %q shaped %q", token, got)
		}
	}
}

// A segment listed literally in the host's catalog path prefixes is kept however long; every other segment keeps the fail-closed rule.
func TestShapePathKeepsCatalogSegments(t *testing.T) {
	listed := map[string]bool{"aiserver.v1.DashboardService": true, "v1": true}
	for in, want := range map[string]string{
		"/aiserver.v1.DashboardService/GetTeams":                   "/aiserver.v1.DashboardService/GetTeams",
		"/aiserver.v1.DashboardService/StreamUnifiedChatWithTools": "/aiserver.v1.DashboardService/{id}",
		"/aiserver.v1.AiService/GetTeams":                          "/{id}/GetTeams",
		"/v1/qwhzkxmvbtrlpdnfgsjc":                                 "/v1/{id}",
	} {
		if got := shapePath(in, listed); got != want {
			t.Errorf("shapePath(%q) = %q, want %q", in, got, want)
		}
	}
}

// However long the path, its shape fits the bound and is a valid row path.
func TestShapePathIsBounded(t *testing.T) {
	long := strings.Repeat("/segmentname", 40)
	got := shapePath(long, nil)
	if len(got) > maxShapeBytes || !strings.HasSuffix(got, "/...") || auditchain.PathField(got) != got {
		t.Fatalf("shape of a long path: %d bytes %q", len(got), got)
	}
	wide := "/" + strings.Repeat("wordy", 9) + strings.Repeat("/name", 60)
	if got := shapePath(wide, nil); len(got) > maxShapeBytes || auditchain.PathField(got) != got {
		t.Fatalf("shape of a wide path: %d bytes %q", len(got), got)
	}
}
