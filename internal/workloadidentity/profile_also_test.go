package workloadidentity

import "testing"

// On a pool with a Cursor and a Claude runner harness, a Pod marked as a Claude runner must run the Claude images and any other Pod the Cursor ones.
func TestProfileAlsoAdmitsTheSecondHarness(t *testing.T) {
	const cursorImage = "registry.example/cursor@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const claudeImage = "registry.example/claude@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	const otherImage = "registry.example/other@sha256:3333333333333333333333333333333333333333333333333333333333333333"
	d := &domain{issuer: "https://issuer.test", audience: "gatehouse"}
	base := Profile{Issuer: d.issuer, Audience: d.audience, Kind: IdentitySessionJWT, OwnerKind: "ServiceAccount", Namespaces: []string{"people"}}
	cursor, claude := base, base
	cursor.ImageDigests = []string{"sha256:1111111111111111111111111111111111111111111111111111111111111111"}
	claude.ImageDigests = []string{"sha256:2222222222222222222222222222222222222222222222222222222222222222"}
	cursor.Also = []Profile{claude}
	r := &Resolver{}
	r.SetProfiles(func(string) (Profile, bool) { return cursor, true })
	for _, c := range []struct {
		image  string
		marked bool
		want   bool
	}{
		{cursorImage, false, true},
		{claudeImage, true, true},
		{cursorImage, true, false},
		{claudeImage, false, false},
		{otherImage, false, false},
		{otherImage, true, false},
	} {
		if got := r.profileAdmits("people", d, IdentityPodToken, "people", "ServiceAccount", []string{c.image}, c.marked); got != c.want {
			t.Errorf("%s marked %v: admitted %v, want %v", c.image, c.marked, got, c.want)
		}
	}
	if r.profileAdmits("people", d, IdentityPodToken, "people", "ServiceAccount", []string{cursorImage, claudeImage}, true) {
		t.Error("a Pod mixing both harnesses' images was admitted")
	}
	if r.profileAdmits("people", d, IdentityServiceToken, "people", "", []string{claudeImage}, false) {
		t.Error("a service Pod was admitted by a sidecar harness")
	}
}
