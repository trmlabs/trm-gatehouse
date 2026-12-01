package workloadidentity

import (
	"slices"

	"github.com/trmlabs/trm-gatehouse/internal/imagerule"
)

const (
	IdentityPodToken      = "pod-token"
	IdentityServiceToken  = "service-token"
	IdentitySessionJWT    = "session-jwt"
	IdentityProxyAttested = "proxy-attested"
)

// Profile is the identity half of a pool's declared harness profile, held by the broker catalog so it can change at a reload.
type Profile struct {
	Name         string
	Issuer       string
	Audience     string
	Remote       bool
	Kind         string
	OwnerKind    string
	Namespaces   []string
	ImageDigests []string
	ImagePrefix  string // proxy-attested and service-token: images pulled from under this path
	// Also are a person pool's Claude runner harnesses beside its Cursor worker one: a Pod the spawn hook marked as a Claude runner must match
	// one of them, and any other Pod the profile itself, so a harness's images serve only its own vendor's tokens.
	Also []Profile
}

// ProfileSource returns the declared profile for a pool, or false when none is declared (the profile is then derived and checks nothing beyond the binding).
type ProfileSource func(pool string) (Profile, bool)

type profileSource struct{ fn ProfileSource }

// SetProfiles makes every admission also match the pool's declared profile.
func (r *Resolver) SetProfiles(fn ProfileSource) {
	r.profiles.Store(&profileSource{fn: fn})
}

// profileAdmits reports whether an admission matches the pool's declared profile; a pod-token Pod may
// serve a pod-token or session-jwt profile, since the session is checked later.
func (r *Resolver) profileAdmits(pool string, d *domain, kind, namespace, ownerKind string, images []string, claude bool) bool {
	src := r.profiles.Load()
	// A service Pod is admitted only under an explicit service-token profile; other kinds keep the derived profile.
	if src == nil || src.fn == nil {
		return kind != IdentityServiceToken
	}
	p, ok := src.fn(pool)
	if !ok {
		return kind != IdentityServiceToken
	}
	if kind != IdentityPodToken || len(p.Also) == 0 {
		return p.admits(d, kind, namespace, ownerKind, images)
	}
	if !claude {
		return p.admits(d, kind, namespace, ownerKind, images)
	}
	for _, other := range p.Also {
		if other.admits(d, kind, namespace, ownerKind, images) {
			return true
		}
	}
	return false
}

func (p Profile) admits(d *domain, kind, namespace, ownerKind string, images []string) bool {
	if p.Issuer != d.issuer || p.Audience != d.audience || p.Remote != d.remote {
		return false
	}
	switch kind {
	case IdentityProxyAttested:
		if p.Kind != IdentityProxyAttested {
			return false
		}
	case IdentityServiceToken:
		// A service Pod has no approved controller, and images are checked only when the profile lists a prefix or digests.
		if p.Kind != IdentityServiceToken || !slices.Contains(p.Namespaces, namespace) {
			return false
		}
		if (len(p.ImageDigests) != 0 || p.ImagePrefix != "") && len(images) == 0 {
			return false
		}
		for _, image := range images {
			if (len(p.ImageDigests) != 0 || p.ImagePrefix != "") && !imagerule.Allowed(image, p.ImagePrefix, p.ImageDigests) {
				return false
			}
		}
		return true
	default:
		if p.Kind != IdentityPodToken && p.Kind != IdentitySessionJWT {
			return false
		}
	}
	if !slices.Contains(p.Namespaces, namespace) || ownerKind != p.OwnerKind || len(images) == 0 {
		return false
	}
	for _, image := range images {
		if !imagerule.Allowed(image, p.ImagePrefix, p.ImageDigests) {
			return false
		}
	}
	return true
}

// proxyProfileAdmits requires the catalog profile the binding maps the namespace to, from the
// trust domain that verified the token; with none, the proxy admits nothing.
func (r *Resolver) proxyProfileAdmits(pp ProxyProfile, d *domain, a Attestation) bool {
	src := r.profiles.Load()
	if src == nil || src.fn == nil {
		return false
	}
	p, ok := src.fn(pp.Pool)
	if !ok || p.Name != pp.Profile || len(p.Namespaces) != 1 {
		return false
	}
	return p.ImagePrefix == pp.ImagePrefix && r.profileAdmits(pp.Pool, d, IdentityProxyAttested, a.Namespace, a.OwnerKind, a.Images, false)
}

// NamespaceSource finds the catalog pool claiming a namespace of the issuer's domain, and lists them.
type NamespaceSource interface {
	PoolFor(namespace, issuer string) (string, bool)
	Namespaces(issuer string) []string
}

type namespaceSource struct{ src NamespaceSource }

// SetNamespaces lets a proxy binding with catalogPools serve the namespaces the catalog's proxy-attested profiles claim.
func (r *Resolver) SetNamespaces(src NamespaceSource) {
	r.namespaces.Store(&namespaceSource{src: src})
}

// catalogProfile is the profile the catalog gives an attested namespace; one another binding lists by hand is not its.
func (r *Resolver) catalogProfile(binding *Binding, d *domain, namespace string) (ProxyProfile, bool) {
	ns, profiles := r.namespaces.Load(), r.profiles.Load()
	if ns == nil || ns.src == nil || profiles == nil || profiles.fn == nil {
		return ProxyProfile{}, false
	}
	if r.listedElsewhere(binding, namespace) {
		return ProxyProfile{}, false
	}
	pool, ok := ns.src.PoolFor(namespace, d.issuer)
	if !ok {
		return ProxyProfile{}, false
	}
	p, ok := profiles.fn(pool)
	if !ok {
		return ProxyProfile{}, false
	}
	return ProxyProfile{Namespace: namespace, Profile: p.Name, Pool: pool, ImagePrefix: p.ImagePrefix}, true
}

func (r *Resolver) listedElsewhere(binding *Binding, namespace string) bool {
	for i := range r.config.Bindings {
		if b := &r.config.Bindings[i]; b != binding && b.TrustDomain == binding.TrustDomain && b.Proxy != nil {
			if _, listed := b.Proxy.profileFor(namespace); listed {
				return true
			}
		}
	}
	return false
}
