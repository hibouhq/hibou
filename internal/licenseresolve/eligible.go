package licenseresolve

import (
	"crypto/sha512"
	"encoding/base64"
	"path"
	"strings"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
	"golang.org/x/mod/module"
)

const (
	ReasonPrivateScope       = "private_scope"
	ReasonUnverifiedIdentity = "unverified_identity"
	ReasonProviderDisabled   = "provider_disabled"
	ReasonUnsupportedSystem  = "unsupported_system"
)

const (
	RouteGo     = "go"
	RouteCargo  = "cargo"
	RouteNPM    = "npm"
	RouteGitHub = "github"
)

// Routes controls which public recovery endpoints are configured.
type Routes struct {
	Go       bool
	GoLocal  bool
	Cargo    bool
	NPM      bool
	GitHub   bool
	Maven    bool
	NuGet    bool
	PyPI     bool
	RubyGems bool
}

// Any reports whether at least one recovery route is enabled.
func (r Routes) Any() bool {
	return r.Go || r.GoLocal || r.Cargo || r.NPM || r.GitHub || r.Maven || r.NuGet || r.PyPI || r.RubyGems
}

// Eligible checks whether an occurrence binding can be used for public recovery.
// When permitted it returns (route, ""); otherwise it returns ("", reason)
// using ADR-064 gap codes.
func Eligible(b license.Binding, purl string, privateNamespaces []string, routes Routes) (route string, reason string) {
	if depsdev.IsPrivate(purl, privateNamespaces) || b.Origin == "private" {
		return "", ReasonPrivateScope
	}
	switch b.Origin {
	case "", "unknown", "local":
		return "", ReasonUnverifiedIdentity
	case "go":
		k, canonical, ok := depsdev.ParsePurl(purl)
		if !ok || canonical != purl || k.System != depsdev.SystemGo || b.Repository != "" || b.Commit != "" || !ValidGoSum(b.Integrity) || !ValidGoModule(k.Name, k.Version) {
			return "", ReasonUnverifiedIdentity
		}
		if !routes.Go && !routes.GoLocal {
			return "", ReasonProviderDisabled
		}
		return RouteGo, ""
	case "crates.io":
		if !strings.HasPrefix(purl, "pkg:cargo/") || !isHexDigest(b.Integrity, 64) {
			return "", ReasonUnverifiedIdentity
		}
		if !routes.Cargo {
			return "", ReasonProviderDisabled
		}
		return RouteCargo, ""
	case "registry.npmjs.org":
		if !strings.HasPrefix(purl, "pkg:npm/") || !hasSHA512Token(b.Integrity) {
			return "", ReasonUnverifiedIdentity
		}
		if !routes.NPM {
			return "", ReasonProviderDisabled
		}
		return RouteNPM, ""
	case "maven", "nuget", "pypi", "rubygems":
		key, canonical, ok := depsdev.ParsePurl(purl)
		if !ok || canonical != purl || !strings.EqualFold(key.System, b.Origin) || b.Repository != "" || b.Commit != "" {
			return "", ReasonUnverifiedIdentity
		}
		if _, _, ok := depsdev.ArtifactHash(key.System, b.Integrity); !ok {
			return "", ReasonUnverifiedIdentity
		}
		switch b.Origin {
		case "maven":
			if routes.Maven {
				return b.Origin, ""
			}
		case "nuget":
			if routes.NuGet {
				return b.Origin, ""
			}
		case "pypi":
			if routes.PyPI {
				return b.Origin, ""
			}
		case "rubygems":
			if routes.RubyGems {
				return b.Origin, ""
			}
		}
		return "", ReasonProviderDisabled
	case "github.com":
		if !isValidGitHubBinding(b) {
			return "", ReasonUnverifiedIdentity
		}
		if !routes.GitHub {
			return "", ReasonProviderDisabled
		}
		return RouteGitHub, ""
	default:
		return "", ReasonUnsupportedSystem
	}
}

// ValidGoSum accepts only canonical full-module h1 digests.
func ValidGoSum(s string) bool {
	value, ok := strings.CutPrefix(s, "h1:")
	if !ok || len(value) != 44 {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32
}

// Go inventories may omit the leading v from a module version.
func ValidGoModule(name, version string) bool {
	v := "v" + strings.TrimPrefix(version, "v")
	return module.CanonicalVersion(v) == v && module.Check(name, v) == nil
}

func isHexDigest(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hasSHA512Token(integrity string) bool {
	for _, token := range strings.Fields(integrity) {
		if ValidSHA512(token) {
			return true
		}
	}
	return false
}

func isValidGitHubBinding(b license.Binding) bool {
	if !isHexDigest(b.Commit, 40) {
		return false
	}
	repo := strings.TrimSpace(b.Repository)
	if repo == "" || strings.Count(repo, "/") != 1 || path.Clean(repo) != repo {
		return false
	}
	owner, name, ok := strings.Cut(repo, "/")
	return ok && owner != "" && owner != "." && owner != ".." && name != "" && name != "." && name != ".."
}

// ValidSHA512 requires a complete digest, including when both inputs carry
// the same malformed token.
func ValidSHA512(token string) bool {
	encoded, ok := strings.CutPrefix(token, "sha512-")
	if !ok || len(encoded) != base64.StdEncoding.EncodedLen(sha512.Size) {
		return false
	}
	digest, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return err == nil && len(digest) == sha512.Size
}

// ValidPublicBinding validates an artifact selected for manual approval.
func ValidPublicBinding(purl string, b license.Binding) bool {
	k, _, ok := depsdev.ParsePurl(purl)
	if !ok || strings.ContainsAny(purl, "?#") || len(purl) > 1024 || len(b.Integrity) > 256 || len(b.Repository) > 256 {
		return false
	}
	if _, deny := Eligible(b, purl, nil, Routes{Go: true, NPM: true, Cargo: true, GitHub: true}); deny != "" {
		return false
	}
	if b.Origin == "github.com" {
		return b.Integrity == "" && (k.System == "NPM" || k.System == "CARGO")
	}
	return b.Repository == "" && b.Commit == ""
}
