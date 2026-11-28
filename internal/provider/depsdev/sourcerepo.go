package depsdev

import (
	"net/url"
	"strings"
)

const (
	relationSourceRepo    = "SOURCE_REPO"
	provenanceAttestation = "SLSA_ATTESTATION"
)

// forgeHosts are the hosts whose paths are case-insensitive, so a URL can
// be lowercased safely. The value says whether the repository is always
// the first two path segments (GitLab allows nested groups, so its path is
// kept whole).
var forgeHosts = map[string]bool{
	"github.com":    true,
	"bitbucket.org": true,
	"codeberg.org":  true,
	"gitlab.com":    false,
}

// SourceRepo returns the version's source repository, normalized by
// NormalizeSourceRepo, or "" when deps.dev names none.
//
// A project deps.dev tied to the version through a build attestation wins
// over what the package metadata declares: the metadata is whatever the
// publisher typed.
func (v *VersionInfo) SourceRepo() string {
	if v == nil {
		return ""
	}
	declared := ""
	for _, project := range v.RelatedProjects {
		if !strings.EqualFold(project.RelationType, relationSourceRepo) {
			continue
		}
		repo := NormalizeSourceRepo(project.ProjectKey.ID)
		if repo == "" {
			continue
		}
		if strings.EqualFold(project.RelationProvenance, provenanceAttestation) {
			return repo
		}
		if declared == "" {
			declared = repo
		}
	}
	if declared != "" {
		return declared
	}
	for _, link := range v.Links {
		if !strings.EqualFold(link.Label, relationSourceRepo) {
			continue
		}
		if repo := NormalizeSourceRepo(link.URL); repo != "" {
			return repo
		}
	}
	return ""
}

// NormalizeSourceRepo turns the spellings registries use for a repository
// ("git+https://github.com/nodejs/undici.git", "git@github.com:nodejs/
// undici.git", "github.com/nodejs/undici", "scm:git:git://...") into one
// form: "https://host/path", no ".git", no trailing slash.
//
// On the known forges the result is lowercased, because OSV stores those
// repositories lowercased and compares exactly, and cut to "owner/repo"
// where the forge has no nested groups.
// It returns "" for anything that is not a repository URL.
func NormalizeSourceRepo(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	for _, prefix := range []string{"scm:git:", "scm:", "git+"} {
		value = strings.TrimPrefix(value, prefix)
	}
	// scp-like syntax: git@host:owner/repo.git
	if at := strings.Index(value, "@"); at >= 0 && !strings.Contains(value, "://") {
		if host, path, ok := strings.Cut(value[at+1:], ":"); ok {
			value = "https://" + host + "/" + path
		}
	}
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	switch parsed.Scheme {
	case "https", "http", "git", "ssh", "git+ssh":
	default:
		return ""
	}
	host := strings.ToLower(parsed.Hostname())
	if !strings.Contains(host, ".") {
		return ""
	}
	path := strings.Trim(parsed.Path, "/")
	path = strings.TrimSuffix(path, ".git")
	if path == "" {
		return ""
	}
	if twoSegments, forge := forgeHosts[host]; forge {
		// GitLab separates the repository from what is inside it with "/-/".
		path, _, _ = strings.Cut(path, "/-/")
		segments := strings.Split(path, "/")
		if len(segments) < 2 || segments[0] == "" || segments[1] == "" {
			return ""
		}
		if twoSegments {
			path = segments[0] + "/" + strings.TrimSuffix(segments[1], ".git")
		}
		path = strings.ToLower(path)
	}
	return "https://" + host + "/" + path
}
