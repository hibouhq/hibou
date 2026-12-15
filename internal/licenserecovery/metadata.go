package licenserecovery

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"net/url"
	"strings"
	"time"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
)

// These routes receive only current hash matches from the recovery queue.
// A registry declaration is mutable metadata, never archive or notice text.
func (r *Recoverer) recoverMetadata(ctx context.Context, c Candidate) Result {
	origin := c.Binding.Origin
	target, decode := r.metadataRequest(c)
	if target == "" || c.VerifyVersion {
		return failureResult(origin, licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	data, res, ok := r.fetch(ctx, origin, target, maxMetadataBytes, nil)
	if !ok {
		return res
	}
	raw, reason := decode(data, c)
	if reason != "" {
		return failureResult(origin, reason, retryMismatch)
	}
	if len(raw) == 0 || len(raw) > 32 {
		return failureResult(origin, ReasonNoLicense, retryNotFound)
	}
	for i, id := range raw {
		raw[i] = registryDeclaration(id)
		if raw[i] == "" {
			return failureResult(origin, ReasonNoLicense, retryNotFound)
		}
	}
	return Result{Provider: origin, Licenses: license.NormalizeSourceLicenses(origin, c.Ecosystem, raw), Retry: 30 * 24 * time.Hour,
		Evidence: map[string]any{"origin": origin, "integrity": c.Binding.Integrity, "source": "registry_metadata"}}
}

type metadataDecoder func([]byte, Candidate) ([]string, string)

func (r *Recoverer) metadataRequest(c Candidate) (string, metadataDecoder) {
	if !isCleanSegment(c.Name) || !isCleanSegment(c.Version) || strings.ContainsAny(c.Name+c.Version, "%?#\x00\r\n") {
		return "", nil
	}
	n, v := url.PathEscape(c.Name), url.PathEscape(c.Version)
	switch c.Binding.Origin {
	case "maven":
		group, artifact, ok := strings.Cut(c.Name, ":")
		if !ok || !isCleanSegment(artifact) || strings.Contains(artifact, ":") {
			return "", nil
		}
		parts := strings.Split(group, ".")
		for i, p := range parts {
			if !isCleanSegment(p) {
				return "", nil
			}
			parts[i] = url.PathEscape(p)
		}
		a := url.PathEscape(artifact)
		return r.cfg.MavenRegistryURL + "/" + strings.Join(parts, "/") + "/" + a + "/" + v + "/" + a + "-" + v + ".pom", pomLicenses
	case "nuget":
		return r.cfg.NuGetRegistryURL + "/" + n + "/" + url.PathEscape(strings.ToLower(c.Version)) + "/" + n + ".nuspec", nuspecLicenses
	case "pypi":
		return r.cfg.PyPIRegistryURL + "/pypi/" + n + "/" + v + "/json", pythonLicenses
	case "rubygems":
		return r.cfg.RubyGemsRegistryURL + "/api/v2/rubygems/" + n + "/versions/" + v + ".json", gemLicenses
	}
	return "", nil
}

func pomLicenses(data []byte, c Candidate) ([]string, string) {
	var p struct {
		XMLName       xml.Name `xml:"project"`
		Group         string   `xml:"groupId"`
		Artifact      string   `xml:"artifactId"`
		Version       string   `xml:"version"`
		ParentGroup   string   `xml:"parent>groupId"`
		ParentVersion string   `xml:"parent>version"`
		Licenses      []struct {
			Name string `xml:"name"`
		} `xml:"licenses>license"`
	}
	if xml.Unmarshal(data, &p) != nil {
		return nil, licenseresolve.ReasonUnverifiedIdentity
	}
	if p.Group == "" {
		p.Group = p.ParentGroup
	}
	if p.Version == "" {
		p.Version = p.ParentVersion
	}
	if strings.TrimSpace(p.Group)+":"+strings.TrimSpace(p.Artifact) != c.Name || strings.TrimSpace(p.Version) != c.Version {
		return nil, licenseresolve.ReasonUnverifiedIdentity
	}
	var ids []string
	for _, l := range p.Licenses {
		ids = append(ids, l.Name)
	}
	return ids, ""
}

func nuspecLicenses(data []byte, c Candidate) ([]string, string) {
	var pkg struct {
		XMLName xml.Name `xml:"package"`
		ID      string   `xml:"metadata>id"`
		Version string   `xml:"metadata>version"`
		License struct {
			Type  string `xml:"type,attr"`
			Value string `xml:",chardata"`
		} `xml:"metadata>license"`
	}
	if xml.Unmarshal(data, &pkg) != nil || !strings.EqualFold(pkg.ID, c.Name) || !strings.EqualFold(pkg.Version, c.Version) {
		return nil, licenseresolve.ReasonUnverifiedIdentity
	}
	if pkg.License.Type != "expression" {
		return nil, ReasonNoLicense
	}
	return []string{pkg.License.Value}, ""
}

func pythonLicenses(data []byte, c Candidate) ([]string, string) {
	var release struct {
		Info struct {
			Name, Version, License string
			Expression             string `json:"license_expression"`
		}
		URLs []struct{ Digests struct{ SHA256 string } }
	}
	if json.Unmarshal(data, &release) != nil || depsdev.NormalizePyPIName(release.Info.Name) != c.Name || release.Info.Version != c.Version {
		return nil, licenseresolve.ReasonUnverifiedIdentity
	}
	for _, file := range release.URLs {
		if strings.EqualFold(file.Digests.SHA256, c.Binding.Integrity) {
			if release.Info.Expression != "" {
				return []string{release.Info.Expression}, ""
			}
			return []string{release.Info.License}, ""
		}
	}
	return nil, ReasonIntegrityMismatch
}

func gemLicenses(data []byte, c Candidate) ([]string, string) {
	var gem struct {
		Name, Version, SHA string
		Licenses           []string
	}
	if json.Unmarshal(data, &gem) != nil || gem.Name != c.Name || gem.Version != c.Version {
		return nil, licenseresolve.ReasonUnverifiedIdentity
	}
	if !strings.EqualFold(gem.SHA, c.Binding.Integrity) {
		return nil, ReasonIntegrityMismatch
	}
	return gem.Licenses, ""
}

// Only map exact labels. A URL, arbitrary prose or an unknown part of a
// multi-license declaration cannot establish a license decision.
func registryDeclaration(raw string) string {
	if len(raw) > 4096 {
		return ""
	}
	id := strings.TrimSpace(raw)
	switch strings.ToLower(id) {
	case "eclipse public license 1.0", "eclipse public license - v 1.0":
		return "EPL-1.0"
	case "eclipse public license 2.0", "eclipse public license - v 2.0":
		return "EPL-2.0"
	case "apache license, version 2.0", "the apache software license, version 2.0", "apache license 2.0", "apache 2.0":
		return "Apache-2.0"
	case "mit license", "the mit license":
		return "MIT"
	}
	if license.ListedExpression(id) {
		return id
	}
	return ""
}
