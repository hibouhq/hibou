package depinventory

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"

	"github.com/hibouhq/hibou/internal/license"
)

// A lock can omit its source when the package manager inherits an
// alternate registry. Keep checksums local when config overrides the route.
func registryOverride(root *os.Root, file string) func(string) bool {
	blockAll := func(string) bool { return true }
	scoped := map[string]bool{}
	blocked := func(name string) bool { scope, _, _ := strings.Cut(name, "/"); return scoped[strings.ToLower(scope)] }
	var configs []string
	var setting string
	switch path.Base(file) {
	case "packages.lock.json":
		configs = []string{"NuGet.Config", "nuget.config", "NuGet.config"}
		setting = "packagesources"
	case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock":
		configs = []string{".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml"}
		setting = "registry"
	case "Pipfile.lock", "poetry.lock", "uv.lock":
		configs = []string{"pip.conf", "pip.ini"}
		setting = "index-url"
	default:
		if !strings.HasPrefix(path.Base(file), "requirements") {
			return blocked
		}
		configs = []string{"pip.conf", "pip.ini"}
		setting = "index-url"
	}
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		for _, config := range configs {
			name := path.Join(dir, config)
			info, err := root.Lstat(name)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
				return blockAll
			}
			f, err := root.Open(name)
			if err != nil {
				return blockAll
			}
			data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
			f.Close()
			if err != nil || len(data) > 1<<20 {
				return blockAll
			}
			for line := range strings.SplitSeq(strings.ToLower(string(data)), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
					continue
				}
				if config == ".npmrc" {
					key, raw, _ := strings.Cut(line, "=")
					key = strings.TrimSpace(key)
					if key != "registry" && !strings.HasSuffix(key, ":registry") {
						continue
					}
					if knownHost(strings.TrimSpace(raw), "registry.npmjs.org") {
						continue
					}
					if strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry") {
						scoped[strings.TrimSuffix(key, ":registry")] = true
						continue
					}
					return blockAll
				}
				if !strings.Contains(line, setting) {
					continue
				}
				return blockAll
			}
		}
		if dir == "." || dir == "/" {
			return blocked
		}
	}
}

func hasLicenseLock(base string) bool {
	switch base {
	case "Cargo.lock", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock", "Pipfile.lock", "packages.lock.json", "verification-metadata.xml", "Gemfile.lock":
		return true
	}
	return strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}

func lockKey(base, name, version string) lockIdentity {
	switch base {
	case "uv.lock", "poetry.lock", "Pipfile.lock":
		name = normalizePython(name)
	case "packages.lock.json":
		name = strings.ToLower(name)
	default:
		if strings.HasPrefix(base, "requirements") {
			name = normalizePython(name)
		}
	}
	return lockIdentity{name, version}
}

type recordDigest func(name, version, origin, integrity string)

// An origin selects the checksum format. Only an exact provider match
// can turn the candidate into verified public package metadata.
func addArtifactChecksums(file string, data []byte, add func(string, string, license.Declaration)) {
	base := path.Base(file)
	type artifactKey struct {
		lockIdentity
		origin, integrity string
	}
	seen := map[artifactKey]bool{}
	record := func(name, version, origin, integrity string) {
		if version == "" || name == "" || integrity == "" {
			return
		}
		b := license.Binding{Origin: origin, Integrity: integrity, Path: file}
		id := artifactKey{lockKey(base, name, version), origin, integrity}
		if seen[id] {
			return
		}
		seen[id] = true
		add(name, version, license.Declaration{Source: base, Binding: b})
	}
	switch base {
	case "pnpm-lock.yaml":
		pnpmChecksums(data, record)
	case "yarn.lock":
		yarnChecksums(data, record)
	case "uv.lock", "poetry.lock":
		pythonChecksums(data, record)
	case "Pipfile.lock":
		pipenvChecksums(data, record)
	case "packages.lock.json":
		nugetChecksums(data, record)
	case "verification-metadata.xml":
		gradleChecksums(data, record)
	case "Gemfile.lock":
		gemChecksums(data, record)
	default:
		requirementsChecksums(data, record)
	}
}

func knownHost(raw string, hosts ...string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	for _, host := range hosts {
		if u.Host == host {
			return true
		}
	}
	return false
}

func pnpmChecksums(data []byte, record recordDigest) {
	var lock struct {
		Packages map[string]struct {
			Resolution struct{ Integrity, Tarball, Directory, Repo, Type string }
		}
	}
	if yaml.Unmarshal(data, &lock) != nil {
		return
	}
	for key, pkg := range lock.Packages {
		m := pnpmKeyPattern.FindStringSubmatch(key)
		r := pkg.Resolution
		if m == nil || r.Directory != "" || r.Repo != "" || r.Type != "" {
			continue
		}
		if r.Tarball != "" && !knownHost(r.Tarball, "registry.npmjs.org", "registry.yarnpkg.com") {
			continue
		}
		record(m[1], m[2], "registry.npmjs.org", r.Integrity)
	}
}

func yarnChecksums(data []byte, record recordDigest) {
	text := string(data)
	if !strings.Contains(text, "# yarn lockfile v1") {
		return
	}
	var name, version, resolved, integrity string
	flush := func() {
		if knownHost(resolved, "registry.npmjs.org", "registry.yarnpkg.com") {
			record(name, version, "registry.npmjs.org", integrity)
		}
	}
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			flush()
			name, version, resolved, integrity = "", "", "", ""
			if m := yarnEntryPattern.FindStringSubmatch(line); m != nil {
				name = m[1]
			}
			continue
		}
		key, value, _ := strings.Cut(strings.TrimPrefix(line, "  "), " ")
		value = strings.Trim(value, " \"")
		switch key {
		case "version":
			version = value
		case "resolved":
			resolved = value
		case "integrity":
			integrity = value
		}
	}
	flush()
}

// One deterministic archive per release keeps platform wheel sets bounded.
// The result is a package declaration, never evidence of installed file text.
func pythonDigest(values []string) string {
	best := ""
	for _, v := range values {
		h, ok := strings.CutPrefix(v, "sha256:")
		if !ok || len(h) != 64 {
			continue
		}
		if _, err := hex.DecodeString(h); err == nil && (best == "" || h < best) {
			best = h
		}
	}
	return strings.ToLower(best)
}

func pythonChecksums(data []byte, record recordDigest) {
	type artifact struct{ Hash, URL string }
	var lock struct {
		Package []struct {
			Name, Version string
			Source        *struct{ Registry, URL, Type string }
			Sdist         artifact
			Wheels, Files []artifact
		}
	}
	if toml.Unmarshal(data, &lock) != nil {
		return
	}
	for _, pkg := range lock.Package {
		if src := pkg.Source; src != nil && !knownHost(src.Registry, "pypi.org") && (src.Type != "legacy" || !knownHost(src.URL, "pypi.org")) {
			continue
		}
		var hashes []string
		for _, a := range append(pkg.Files, pkg.Wheels...) {
			if a.URL == "" || knownHost(a.URL, "files.pythonhosted.org") {
				hashes = append(hashes, a.Hash)
			}
		}
		if pkg.Sdist.Hash != "" && knownHost(pkg.Sdist.URL, "files.pythonhosted.org") {
			hashes = []string{pkg.Sdist.Hash}
		}
		record(pkg.Name, pkg.Version, "pypi", pythonDigest(hashes))
	}
}

func pipenvChecksums(data []byte, record recordDigest) {
	type entry struct {
		Version, Index, Git, Path, File string
		Hashes                          []string
	}
	var lock struct {
		Meta             struct{ Sources []struct{ Name, URL string } } `json:"_meta"`
		Default, Develop map[string]entry
	}
	if json.Unmarshal(data, &lock) != nil {
		return
	}
	for _, source := range lock.Meta.Sources {
		if !knownHost(source.URL, "pypi.org") {
			return
		}
	}
	for _, group := range []map[string]entry{lock.Default, lock.Develop} {
		for name, pkg := range group {
			version, pinned := strings.CutPrefix(pkg.Version, "==")
			if pinned && pkg.Git == "" && pkg.Path == "" && pkg.File == "" {
				record(name, version, "pypi", pythonDigest(pkg.Hashes))
			}
		}
	}
}

var requirementPin = regexp.MustCompile(`^([[:alnum:]_.-]+)(?:\[[^]]+\])?\s*==\s*([[:alnum:]_.+!-]+)(?:\s|;|$)`)

func requirementsChecksums(data []byte, record recordDigest) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\\\n", " ")
	for line := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "-") {
			return
		}
	}
	for line := range strings.SplitSeq(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		m := requirementPin.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		var hashes []string
		for _, field := range strings.Fields(line) {
			if h, ok := strings.CutPrefix(field, "--hash="); ok {
				hashes = append(hashes, h)
			}
		}
		record(m[1], m[2], "pypi", pythonDigest(hashes))
	}
}

func nugetChecksums(data []byte, record recordDigest) {
	var lock struct {
		Dependencies map[string]map[string]struct{ Type, Resolved, ContentHash string }
	}
	if json.Unmarshal(data, &lock) != nil {
		return
	}
	for _, target := range lock.Dependencies {
		for name, pkg := range target {
			if pkg.Type == "Direct" || pkg.Type == "Transitive" || pkg.Type == "CentralTransitive" {
				if pkg.ContentHash != "" {
					record(name, pkg.Resolved, "nuget", "sha512-"+pkg.ContentHash)
				}
			}
		}
	}
}

func gradleChecksums(data []byte, record recordDigest) {
	type digest struct {
		Value string `xml:"value,attr"`
	}
	var metadata struct {
		Components []struct {
			Group     string `xml:"group,attr"`
			Name      string `xml:"name,attr"`
			Version   string `xml:"version,attr"`
			Artifacts []struct {
				Name   string   `xml:"name,attr"`
				SHA256 []digest `xml:"sha256"`
				SHA512 []digest `xml:"sha512"`
			} `xml:"artifact"`
		} `xml:"components>component"`
	}
	if xml.Unmarshal(data, &metadata) != nil {
		return
	}
	for _, c := range metadata.Components {
		for _, a := range c.Artifacts {
			if a.Name != c.Name+"-"+c.Version+".jar" {
				continue
			}
			integrity := ""
			if len(a.SHA512) == 1 {
				if d, err := hex.DecodeString(a.SHA512[0].Value); err == nil && len(d) == 64 {
					integrity = "sha512-" + base64.StdEncoding.EncodeToString(d)
				}
			} else if len(a.SHA512) == 0 && len(a.SHA256) == 1 {
				integrity = a.SHA256[0].Value
			}
			record(c.Group+":"+c.Name, c.Version, "maven", integrity)
		}
	}
}

var gemChecksum = regexp.MustCompile(`^  ([^ ]+) \(([^)]+)\) sha256=([[:xdigit:]]{64})$`)

func gemChecksums(data []byte, record recordDigest) {
	section := ""
	public := false
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line != "" && !strings.HasPrefix(line, " ") {
			section = line
		}
		if section == "GEM" && strings.HasPrefix(line, "  remote: ") {
			if !knownHost(strings.TrimPrefix(line, "  remote: "), "rubygems.org") {
				return
			}
			public = true
		}
		if section == "GIT" || section == "PATH" {
			return
		}
	}
	if !public {
		return
	}
	section = ""
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line != "" && !strings.HasPrefix(line, " ") {
			section = line
		}
		if section == "CHECKSUMS" {
			if m := gemChecksum.FindStringSubmatch(line); m != nil {
				record(m[1], m[2], "rubygems", m[3])
			}
		}
	}
}
