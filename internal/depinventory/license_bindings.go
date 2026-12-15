package depinventory

import (
	"encoding/json"
	"io"
	"maps"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/hibouhq/hibou/internal/license"
)

type lockIdentity struct{ name, version string }

// Parse each relevant lock once, before the CycloneDX writer merges PURLs.
// No URL from the input is a fetch target.
func addLockDeclarations(dir string, components []Component, limit int) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()
	addVendorLicenses(root, components, limit)
	addGoSums(root, components, limit)
	files := map[string]map[lockIdentity]int{}
	for i, c := range components {
		if c.Version == "" || !hasLicenseLock(path.Base(c.Path)) {
			continue
		}
		if files[c.Path] == nil {
			files[c.Path] = map[lockIdentity]int{}
		}
		files[c.Path][lockKey(path.Base(c.Path), c.Name, c.Version)] = i
	}
	for file, ids := range files {
		f, err := root.Open(file)
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
		f.Close()
		if err != nil || len(data) > limit {
			continue
		}
		base := path.Base(file)
		overridden := registryOverride(root, file)
		add := func(name, version string, d license.Declaration) {
			if i, ok := ids[lockKey(base, name, version)]; ok {
				if overridden(name) {
					d.Binding = license.Binding{Origin: "private", Path: file}
				}
				components[i].Declarations = append(components[i].Declarations, d)
			}
		}
		if base != "Cargo.lock" && base != "package-lock.json" && base != "npm-shrinkwrap.json" {
			addArtifactChecksums(file, data, add)
			continue
		}
		if base == "Cargo.lock" {
			var lock struct {
				Package []struct{ Name, Version, Source, Checksum string }
			}
			if toml.Unmarshal(data, &lock) != nil {
				continue
			}
			for _, pkg := range lock.Package {
				b := license.Binding{Origin: "private", Path: file}
				switch pkg.Source {
				case "registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/":
					b.Origin = "crates.io"
					b.Integrity = pkg.Checksum
				case "":
					if pkg.Checksum == "" {
						continue
					}
					b.Origin = "unknown"
					b.Integrity = pkg.Checksum
				default:
					gitBinding(&b, pkg.Source)
				}
				add(pkg.Name, pkg.Version, license.Declaration{Source: "cargo", Binding: b})
			}
			continue
		}
		var lock struct {
			Packages map[string]struct {
				Name, Version, Resolved, Integrity string
				License                            json.RawMessage
				Link                               bool
			}
		}
		if json.Unmarshal(data, &lock) != nil {
			continue
		}
		for _, loc := range slices.Sorted(maps.Keys(lock.Packages)) {
			pkg := lock.Packages[loc]
			if pkg.Link || !strings.HasPrefix(loc, "node_modules/") {
				continue
			}
			name := pkg.Name
			if name == "" {
				name = loc[strings.LastIndex(loc, "node_modules/")+len("node_modules/"):]
			}
			b := license.Binding{Origin: "private", Path: file, Integrity: pkg.Integrity}
			if u, err := url.Parse(pkg.Resolved); err == nil && u.Scheme == "https" && u.Host == "registry.npmjs.org" && u.User == nil {
				b.Origin = "registry.npmjs.org"
			} else {
				gitBinding(&b, pkg.Resolved)
			}
			d := license.Declaration{Source: "npm", Binding: b}
			var value string
			if json.Unmarshal(pkg.License, &value) == nil && value != "" {
				d.Raw = []string{value}
			}
			add(name, pkg.Version, d)
		}
	}
}

func gitBinding(b *license.Binding, source string) {
	if !strings.HasPrefix(source, "git+https://") {
		return
	}
	u, err := url.Parse(strings.TrimPrefix(source, "git+"))
	if err != nil || u.User != nil || u.Host != "github.com" || len(u.Fragment) != 40 || strings.Trim(u.Fragment, "0123456789abcdef") != "" {
		return
	}
	repo := strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), ".git")
	if strings.Count(repo, "/") != 1 || path.Clean(repo) != repo {
		return
	}
	b.Origin = "github.com"
	b.Repository = repo
	b.Commit = u.Fragment
}
