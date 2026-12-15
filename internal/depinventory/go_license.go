package depinventory

import (
	"io"
	"os"
	"path"
	"strings"
	"sync"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/notices"
)

var vendorClassifier = sync.OnceValues(notices.NewClassifier)

func vendorLicensePath(file string) bool {
	prefix, rel, ok := strings.Cut("/"+file, "/vendor/")
	if !ok || skipDirPattern.MatchString(prefix) {
		return false
	}
	if rel == "modules.txt" {
		return true
	}
	switch path.Base(rel) {
	case "LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING":
		return true
	}
	return false
}

// Only read regular files beneath the checkout. A server-side extraction
// must never consult another build's GOMODCACHE.
func vendorFile(root *os.Root, file string, limit int64) []byte {
	info, err := root.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil
	}
	f, err := root.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil
	}
	return data
}

// Go h1 sums cover the module file tree. Resolve vendored modules locally
// using the exact module/version pair and ignore replacement directives.
func addVendorLicenses(root *os.Root, components []Component, limit int) {
	versions := map[string]map[string]string{}
	for i := range components {
		c := &components[i]
		if c.Ecosystem != "go" || path.Base(c.Path) != "go.mod" || c.Version == "" || module.CheckPath(c.Name) != nil {
			continue
		}
		dir := path.Join(path.Dir(c.Path), "vendor")
		if versions[dir] == nil {
			versions[dir] = map[string]string{}
			data := vendorFile(root, path.Join(dir, "modules.txt"), int64(limit))
			for line := range strings.SplitSeq(string(data), "\n") {
				if !strings.HasPrefix(line, "# ") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) != 3 {
					continue
				}
				versions[dir][fields[1]] = fields[2]
			}
		}
		if versions[dir][c.Name] != "v"+strings.TrimPrefix(c.Version, "v") {
			continue
		}
		for _, base := range []string{"LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"} {
			file := path.Join(dir, c.Name, base)
			data := vendorFile(root, file, min(int64(limit), 128<<10))
			if len(data) == 0 {
				continue
			}
			classifier, err := vendorClassifier()
			if err != nil {
				return
			}
			id, _ := classifier.Classify(data)
			if id != "" {
				c.Declarations = append(c.Declarations, license.Declaration{Source: "go-vendor", Binding: license.Binding{Origin: "local", Path: file}, Raw: []string{id}})
			}
		}
	}
}

// Bind only required modules to the adjacent go.sum. Historical versions,
// go.mod-only checksums and replaced modules cannot authorize a ZIP lookup.
func addGoSums(root *os.Root, components []Component, limit int) {
	byDir := map[string]map[module.Version]string{}
	workspaces := map[string]map[string]bool{}
	for i := range components {
		c := &components[i]
		if c.Ecosystem != "go" || path.Base(c.Path) != "go.mod" || len(c.Declarations) > 0 || !licenseresolve.ValidGoModule(c.Name, c.Version) {
			continue
		}
		dir := path.Dir(c.Path)
		sums, found := byDir[dir]
		if !found {
			sums = goModuleSums(root, dir, limit, workspaces)
			byDir[dir] = sums
		}
		key := module.Version{Path: c.Name, Version: "v" + strings.TrimPrefix(c.Version, "v")}
		if sum := sums[key]; sum != "" {
			c.Declarations = append(c.Declarations, license.Declaration{Source: "go.sum", Binding: license.Binding{Origin: "go", Integrity: sum, Path: path.Join(dir, "go.sum")}})
		}
	}
}

func goModuleSums(root *os.Root, dir string, limit int, workspaces map[string]map[string]bool) map[module.Version]string {
	data := vendorFile(root, path.Join(dir, "go.sum"), int64(limit))
	if len(data) == 0 {
		return nil
	}
	mod, err := modfile.Parse("go.mod", vendorFile(root, path.Join(dir, "go.mod"), int64(limit)), nil)
	if err != nil {
		return nil
	}
	blocked := map[string]bool{}
	for _, r := range mod.Replace {
		blocked[r.Old.Path] = true
		blocked[r.New.Path] = true
	}
	workspace := workspaceModules(root, dir, limit, workspaces)
	if workspace == nil {
		return nil
	}
	sums := map[module.Version]string{}
	for _, r := range mod.Require {
		if !blocked[r.Mod.Path] && !workspace[r.Mod.Path] {
			sums[r.Mod] = ""
		}
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		key := module.Version{Path: f[0], Version: f[1]}
		if prev, ok := sums[key]; ok {
			if !licenseresolve.ValidGoSum(f[2]) || prev != "" && prev != f[2] {
				delete(sums, key)
			} else {
				sums[key] = f[2]
			}
		}
	}
	return sums
}

// Cache the workspace and its local modules once across sibling go.mod files.
// An unreadable workspace cannot authorize recovery.
func workspaceModules(root *os.Root, dir string, limit int, cache map[string]map[string]bool) map[string]bool {
	for parent := dir; ; parent = path.Dir(parent) {
		file := path.Join(parent, "go.work")
		if blocked, ok := cache[file]; ok {
			return blocked
		}
		_, err := root.Lstat(file)
		if os.IsNotExist(err) {
			if parent == "." {
				return map[string]bool{}
			}
			continue
		}
		if err != nil {
			return nil
		}
		cache[file] = nil
		work, err := modfile.ParseWork(file, vendorFile(root, file, int64(limit)), nil)
		if err != nil || work.Go == nil {
			return nil
		}
		blocked := map[string]bool{}
		for _, r := range work.Replace {
			blocked[r.Old.Path] = true
			blocked[r.New.Path] = true
		}
		for _, use := range work.Use {
			if path.IsAbs(use.Path) {
				return nil
			}
			m := modfile.ModulePath(vendorFile(root, path.Join(parent, use.Path, "go.mod"), int64(limit)))
			if m == "" {
				return nil
			}
			blocked[m] = true
		}
		cache[file] = blocked
		return blocked
	}
}
