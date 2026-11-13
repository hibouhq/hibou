package toolchain

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"

	"deps.dev/util/semver"
)

type Requirements struct {
	Node        []string
	NPM         []string
	InputSHA256 map[string]string
}

func RuntimeFile(name string) bool {
	switch name {
	case ".nvmrc", ".node-version", ".tool-versions":
		return true
	}
	return false
}

// Discover intersects all applicable constraints instead of silently choosing
// one conflicting declaration. Only the nearest file of each pin kind applies.
func Discover(files map[string][]byte, manifest string) (Requirements, error) {
	result := Requirements{InputSHA256: map[string]string{}}
	if !validPath(manifest) || path.Base(manifest) != "package.json" {
		return result, errors.New("toolchain discovery requires a safe package.json path")
	}
	data, exists := files[manifest]
	if !exists || len(data) > 16<<20 {
		return result, errors.New("committed package.json unavailable for toolchain discovery")
	}
	result.InputSHA256[manifest] = Hash(data)
	var pkg struct {
		PackageManager string            `json:"packageManager"`
		Engines        map[string]string `json:"engines"`
		Volta          map[string]string `json:"volta"`
		DevEngines     json.RawMessage   `json:"devEngines"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return result, fmt.Errorf("invalid toolchain declarations: %w", err)
	}
	if pkg.PackageManager != "" {
		exact, ok := strings.CutPrefix(pkg.PackageManager, "npm@")
		if !ok || !version.MatchString(exact) {
			return result, errors.New("packageManager must pin an exact supported npm version")
		}
		result.NPM = append(result.NPM, exact)
	}
	for name, constraint := range pkg.Engines {
		switch name {
		case "node":
			result.Node = append(result.Node, constraint)
		case "npm":
			result.NPM = append(result.NPM, constraint)
		}
	}
	for name, constraint := range pkg.Volta {
		switch name {
		case "node":
			result.Node = append(result.Node, constraint)
		case "npm":
			result.NPM = append(result.NPM, constraint)
		default:
			return result, errors.New("volta configuration includes an unsupported toolchain entry")
		}
	}
	if len(pkg.DevEngines) > 0 && string(pkg.DevEngines) != "null" {
		if err := result.devEngines(pkg.DevEngines); err != nil {
			return result, err
		}
	}
	for _, name := range []string{".nvmrc", ".node-version", ".tool-versions"} {
		for dir := path.Dir(manifest); ; dir = path.Dir(dir) {
			file := path.Join(dir, name)
			if contents, ok := files[file]; ok {
				if len(contents) > 4096 || strings.ContainsAny(string(contents), "\x00\r") {
					return result, errors.New("runtime pin exceeds supported text/size limits")
				}
				result.InputSHA256[file] = Hash(contents)
				if name == ".tool-versions" {
					if err := result.toolVersions(string(contents)); err != nil {
						return result, err
					}
				} else {
					constraint := strings.TrimSpace(string(contents))
					if constraint == "" || strings.ContainsAny(constraint, "\n#") {
						return result, errors.New("runtime pin requires one explicit Node version or semver range")
					}
					result.Node = append(result.Node, strings.TrimPrefix(constraint, "v"))
				}
				break
			}
			if dir == "." {
				break
			}
		}
	}
	for _, constraints := range [][]string{result.Node, result.NPM} {
		for _, constraint := range constraints {
			if strings.TrimSpace(constraint) == "" || len(constraint) > 256 {
				return result, errors.New("empty or oversized toolchain constraint")
			}
			if _, err := semver.NPM.ParseConstraint(constraint); err != nil {
				return result, fmt.Errorf("unsupported Node/npm constraint %q: use explicit semver, not dynamic aliases or executable expressions", constraint)
			}
		}
	}
	return result, nil
}

func (r *Requirements) toolVersions(data string) error {
	found := false
	for _, line := range strings.Split(data, "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 || !version.MatchString(strings.TrimPrefix(fields[1], "v")) {
			return errors.New(".tool-versions requires one explicit version per supported tool")
		}
		switch fields[0] {
		case "node", "nodejs":
			r.Node = append(r.Node, strings.TrimPrefix(fields[1], "v"))
		case "npm":
			r.NPM = append(r.NPM, fields[1])
		default:
			return errors.New(".tool-versions includes an unsupported tool; no installer was invoked")
		}
		found = true
	}
	if !found {
		return errors.New(".tool-versions has no supported runtime declaration")
	}
	return nil
}

func (r *Requirements) devEngines(data []byte) error {
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return errors.New("devEngines must be an object")
	}
	for kind, raw := range entries {
		if kind != "runtime" && kind != "packageManager" {
			return errors.New("devEngines includes unsupported platform/toolchain constraints")
		}
		var values []json.RawMessage
		if strings.HasPrefix(strings.TrimSpace(string(raw)), "[") {
			if err := json.Unmarshal(raw, &values); err != nil {
				return err
			}
		} else {
			values = []json.RawMessage{raw}
		}
		if len(values) != 1 {
			return errors.New("devEngines requires one supported runtime/package manager")
		}
		var entry struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			OnFail  string `json:"onFail"`
		}
		if err := json.Unmarshal(values[0], &entry); err != nil {
			return err
		}
		if entry.OnFail != "" && entry.OnFail != "error" {
			return errors.New("devEngines warning/ignore policies cannot weaken toolchain compatibility")
		}
		switch {
		case kind == "runtime" && entry.Name == "node":
			r.Node = append(r.Node, entry.Version)
		case kind == "packageManager" && entry.Name == "npm":
			r.NPM = append(r.NPM, entry.Version)
		default:
			return errors.New("devEngines requires supported node/npm names")
		}
	}
	return nil
}

func (r Requirements) accepts(p Profile) bool {
	for _, item := range []struct {
		value       string
		constraints []string
	}{{strings.TrimPrefix(p.NodeVersion, "v"), r.Node}, {p.NPMVersion, r.NPM}} {
		v, err := semver.NPM.Parse(item.value)
		if err != nil || v.IsPrerelease() {
			return false
		}
		for _, raw := range item.constraints {
			constraint, err := semver.NPM.ParseConstraint(raw)
			if err != nil || !constraint.Match(item.value) {
				return false
			}
		}
	}
	return true
}

func Check(files map[string][]byte, manifest, nodeVersion, npmVersion string) error {
	requirements, err := Discover(files, manifest)
	if err != nil {
		return err
	}
	for _, entry := range []struct {
		version     string
		constraints []string
	}{{strings.TrimPrefix(nodeVersion, "v"), requirements.Node}, {npmVersion, requirements.NPM}} {
		for _, raw := range entry.constraints {
			constraint, err := semver.NPM.ParseConstraint(raw)
			if err != nil || entry.version == "" || !constraint.Match(entry.version) {
				return errors.New("approved toolchain does not satisfy all committed Node/npm constraints")
			}
		}
	}
	return nil
}

func validPath(p string) bool {
	if p == "" || path.IsAbs(p) || path.Clean(p) != p || strings.ContainsAny(p, "\\\x00\r\n\t") {
		return false
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == ".." || strings.EqualFold(segment, ".git") {
			return false
		}
	}
	return true
}
