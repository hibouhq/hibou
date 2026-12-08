// Package toolchain selects preprovisioned, operator-approved executables from
// repository constraints. Repository data never chooses executable locations.
package toolchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"deps.dev/util/semver"
)

const MaxProfiles = 32

var (
	profileID    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	imageRef     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[a-f0-9]{64}$`)
	ExactVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
)

type Profile struct {
	ID          string `json:"id"`
	Image       string `json:"image"`
	NPMPath     string `json:"npmPath,omitempty"`
	NPMVersion  string `json:"npmVersion,omitempty"`
	NodePath    string `json:"nodePath,omitempty"`
	NodeVersion string `json:"nodeVersion,omitempty"`
	ToolPath    string `json:"toolPath,omitempty"`
}

// HasNPM reports whether the profile provides a Node/npm toolchain for npm modules.
// Base profiles omit all Node/npm fields and serve pure-Go Maven/Python workloads.
func (p Profile) HasNPM() bool {
	return p.NPMPath != "" || p.NPMVersion != "" || p.NodePath != "" || p.NodeVersion != "" || p.ToolPath != ""
}

type Selection struct {
	ID          string            `json:"id"`
	Fingerprint string            `json:"fingerprint"`
	NodeVersion string            `json:"node_version"`
	NPMVersion  string            `json:"npm_version"`
	InputSHA256 map[string]string `json:"input_sha256"`
}

func ParseCatalog(data []byte) ([]Profile, error) {
	if len(data) > 128<<10 {
		return nil, errors.New("approved toolchain catalog exceeds size limit")
	}
	var profiles []Profile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profiles); err != nil {
		return nil, fmt.Errorf("invalid approved toolchain catalog: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("toolchain catalog requires exactly one JSON array")
	}
	if err := ValidateCatalog(profiles); err != nil {
		return nil, err
	}
	slices.SortFunc(profiles, func(a, b Profile) int { return strings.Compare(a.ID, b.ID) })
	return profiles, nil
}

func ValidateCatalog(profiles []Profile) error {
	if len(profiles) == 0 || len(profiles) > MaxProfiles {
		return errors.New("approve between one and 32 toolchain profiles")
	}
	seen := map[string]bool{}
	for _, profile := range profiles {
		if !profileID.MatchString(profile.ID) || seen[profile.ID] || !imageRef.MatchString(profile.Image) {
			return errors.New("toolchain profiles require unique valid IDs and digest-pinned images")
		}
		seen[profile.ID] = true
		if !profile.HasNPM() {
			continue
		}
		for _, value := range []string{profile.NPMPath, profile.NodePath} {
			if !path.IsAbs(value) || path.Clean(value) != value || strings.ContainsAny(value, "\x00\r\n\t ") {
				return fmt.Errorf("profile %s requires clean absolute executable paths", profile.ID)
			}
		}
		if !ExactVersion.MatchString(profile.NPMVersion) || !ExactVersion.MatchString(strings.TrimPrefix(profile.NodeVersion, "v")) {
			return fmt.Errorf("profile %s requires exact npm/node versions", profile.ID)
		}
		for _, v := range []string{profile.NPMVersion, strings.TrimPrefix(profile.NodeVersion, "v")} {
			parsed, err := semver.NPM.Parse(v)
			if err != nil {
				return fmt.Errorf("profile %s has an invalid version: %w", profile.ID, err)
			}
			if parsed.IsPrerelease() {
				return fmt.Errorf("profile %s cannot approve a prerelease toolchain", profile.ID)
			}
		}
		if profile.ToolPath == "" {
			return fmt.Errorf("profile %s requires a tool PATH", profile.ID)
		}
		for _, value := range strings.Split(profile.ToolPath, ":") {
			if !path.IsAbs(value) || path.Clean(value) != value || strings.ContainsAny(value, "\x00\r\n\t ") {
				return fmt.Errorf("profile %s tool PATH entries must be clean absolute paths", profile.ID)
			}
		}
	}
	return nil
}

func (p Profile) Fingerprint() string {
	data, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return Hash(data)
}

func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Select chooses highest compatible stable Node, then npm, then lexical ID.
// No matching installed profile is an error, never a download or latest lookup.
func Select(profiles []Profile, files map[string][]byte, manifest string) (Profile, Selection, error) {
	if err := ValidateCatalog(profiles); err != nil {
		return Profile{}, Selection{}, err
	}
	requirements, err := Discover(files, manifest)
	if err != nil {
		return Profile{}, Selection{}, err
	}
	var matches []Profile
	for _, profile := range profiles {
		if !profile.HasNPM() {
			continue
		}
		if requirements.accepts(profile) {
			matches = append(matches, profile)
		}
	}
	if len(matches) == 0 {
		return Profile{}, Selection{}, errors.New("no approved toolchain satisfies the committed Node/npm requirements; provision a compatible profile")
	}
	slices.SortFunc(matches, func(a, b Profile) int {
		an, _ := semver.NPM.Parse(strings.TrimPrefix(a.NodeVersion, "v"))
		bn, _ := semver.NPM.Parse(strings.TrimPrefix(b.NodeVersion, "v"))
		if cmp := an.Compare(bn); cmp != 0 {
			return -cmp
		}
		av, _ := semver.NPM.Parse(a.NPMVersion)
		bv, _ := semver.NPM.Parse(b.NPMVersion)
		if cmp := av.Compare(bv); cmp != 0 {
			return -cmp
		}
		return strings.Compare(a.ID, b.ID)
	})
	selected := matches[0]
	return selected, Selection{
		ID: selected.ID, Fingerprint: selected.Fingerprint(), NodeVersion: selected.NodeVersion,
		NPMVersion: selected.NPMVersion, InputSHA256: requirements.InputSHA256,
	}, nil
}

// SelectBase returns the operator-approved profile used for non-npm workloads
// (Maven, Python). Dedicated base profiles without Node/npm fields are
// preferred over Node/npm profiles when both appear in the catalog.
func SelectBase(profiles []Profile) (Profile, error) {
	if len(profiles) == 0 {
		return Profile{}, errors.New("no approved remediation profile configured")
	}
	for _, profile := range profiles {
		if !profile.HasNPM() {
			return profile, nil
		}
	}
	return profiles[0], nil
}

func Resolve(profiles []Profile, selected Selection) (Profile, error) {
	for _, profile := range profiles {
		if profile.ID == selected.ID && profile.Fingerprint() == selected.Fingerprint {
			return profile, nil
		}
	}
	return Profile{}, errors.New("selected approved toolchain changed or was removed; prepare a new draft")
}
