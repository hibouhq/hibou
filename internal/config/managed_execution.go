package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hibouhq/hibou/internal/toolchain"
)

const (
	RegistryTypeNPM   = "npm"
	RegistryTypeMaven = "maven"
	RegistryTypePyPI  = "pypi"

	// PublicNPMRegistryURL is the canonical public npm registry used when
	// allowPublicRegistries is enabled.
	PublicNPMRegistryURL   = "https://registry.npmjs.org"
	PublicMavenRegistryURL = "https://repo.maven.apache.org/maven2"
	PublicPyPIRegistryURL  = "https://pypi.org/simple"

	maxApprovedRegistries = 64
)

var approvedRegistryIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ApprovedRegistry defines one operator-approved upstream package registry or
// internal mirror. Credentials and CA bundles remain controller-local.
type ApprovedRegistry struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	URL         string `json:"url"`
	CAFile      string `json:"caFile,omitempty"`
	TokenFile   string `json:"tokenFile,omitempty"`
	AllowPublic bool   `json:"-"`
}

type ManagedExecutionConfig struct {
	Enabled               bool
	AllowPublicRegistries bool
	Profiles              []toolchain.Profile
	Registries            []ApprovedRegistry
}

// CanonicalRegistryType maps a manager or registry type identifier into its
// canonical allowlist type (npm, maven, or pypi).
func CanonicalRegistryType(managerOrType string) string {
	switch strings.ToLower(strings.TrimSpace(managerOrType)) {
	case RegistryTypeNPM:
		return RegistryTypeNPM
	case RegistryTypeMaven:
		return RegistryTypeMaven
	case "python", RegistryTypePyPI:
		return RegistryTypePyPI
	default:
		return ""
	}
}

func publicRegistryID(regType string) string {
	switch regType {
	case RegistryTypeNPM:
		return "public-npm"
	case RegistryTypeMaven:
		return "public-maven"
	case RegistryTypePyPI:
		return "public-pypi"
	default:
		return ""
	}
}

func isReservedPublicRegistryID(id string) bool {
	return id == "public-npm" || id == "public-maven" || id == "public-pypi"
}

func validateControllerSecretPath(raw, field string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.ContainsAny(raw, "\x00\r\n\t ") || !path.IsAbs(raw) || strings.Contains(raw, "..") {
		return "", fmt.Errorf("managed remediation registry %s must be a clean absolute path", field)
	}
	return path.Clean(raw), nil
}

// NormalizeRegistryURL validates and canonicalizes an operator-approved
// registry URL for the given ecosystem type.
func NormalizeRegistryURL(regType, rawURL string, allowPublic bool) (string, error) {
	canonicalType := CanonicalRegistryType(regType)
	if canonicalType == "" {
		return "", fmt.Errorf("unsupported registry type %q", regType)
	}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || strings.ContainsAny(trimmed, "\x00\r\n\t ") {
		return "", errors.New("managed remediation requires an explicit HTTPS registry URL without credentials, query or fragment")
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
		strings.Contains(u.Path, "..") ||
		(path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") && u.Path != "" && u.Path != "/") {
		return "", errors.New("managed remediation requires an explicit HTTPS registry URL without credentials, query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "443" {
		port = ""
	}
	cleanPath := strings.TrimSuffix(u.Path, "/")

	switch canonicalType {
	case RegistryTypeNPM:
		if host == "registry.npmjs.org" {
			if !allowPublic {
				return "", errors.New("managed remediation requires an explicit HTTPS internal npm mirror without credentials, query or fragment")
			}
			if (cleanPath != "" && cleanPath != "/") || port != "" {
				return "", errors.New("public registry.npmjs.org URL cannot include a custom port or path")
			}
			return PublicNPMRegistryURL, nil
		}
	case RegistryTypeMaven:
		if host == "repo.maven.apache.org" || host == "repo1.maven.apache.org" {
			if !allowPublic {
				return "", errors.New("managed remediation cannot target public Maven Central unless allowPublicRegistries is true")
			}
			if port != "" || cleanPath != "/maven2" {
				return "", errors.New("public Maven Central URL must target https://repo.maven.apache.org/maven2 without custom port or path")
			}
			return PublicMavenRegistryURL, nil
		}
	case RegistryTypePyPI:
		if host == "files.pythonhosted.org" {
			return "", errors.New("files.pythonhosted.org is a file host, not a PyPI Simple index URL")
		}
		if host == "pypi.org" {
			if !allowPublic {
				return "", errors.New("managed remediation cannot target public pypi.org unless allowPublicRegistries is true")
			}
			if port != "" || cleanPath != "/simple" {
				return "", errors.New("public pypi.org URL must target https://pypi.org/simple without custom port or path")
			}
			return PublicPyPIRegistryURL, nil
		}
	}

	normalizedHost := host
	if strings.Contains(host, ":") {
		normalizedHost = "[" + host + "]"
	}
	if port != "" {
		normalizedHost += ":" + port
	}
	return "https://" + normalizedHost + cleanPath, nil
}

func isCanonicalPublicRegistry(regType, normURL string) bool {
	switch regType {
	case RegistryTypeNPM:
		return normURL == PublicNPMRegistryURL
	case RegistryTypeMaven:
		return normURL == PublicMavenRegistryURL
	case RegistryTypePyPI:
		return normURL == PublicPyPIRegistryURL
	default:
		return false
	}
}

func ManagedExecutionFromEnv() (ManagedExecutionConfig, error) {
	var cfg ManagedExecutionConfig
	if value := os.Getenv("HIBOU_REMEDIATION_ENABLED"); value != "" {
		enabled, err := strconv.ParseBool(value)
		if err != nil {
			return cfg, errors.New("HIBOU_REMEDIATION_ENABLED must be a boolean")
		}
		cfg.Enabled = enabled
	}
	if value := os.Getenv("HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES"); value != "" {
		allowed, err := strconv.ParseBool(value)
		if err != nil {
			return cfg, errors.New("HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES must be a boolean")
		}
		cfg.AllowPublicRegistries = allowed
	}
	if !cfg.Enabled {
		return cfg, nil
	}
	profiles, err := toolchain.ParseCatalog([]byte(os.Getenv("HIBOU_REMEDIATION_PROFILES")))
	if err != nil {
		return cfg, err
	}
	cfg.Profiles = profiles
	hasNPMProfile := false
	for _, profile := range cfg.Profiles {
		if profile.HasNPM() {
			hasNPMProfile = true
			break
		}
	}

	seenIDs := map[string]bool{}
	seenTypeURL := map[string]int{}

	if rawRegs := strings.TrimSpace(os.Getenv("HIBOU_REMEDIATION_REGISTRIES")); rawRegs != "" {
		var entries []ApprovedRegistry
		if err := json.Unmarshal([]byte(rawRegs), &entries); err != nil {
			return cfg, errors.New("HIBOU_REMEDIATION_REGISTRIES must be valid JSON")
		}
		if len(entries) > maxApprovedRegistries {
			return cfg, fmt.Errorf("HIBOU_REMEDIATION_REGISTRIES supports at most %d entries", maxApprovedRegistries)
		}
		for _, entry := range entries {
			id := strings.TrimSpace(entry.ID)
			if !approvedRegistryIDPattern.MatchString(id) || seenIDs[id] {
				return cfg, fmt.Errorf("managed remediation registry id %q is invalid or duplicate", entry.ID)
			}
			regType := CanonicalRegistryType(entry.Type)
			if regType == "" || strings.ToLower(strings.TrimSpace(entry.Type)) != regType {
				return cfg, fmt.Errorf("managed remediation registry %q requires type npm, maven, or pypi", id)
			}
			normURL, err := NormalizeRegistryURL(regType, entry.URL, cfg.AllowPublicRegistries)
			if err != nil {
				return cfg, err
			}
			isPublic := isCanonicalPublicRegistry(regType, normURL)
			if isReservedPublicRegistryID(id) && !isPublic {
				return cfg, fmt.Errorf("managed remediation registry id %q is reserved for public registries", id)
			}
			typeURLKey := regType + "\x00" + normURL
			if _, exists := seenTypeURL[typeURLKey]; exists {
				return cfg, fmt.Errorf("duplicate managed remediation registry URL %s for %s", normURL, regType)
			}
			caFile, err := validateControllerSecretPath(entry.CAFile, "caFile")
			if err != nil {
				return cfg, err
			}
			tokenFile, err := validateControllerSecretPath(entry.TokenFile, "tokenFile")
			if err != nil {
				return cfg, err
			}
			seenIDs[id] = true
			seenTypeURL[typeURLKey] = len(cfg.Registries)
			cfg.Registries = append(cfg.Registries, ApprovedRegistry{
				ID:          id,
				Type:        regType,
				URL:         normURL,
				CAFile:      caFile,
				TokenFile:   tokenFile,
				AllowPublic: isPublic && cfg.AllowPublicRegistries,
			})
		}
	}

	if cfg.AllowPublicRegistries {
		ensurePublic := func(regType, rawURL string) error {
			typeURLKey := regType + "\x00" + rawURL
			if _, exists := seenTypeURL[typeURLKey]; exists {
				return nil
			}
			id := publicRegistryID(regType)
			if seenIDs[id] {
				return fmt.Errorf("managed remediation registry id %q is reserved for public registries", id)
			}
			seenIDs[id] = true
			seenTypeURL[typeURLKey] = len(cfg.Registries)
			cfg.Registries = append(cfg.Registries, ApprovedRegistry{
				ID:          id,
				Type:        regType,
				URL:         rawURL,
				AllowPublic: true,
			})
			return nil
		}
		if hasNPMProfile {
			if err := ensurePublic(RegistryTypeNPM, PublicNPMRegistryURL); err != nil {
				return cfg, err
			}
		}
		if err := ensurePublic(RegistryTypeMaven, PublicMavenRegistryURL); err != nil {
			return cfg, err
		}
		if err := ensurePublic(RegistryTypePyPI, PublicPyPIRegistryURL); err != nil {
			return cfg, err
		}
	}

	if !cfg.AllowPublicRegistries {
		hasRunnableNPM := hasNPMProfile && len(cfg.AllowedOrigins(RegistryTypeNPM)) > 0
		hasRunnableMaven := len(cfg.AllowedOrigins(RegistryTypeMaven)) > 0
		hasRunnablePyPI := len(cfg.AllowedOrigins(RegistryTypePyPI)) > 0
		if !hasRunnableNPM && !hasRunnableMaven && !hasRunnablePyPI {
			if !hasNPMProfile {
				return cfg, errors.New("managed remediation with allowPublicRegistries=false requires at least one Node/npm profile or an approved Maven/PyPI registry")
			}
			return cfg, errors.New("managed remediation with allowPublicRegistries=false requires at least one approved registry")
		}
	}

	return cfg, nil
}

// RegistriesFor returns all approved registries for the given ecosystem or manager.
func (c ManagedExecutionConfig) RegistriesFor(managerOrType string) []ApprovedRegistry {
	targetType := CanonicalRegistryType(managerOrType)
	if targetType == "" {
		return nil
	}
	var out []ApprovedRegistry
	for _, r := range c.Registries {
		if r.Type == targetType {
			out = append(out, r)
		}
	}
	return out
}

// AllowedOrigins returns sorted canonical registry URLs for the given ecosystem or manager.
func (c ManagedExecutionConfig) AllowedOrigins(managerOrType string) []string {
	regs := c.RegistriesFor(managerOrType)
	out := make([]string, 0, len(regs))
	for _, r := range regs {
		out = append(out, r.URL)
	}
	slices.Sort(out)
	return out
}

// FindRegistry looks up an approved registry for managerOrType by exact ID or normalized URL.
func (c ManagedExecutionConfig) FindRegistry(managerOrType, idOrURL string) (ApprovedRegistry, bool) {
	targetType := CanonicalRegistryType(managerOrType)
	trimmed := strings.TrimSpace(idOrURL)
	if targetType == "" || trimmed == "" {
		return ApprovedRegistry{}, false
	}
	for _, r := range c.Registries {
		if r.Type == targetType && r.ID == trimmed {
			return r, true
		}
	}
	normURL, err := NormalizeRegistryURL(targetType, trimmed, c.AllowPublicRegistries)
	if err != nil {
		return ApprovedRegistry{}, false
	}
	for _, r := range c.Registries {
		if r.Type == targetType && r.URL == normURL {
			return r, true
		}
	}
	return ApprovedRegistry{}, false
}

// Profile identifies the configuration for which a live controller is ready.
// Historical host-runtime controller heartbeats cannot satisfy this contract.
func (c ManagedExecutionConfig) Profile() string {
	profiles := slices.Clone(c.Profiles)
	slices.SortFunc(profiles, func(a, b toolchain.Profile) int { return strings.Compare(a.ID, b.ID) })
	type profileRegistry struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	regs := make([]profileRegistry, 0, len(c.Registries))
	for _, r := range c.Registries {
		regs = append(regs, profileRegistry{ID: r.ID, Type: r.Type, URL: r.URL})
	}
	slices.SortFunc(regs, func(a, b profileRegistry) int {
		if d := strings.Compare(a.Type, b.Type); d != 0 {
			return d
		}
		if d := strings.Compare(a.URL, b.URL); d != 0 {
			return d
		}
		return strings.Compare(a.ID, b.ID)
	})
	data, _ := json.Marshal(struct {
		AllowPublicRegistries bool                `json:"allow_public_registries,omitempty"`
		Registries            []profileRegistry   `json:"registries,omitempty"`
		Profiles              []toolchain.Profile `json:"profiles"`
	}{c.AllowPublicRegistries, regs, profiles})
	sum := sha256.Sum256(data)
	return "kubernetes-v2:" + hex.EncodeToString(sum[:])
}
