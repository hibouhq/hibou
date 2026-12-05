package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/hibouhq/hibou/internal/toolchain"
)

type ManagedExecutionConfig struct {
	Enabled               bool
	AllowPublicRegistries bool
	Profiles              []toolchain.Profile
	RegistryURL           string
	RegistryCAFile        string
	RegistryTokenFile     string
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
	cfg.RegistryURL = os.Getenv("HIBOU_REMEDIATION_NPM_REGISTRY")
	cfg.RegistryCAFile = os.Getenv("HIBOU_REMEDIATION_REGISTRY_CA_FILE")
	cfg.RegistryTokenFile = os.Getenv("HIBOU_REMEDIATION_REGISTRY_TOKEN_FILE")
	for _, name := range []string{"HIBOU_WORKLOAD_IMAGE", "HIBOU_REMEDIATION_NPM_PATH", "HIBOU_REMEDIATION_NPM_VERSION",
		"HIBOU_REMEDIATION_NODE_PATH", "HIBOU_REMEDIATION_NODE_VERSION", "HIBOU_REMEDIATION_TOOL_PATH"} {
		if os.Getenv(name) != "" {
			return cfg, errors.New("singular managed toolchain settings are retired; configure HIBOU_REMEDIATION_PROFILES")
		}
	}
	profiles, err := toolchain.ParseCatalog([]byte(os.Getenv("HIBOU_REMEDIATION_PROFILES")))
	if err != nil {
		return cfg, err
	}
	cfg.Profiles = profiles
	registry, err := url.Parse(cfg.RegistryURL)
	if err != nil || registry.Scheme != "https" || registry.Host == "" || registry.User != nil ||
		registry.RawQuery != "" || registry.Fragment != "" || registry.Hostname() == "registry.npmjs.org" {
		return cfg, errors.New("managed remediation requires an explicit HTTPS internal npm mirror without credentials, query or fragment")
	}
	return cfg, nil
}

// Profile identifies the configuration for which a live controller is ready.
// Historical host-runtime controller heartbeats cannot satisfy this contract.
func (c ManagedExecutionConfig) Profile() string {
	profiles := slices.Clone(c.Profiles)
	slices.SortFunc(profiles, func(a, b toolchain.Profile) int { return strings.Compare(a.ID, b.ID) })
	data, _ := json.Marshal(struct {
		Registry string              `json:"registry"`
		Profiles []toolchain.Profile `json:"profiles"`
	}{c.RegistryURL, profiles})
	sum := sha256.Sum256(data)
	return "kubernetes-v2:" + hex.EncodeToString(sum[:])
}
