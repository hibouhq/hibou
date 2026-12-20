package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/uuid"
)

// FouineRepositoryExclusion is set by the deployment operator for one
// repository. Paths are globs relative to that repository's root.
type FouineRepositoryExclusion struct {
	Paths            []string `json:"paths"`
	ExcludeRustTests bool     `json:"excludeRustTests"`
}

func parseFouineRepositoryExclusions(raw string) (map[string]FouineRepositoryExclusion, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var entries map[string]*FouineRepositoryExclusion
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF || entries == nil {
		return nil, errors.New("expected a single JSON object keyed by repository UUID")
	}
	out := make(map[string]FouineRepositoryExclusion, len(entries))
	for key, entry := range entries {
		id, err := uuid.Parse(key)
		if err != nil || len(key) != 36 || id == uuid.Nil {
			return nil, fmt.Errorf("invalid repository UUID %q", key)
		}
		if _, exists := out[id.String()]; exists {
			return nil, fmt.Errorf("duplicate repository UUID %s", id)
		}
		if entry == nil {
			return nil, fmt.Errorf("expected an exclusions object for repository %s", id)
		}
		for _, path := range entry.Paths {
			if strings.TrimSpace(path) == "" || strings.HasPrefix(path, "/") ||
				strings.ContainsAny(path, "\x00\r\n\\[]{}") || path != strings.TrimSpace(path) {
				return nil, fmt.Errorf("invalid repository-relative glob %q for %s", path, id)
			}
			for part := range strings.SplitSeq(path, "/") {
				if part == ".." {
					return nil, fmt.Errorf("repository-relative glob %q traverses a parent directory for %s", path, id)
				}
			}
		}
		out[id.String()] = *entry
	}
	return out, nil
}
