package remediation

import (
	"bytes"
	"context"
	"errors"
	"maps"

	"github.com/hibouhq/hibou/internal/toolchain"
)

func ValidateUnitToolchain(snapshot ManagedSnapshot, unit Unit, profiles []toolchain.Profile) (toolchain.Profile, error) {
	if unit.Toolchain == nil {
		return toolchain.Profile{}, errors.New("managed unit has no pinned toolchain selection; prepare a new draft")
	}
	profile, err := toolchain.Resolve(profiles, *unit.Toolchain)
	if err != nil {
		return profile, err
	}
	requirements, err := toolchain.Discover(snapshot.Files, unit.Manifest)
	if err != nil {
		return profile, err
	}
	if !maps.Equal(requirements.InputSHA256, unit.Toolchain.InputSHA256) {
		return profile, errors.New("committed toolchain declarations differ from the prepared selection")
	}
	for file, hash := range requirements.InputSHA256 {
		if unit.InputSHA256[file] != hash {
			return profile, errors.New("toolchain input was omitted from the resolution boundary")
		}
	}
	if err := toolchain.Check(snapshot.Files, unit.Manifest, profile.NodeVersion, profile.NPMVersion); err != nil {
		return profile, err
	}
	return profile, nil
}

// MergeManagedResults is called only after independent verification of every
// unit. It checks the combined patch again and never returns a partial batch.
func MergeManagedResults(ctx context.Context, repository string, input ManagedInput, parts []*ManagedResult) (*ManagedResult, error) {
	if len(parts) != len(input.Units) || len(parts) == 0 {
		return nil, errors.New("managed batch requires a verified result for every unit")
	}
	result := &ManagedResult{Artifact: &Artifact{BaseSHA: input.BaseSHA}, Files: map[string][]byte{}}
	for i, part := range parts {
		perUnit := input
		perUnit.Units = []Unit{input.Units[i]}
		if part == nil || part.Error != "" || part.Unavailable != "" {
			return nil, errors.New("managed batch contains a failed or incomplete unit")
		}
		if err := ValidateManagedArtifact(perUnit, part.Artifact); err != nil {
			return nil, err
		}
		if err := ValidateManagedFiles(part.Artifact, part.Files); err != nil {
			return nil, err
		}
		for file, data := range part.Files {
			if _, duplicate := result.Files[file]; duplicate {
				return nil, errors.New("managed resolution units overlap writable files")
			}
			result.Files[file] = data
		}
		result.Artifact.Patch = append(result.Artifact.Patch, part.Artifact.Patch...)
		result.Artifact.Changes = append(result.Artifact.Changes, part.Artifact.Changes...)
		result.Artifact.Units = append(result.Artifact.Units, part.Artifact.Units...)
		result.Artifact.Verification = append(result.Artifact.Verification, part.Artifact.Verification...)
	}
	result.Artifact.SHA256 = digest(result.Artifact.Patch)
	if err := ValidateManagedArtifact(input, result.Artifact); err != nil {
		return nil, err
	}
	if err := ValidateManagedFiles(result.Artifact, result.Files); err != nil {
		return nil, err
	}
	reconstructed, err := managedArtifactFiles(ctx, repository, "", *result.Artifact)
	if err != nil {
		return nil, err
	}
	for file, data := range result.Files {
		if !bytes.Equal(data, reconstructed[file]) {
			return nil, errors.New("combined managed patch differs from verified publication files")
		}
	}
	return result, nil
}
