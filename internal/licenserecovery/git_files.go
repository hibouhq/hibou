package licenserecovery

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"path"
	"unicode/utf8"

	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/notices"
)

// Binding.Path names the local lockfile. Discover package directories only
// from the approved public commit and never send local paths or names.
func (r *Recoverer) gitPackageFiles(ctx context.Context, c Candidate, base, eco, manifest string) Result {
	const provider = "github.com"
	invalid := failureResult(provider, ReasonArtifactUnavailable, retryNotFound)
	data, res, ok := r.fetch(ctx, provider, base+"/git/trees/"+c.Binding.Commit+"?recursive=1", maxMetadataBytes, nil)
	if !ok {
		return res
	}
	var tree struct {
		Truncated bool
		Tree      []struct{ Path, Mode, Type, SHA string }
	}
	if json.Unmarshal(data, &tree) != nil || tree.Truncated || len(tree.Tree) > maxCrateEntries {
		return invalid
	}
	blobs := map[string]string{}
	var manifests []string
	for _, entry := range tree.Tree {
		if entry.Type != "blob" || (entry.Mode != "100644" && entry.Mode != "100755") {
			continue
		}
		clean, ok := cleanArchivePath(entry.Path)
		if !ok || clean != entry.Path || blobs[clean] != "" || len(entry.SHA) != 40 {
			return invalid
		}
		if _, err := hex.DecodeString(entry.SHA); err != nil {
			return invalid
		}
		blobs[clean] = entry.SHA
		if path.Base(clean) == manifest {
			manifests = append(manifests, clean)
		}
	}
	// Bound API fan-out and reject ambiguous matches rather than taking the
	// first manifest or inheriting a sibling's licence.
	if len(manifests) > 12 {
		return invalid
	}
	remaining := int64(maxMetadataBytes)
	read := func(name string) ([]byte, Result, bool) {
		body, fail, ok := r.fetch(ctx, provider, base+"/git/blobs/"+blobs[name], min(remaining, int64(maxManifestBytes)), map[string]string{"Accept": "application/vnd.github.raw+json"})
		if !ok {
			return nil, fail, false
		}
		if !utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
			return nil, invalid, false
		}
		remaining -= int64(len(body))
		return body, Result{}, true
	}
	var match string
	var result Result
	for _, name := range manifests {
		body, fail, ok := read(name)
		if !ok {
			return fail
		}
		parsed := gitManifest(c, eco, name, body)
		if parsed.Reason != "" && parsed.Reason != ReasonNoLicense {
			continue
		}
		if match != "" {
			return failureResult(provider, licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
		}
		match, result = name, parsed
	}
	if match == "" {
		return failureResult(provider, licenseresolve.ReasonUnverifiedIdentity, retryNotFound)
	}
	dir := path.Dir(match)
	files := map[string][]byte{}
	for _, entry := range tree.Tree {
		name := entry.Path
		if blobs[name] == "" || path.Dir(name) != dir || !notices.IsEvidenceFile(path.Base(name)) {
			continue
		}
		if len(files) >= 24 {
			return invalid
		}
		body, fail, ok := read(name)
		if !ok {
			return fail
		}
		files[path.Base(name)] = body
	}
	return withPackageFiles(result, files, manifest)
}
