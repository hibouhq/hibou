package licenserecovery

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/url"
	"os"
	"path"
	"strings"
	"unicode/utf8"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/notices"
)

func (r *Recoverer) recoverGo(ctx context.Context, c Candidate) Result {
	const provider = "go"
	v := "v" + strings.TrimPrefix(c.Version, "v")
	name, err := module.EscapePath(c.Name)
	version, verr := module.EscapeVersion(v)
	if err != nil || verr != nil || c.VerifyVersion {
		return failureResult(provider, licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	file := name + "/@v/" + version + ".zip"
	var data []byte
	source := "go_archive"
	if r.cfg.GoArchiveDir != "" {
		data, err = localGoArchive(r.cfg.GoArchiveDir, file)
		if err != nil && !os.IsNotExist(err) {
			return failureResult(provider, ReasonArtifactUnavailable, retryNotFound)
		}
	}
	if data == nil {
		if !c.GoProxyApproved || r.cfg.GoProxyURL == "" {
			return failureResult("go_archive", ReasonNotFound, retryNotFound)
		}
		source = "go_proxy"
		u, err := url.Parse(r.cfg.GoProxyURL)
		if err != nil {
			return failureResult(provider, ReasonProviderUnavailable, retryUnavailable)
		}
		u.Path = strings.TrimSuffix(u.Path, "/") + "/" + file
		u.RawPath = ""
		body, res, ok := r.fetch(ctx, provider, u.String(), maxCrateBytes, nil)
		if !ok {
			return res
		}
		data = body
	}
	files, sum, ok := goArchiveEvidence(ctx, data, c.Name+"@"+v+"/")
	if !ok {
		return failureResult(provider, ReasonArtifactUnavailable, retryNotFound)
	}
	if sum != c.Binding.Integrity {
		return failureResult(provider, ReasonIntegrityMismatch, retryMismatch)
	}
	result := failureResult(provider, ReasonNoLicense, retryVerified)
	result.Evidence["source"] = source
	result.Evidence["integrity"] = sum
	return withPackageFiles(result, files, "")
}

// Only an operator-provided mirror is eligible. Never consult GOMODCACHE.
func localGoArchive(dir, file string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(file)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxCrateBytes {
		return nil, os.ErrInvalid
	}
	f, err := root.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCrateBytes+1))
	if err != nil || len(data) > maxCrateBytes {
		return nil, os.ErrInvalid
	}
	return data, nil
}

// Hash every path and byte using Go's h1 algorithm. Only retain bounded
// root-level notice files and classify them after the digest matches.
func goArchiveEvidence(ctx context.Context, data []byte, prefix string) (map[string][]byte, string, bool) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(archive.File) == 0 || len(archive.File) > maxCrateEntries {
		return nil, "", false
	}
	entries := map[string]*zip.File{}
	var names []string
	remaining := uint64(maxCrateExpanded)
	for _, entry := range archive.File {
		rel, ok := strings.CutPrefix(entry.Name, prefix)
		if !ok || !entry.Mode().IsRegular() || module.CheckFilePath(rel) != nil || entries[entry.Name] != nil || entry.UncompressedSize64 > remaining {
			return nil, "", false
		}
		remaining -= entry.UncompressedSize64
		entries[entry.Name] = entry
		names = append(names, entry.Name)
	}
	files := map[string][]byte{}
	budget := uint64(4 << 20)
	sum, err := dirhash.Hash1(names, func(name string) (io.ReadCloser, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry := entries[name]
		rel := strings.TrimPrefix(name, prefix)
		f, err := entry.Open()
		if err != nil {
			return nil, err
		}
		if path.Base(rel) != rel || !notices.IsEvidenceFile(rel) {
			return f, nil
		}
		defer f.Close()
		if entry.UncompressedSize64 > maxManifestBytes || entry.UncompressedSize64 > budget || len(files) >= 25 {
			return nil, os.ErrInvalid
		}
		text, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
		if err != nil || uint64(len(text)) != entry.UncompressedSize64 || bytes.IndexByte(text, 0) >= 0 || !utf8.Valid(text) {
			return nil, os.ErrInvalid
		}
		budget -= uint64(len(text))
		files[rel] = text
		return io.NopCloser(bytes.NewReader(text)), nil
	})
	return files, sum, err == nil
}
