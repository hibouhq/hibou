package licenserecovery

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/notices"
)

var classifier = sync.OnceValues(notices.NewClassifier)

// Read only regular files in the exact package directory. The decompressed
// budget includes padding and extended headers as well as file contents.
func packageFiles(data []byte, root, manifest, explicit string) (map[string][]byte, bool) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer gz.Close()
	stream := &io.LimitedReader{R: gz, N: maxCrateExpanded + 1}
	tr := tar.NewReader(stream)
	files := map[string][]byte{}
	seen := map[string]bool{}
	remaining := int64(4 << 20)
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if _, err := io.Copy(io.Discard, stream); err != nil || stream.N == 0 {
				return nil, false
			}
			return files, manifest == "" || files[manifest] != nil
		}
		if n >= maxCrateEntries || err != nil {
			return nil, false
		}
		clean, ok := cleanArchivePath(h.Name)
		if !ok || seen[clean] {
			return nil, false
		}
		seen[clean] = true
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, false
		}
		rel := clean
		if root != "" {
			rel, ok = strings.CutPrefix(clean, root+"/")
		}
		if !ok {
			return nil, false
		}
		if rel != manifest && rel != explicit && (path.Base(rel) != rel || !notices.IsEvidenceFile(rel)) {
			continue
		}
		if h.Size > maxManifestBytes || h.Size > remaining || len(files) >= 25 {
			return nil, false
		}
		content, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
		if err != nil || int64(len(content)) != h.Size || !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
			return nil, false
		}
		remaining -= h.Size
		files[rel] = content
	}
}

func withPackageFiles(r Result, files map[string][]byte, manifest string) Result {
	if r.Reason != "" && r.Reason != ReasonNoLicense {
		return r
	}
	delete(files, manifest)
	if len(files) == 0 {
		return r
	}
	var texts []notices.File
	var ids []string
	var names []string
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		data := files[name]
		file := notices.File{Path: name, Text: string(data)}
		if !notices.IsNoticeFile(path.Base(name)) && len(data) > 0 {
			if c, err := classifier(); err == nil {
				file.License, file.Confidence = c.Classify(data)
				r.Evidence["classifier"] = c.Version()
				if file.License != "" {
					ids = append(ids, file.License)
				}
			}
		}
		texts = append(texts, file)
	}
	r.Evidence["files"] = texts
	// Keep the manifest separate from the concluded licenses. File IDs
	// alone cannot reconstruct an OR or a disagreement.
	if len(r.Licenses) > 0 {
		r.Evidence["archive_declarations"] = slices.Clone(r.Licenses)
	}
	if len(ids) > 0 {
		// ADR-064 §3: files that match the archive's own declaration
		// corroborate it and add nothing, so both texts of "MIT OR
		// Apache-2.0" keep the OR. A licence the declaration does not name
		// is kept beside it. file_licenses lets the gate apply the same rule
		// to a snapshot-local declaration.
		slices.Sort(ids)
		ids = slices.Compact(ids)
		r.Evidence["file_licenses"] = ids
		// On disagreement the shared renderer and SQL gate require all
		// file licenses alongside the declaration. Keeping only the extra
		// IDs could let an OR branch discard a license from an actual file.
		if len(r.Licenses) == 0 || len(notices.UnnamedLicenses(r.Licenses, ids)) > 0 {
			r.Licenses = license.NormalizeSourceLicenses("package", "", append(r.Licenses, ids...))
		}
		delete(r.Evidence, "reason")
		r.Reason = ""
	}
	return r
}

func (r *Recoverer) npmArchive(ctx context.Context, c Candidate, rawURL, integrity string) Result {
	const provider = "registry.npmjs.org"
	u, err := url.Parse(rawURL)
	base, baseErr := url.Parse(r.cfg.NpmRegistryURL)
	if err != nil || baseErr != nil || u.User != nil || u.Scheme != base.Scheme || u.Host != base.Host || u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(u.Path, base.Path+"/") || u.Path != path.Clean(u.Path) {
		return failureResult(provider, ReasonArtifactUnavailable, retryUnavailable)
	}
	data, res, ok := r.fetch(ctx, provider, u.String(), maxCrateBytes, nil)
	if !ok {
		return res
	}
	sum := sha512.Sum512(data)
	if "sha512-"+base64.StdEncoding.EncodeToString(sum[:]) != integrity {
		return failureResult(provider, ReasonIntegrityMismatch, retryMismatch)
	}
	files, ok := packageFiles(data, "package", "package.json", "")
	if !ok {
		return failureResult(provider, ReasonArtifactUnavailable, retryMismatch)
	}
	var pkg struct {
		Name, Version string
		License       json.RawMessage
	}
	if json.Unmarshal(files["package.json"], &pkg) != nil || pkg.Name != c.Name || pkg.Version != c.Version {
		return failureResult(provider, ReasonIntegrityMismatch, retryMismatch)
	}
	raw := extractNPMLicense(pkg.License)
	if file := licenseReference(raw); file != "" {
		files, ok = packageFiles(data, "package", "package.json", file)
		if !ok || files[file] == nil {
			return failureResult(provider, ReasonArtifactUnavailable, retryMismatch)
		}
		raw = nil
	}
	digest := sha256.Sum256(data)
	out := Result{Provider: provider, Licenses: license.NormalizeSourceLicenses("npm", "npm", raw), Evidence: map[string]any{"origin": provider, "integrity": integrity, "sha256": hex.EncodeToString(digest[:])}, Retry: retryVerified}
	if len(out.Licenses) == 0 {
		out.Reason = ReasonNoLicense
		out.Evidence["reason"] = ReasonNoLicense
	}
	return withPackageFiles(out, files, "package.json")
}

func licenseReference(raw []string) string {
	const prefix = "SEE LICENSE IN "
	if len(raw) == 1 && strings.HasPrefix(strings.ToUpper(raw[0]), prefix) {
		return strings.TrimSpace(raw[0][len(prefix):])
	}
	return ""
}

// ClassifyArchive reconstructs the live decision from verified snapshot
// inputs. Never trust a supplied classifier version or derived license IDs.
func ClassifyArchive(origin, integrity string, declared []string, files map[string][]byte) Result {
	return withPackageFiles(Result{Provider: origin, Licenses: declared, Evidence: map[string]any{"origin": origin, "integrity": integrity}}, files, "")
}
