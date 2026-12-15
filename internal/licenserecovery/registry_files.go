package licenserecovery

import (
	"archive/tar"
	"archive/zip"
	"bytes"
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
	"strings"
	"unicode/utf8"

	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/notices"
)

// These coordinates are authorized by an exact public hash match. Always
// verify the actual bytes again before opening an archive.
func (r *Recoverer) registryFiles(ctx context.Context, c Candidate) Result {
	origin := c.Binding.Origin
	target, _ := r.metadataRequest(c)
	if target == "" || c.VerifyVersion {
		return failureResult(origin, licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	unavailable := failureResult(origin, ReasonArtifactUnavailable, retryNotFound)
	switch origin {
	case "maven":
		target = strings.TrimSuffix(target, ".pom") + ".jar"
	case "nuget":
		target = strings.TrimSuffix(target, ".nuspec") + "." + url.PathEscape(strings.ToLower(c.Version)) + ".nupkg"
	case "rubygems":
		target = r.cfg.RubyGemsRegistryURL + "/gems/" + url.PathEscape(c.Name+"-"+c.Version+".gem")
	case "pypi":
		data, res, ok := r.fetch(ctx, origin, target, maxMetadataBytes, nil)
		if !ok {
			return res
		}
		target = pythonArtifact(data, c, r.cfg.PyPIRegistryURL)
		if target == "" {
			return unavailable
		}
	default:
		return unavailable
	}
	data, res, ok := r.fetch(ctx, origin, target, maxCrateBytes, nil)
	if !ok {
		return res
	}
	digest := sha256.Sum256(data)
	matched := strings.EqualFold(hex.EncodeToString(digest[:]), c.Binding.Integrity)
	if strings.HasPrefix(c.Binding.Integrity, "sha512-") {
		sum := sha512.Sum512(data)
		matched = "sha512-"+base64.StdEncoding.EncodeToString(sum[:]) == c.Binding.Integrity
	}
	if !matched {
		return failureResult(origin, ReasonIntegrityMismatch, retryMismatch)
	}
	var files map[string][]byte
	switch {
	case origin == "rubygems":
		files, ok = gemFiles(data)
	case origin == "pypi" && strings.HasSuffix(target, ".tar.gz"):
		root := strings.TrimSuffix(path.Base(target), ".tar.gz")
		files, ok = packageFiles(data, root, "", "")
	default:
		files, ok = registryZipFiles(data, origin)
	}
	if !ok {
		return unavailable
	}
	result := failureResult(origin, ReasonNoLicense, retryVerified)
	result.Evidence["integrity"] = c.Binding.Integrity
	result.Evidence["sha256"] = hex.EncodeToString(digest[:])
	return withPackageFiles(result, files, "")
}

// Never follow arbitrary hosts returned by package metadata. Only the
// official PyPI endpoint may delegate downloads to its public file host.
func pythonArtifact(data []byte, c Candidate, endpoint string) string {
	if _, reason := pythonLicenses(data, c); reason != "" {
		return ""
	}
	var release struct {
		URLs []struct {
			URL     string
			Digests struct{ SHA256 string }
		}
	}
	base, err := url.Parse(endpoint)
	if err != nil || json.Unmarshal(data, &release) != nil {
		return ""
	}
	for _, file := range release.URLs {
		if !strings.EqualFold(file.Digests.SHA256, c.Binding.Integrity) {
			continue
		}
		u, err := url.Parse(file.URL)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != path.Clean(u.Path) || u.RawPath != "" {
			continue
		}
		if !strings.HasSuffix(u.Path, ".tar.gz") && !strings.HasSuffix(u.Path, ".whl") && !strings.HasSuffix(u.Path, ".zip") {
			continue
		}
		if u.Scheme == base.Scheme && u.Host == base.Host && strings.HasPrefix(u.Path, base.Path+"/") ||
			endpoint == "https://pypi.org" && u.Scheme == "https" && u.Host == "files.pythonhosted.org" && strings.HasPrefix(u.Path, "/packages/") {
			return u.String()
		}
	}
	return ""
}

func gemFiles(data []byte) (map[string][]byte, bool) {
	tr := tar.NewReader(bytes.NewReader(data))
	var payload []byte
	for i := 0; i < 32; i++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) && payload != nil {
			return packageFiles(payload, "", "", "")
		}
		if err != nil || h.Typeflag != tar.TypeReg {
			return nil, false
		}
		if h.Name != "data.tar.gz" {
			continue
		}
		if payload != nil || h.Size > maxCrateBytes {
			return nil, false
		}
		payload, err = io.ReadAll(io.LimitReader(tr, maxCrateBytes+1))
		if err != nil || int64(len(payload)) != h.Size {
			return nil, false
		}
	}
	return nil, false
}

func registryZipFiles(data []byte, origin string) (map[string][]byte, bool) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) > maxCrateEntries {
		return nil, false
	}
	files := map[string][]byte{}
	remaining := uint64(maxMetadataBytes)
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name, ok := cleanArchivePath(f.Name)
		if !ok || name != f.Name || !f.Mode().IsRegular() {
			return nil, false
		}
		dir, base := path.Dir(name), path.Base(name)
		if !notices.IsEvidenceFile(base) {
			continue
		}
		allowed := dir == "." || origin == "maven" && dir == "META-INF"
		if origin == "pypi" {
			top, sub, _ := strings.Cut(dir, "/")
			allowed = allowed || strings.HasSuffix(top, ".dist-info") && (sub == "" || sub == "licenses")
		}
		if !allowed {
			continue
		}
		if f.UncompressedSize64 > maxManifestBytes || f.UncompressedSize64 > remaining || len(files) >= 24 || files[name] != nil {
			return nil, false
		}
		reader, err := f.Open()
		if err != nil {
			return nil, false
		}
		body, err := io.ReadAll(io.LimitReader(reader, maxManifestBytes+1))
		_ = reader.Close()
		if err != nil || uint64(len(body)) != f.UncompressedSize64 || !utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
			return nil, false
		}
		remaining -= uint64(len(body))
		files[name] = body
	}
	return files, true
}
