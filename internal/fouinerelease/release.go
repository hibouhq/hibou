// Package fouinerelease prepares a signed Fouine release for server scans
// and distributes its platform binaries to connected clients.
package fouinerelease

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	DefaultVersion = "0.5.0"
	manifestName   = "SHA256SUMS"
	signatureName  = "SHA256SUMS.sigstore.json"
	maxMetadata    = 1 << 20
	maxBinary      = 128 << 20
	maxRules       = 32 << 20
	maxNotice      = 8 << 20
)

var (
	stableVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	platforms     = map[string]string{
		"linux/amd64":   "fouine-linux-amd64",
		"linux/arm64":   "fouine-linux-arm64",
		"darwin/amd64":  "fouine-darwin-amd64",
		"darwin/arm64":  "fouine-darwin-arm64",
		"windows/amd64": "fouine-windows-amd64.exe",
	}
)

type Options struct {
	Version  string
	CacheDir string
	Offline  bool
}

type Release struct {
	Version      string
	BinaryPath   string
	RulePackPath string

	dir        string
	offline    bool
	client     *http.Client
	sums       map[string]string
	available  map[string]string
	verifiedMu sync.Mutex
	verified   map[string]os.FileInfo
	fetches    singleflight.Group
}

// Prepare validates the manifest even on a warm cache. Only the server's
// native executable and common assets are required before accepting traffic.
func Prepare(ctx context.Context, opts Options) (*Release, error) {
	return prepare(ctx, opts, nil)
}

func prepare(ctx context.Context, opts Options, transport http.RoundTripper) (*Release, error) {
	if opts.Version == "" {
		opts.Version = DefaultVersion
	}
	if len(opts.Version) > 64 || !stableVersion.MatchString(opts.Version) {
		return nil, fmt.Errorf("invalid Fouine version %q (expected X.Y.Z)", opts.Version)
	}
	if opts.CacheDir == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("set HIBOU_FOUINE_SCAN_CACHE_DIR: %w", err)
		}
		opts.CacheDir = filepath.Join(cache, "hibou", "fouine")
	}
	if !filepath.IsAbs(opts.CacheDir) {
		return nil, errors.New("fouine cache directory must be absolute")
	}
	r := &Release{
		Version:  opts.Version,
		dir:      filepath.Join(opts.CacheDir, "v"+opts.Version),
		offline:  opts.Offline,
		client:   &http.Client{Transport: transport, Timeout: 2 * time.Minute, CheckRedirect: checkRedirect},
		verified: make(map[string]os.FileInfo),
	}
	if !r.offline {
		if err := os.MkdirAll(r.dir, 0o700); err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(r.dir)
	if err != nil {
		return nil, fmt.Errorf("fouine release cache: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("expected a directory at %s", r.dir)
	}
	manifest, err := r.loadManifest(ctx)
	if err != nil {
		return nil, fmt.Errorf("fouine v%s: %w", r.Version, err)
	}
	r.sums, err = parseManifest(manifest)
	if err != nil {
		return nil, err
	}
	return r.install(ctx, runtime.GOOS+"/"+runtime.GOARCH)
}

func (r *Release) install(ctx context.Context, host string) (*Release, error) {
	native, ok := platforms[host]
	if !ok {
		return nil, fmt.Errorf("unsupported Fouine server platform %s", host)
	}
	rules := "fouine-rules-v" + r.Version + ".rpack"
	for _, name := range []string{"LICENSE", "RULES_LICENSE", "THIRD_PARTY_NOTICES.md", rules, native} {
		if err := r.ensure(ctx, name); err != nil {
			return nil, fmt.Errorf("prepare Fouine %s: %w", name, err)
		}
	}
	r.BinaryPath = filepath.Join(r.dir, native)
	r.RulePackPath = filepath.Join(r.dir, rules)
	r.available = make(map[string]string)
	for platform, name := range platforms {
		if r.sums[name] == "" {
			continue
		}
		if r.offline && name != native {
			if err := r.check(name); err != nil {
				continue
			}
		}
		r.available[platform] = r.sums[name]
	}
	return r, nil
}

func (r *Release) Checksums() map[string]string { return maps.Clone(r.available) }

// VerifyRuntime detects cache corruption between startup and a scan.
func (r *Release) VerifyRuntime() error {
	if err := r.check(filepath.Base(r.BinaryPath)); err != nil {
		return err
	}
	return r.check(filepath.Base(r.RulePackPath))
}

// OpenBinary returns the same descriptor that passed verification. Request
// parameters can select a platform, never a URL or an arbitrary release file.
func (r *Release) OpenBinary(ctx context.Context, goos, arch string) (*os.File, error) {
	key := goos + "/" + arch
	if r.available[key] == "" {
		return nil, os.ErrNotExist
	}
	name := platforms[key]
	if f, err := r.openCachedVerified(name); err == nil || !errors.Is(err, os.ErrNotExist) {
		return f, err
	}
	result := r.fetches.DoChan(name, func() (any, error) {
		// One disconnected client must not cancel a shared cold download.
		return nil, r.ensure(context.WithoutCancel(ctx), name)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-result:
		if res.Err != nil {
			return nil, res.Err
		}
		return r.openCachedVerified(name)
	}
}

func (r *Release) loadManifest(ctx context.Context) ([]byte, error) {
	read := func(name string) ([]byte, error) {
		f, err := openRegular(filepath.Join(r.dir, name))
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		return readMetadata(f)
	}
	manifest, err := read(manifestName)
	if err == nil {
		var bundle []byte
		bundle, err = read(signatureName)
		if err == nil {
			if err := verifySignature(r.Version, manifest, bundle); err != nil {
				return nil, fmt.Errorf("cached release signature: %w", err)
			}
			return manifest, nil
		}
	}
	if !errors.Is(err, os.ErrNotExist) || r.offline {
		return nil, fmt.Errorf("read cached manifest and signature: %w", err)
	}
	get := func(name string) ([]byte, error) {
		body, err := r.download(ctx, name)
		if err != nil {
			return nil, err
		}
		defer func() { _ = body.Close() }()
		return readMetadata(body)
	}
	manifest, err = get(manifestName)
	if err != nil {
		return nil, err
	}
	bundle, err := get(signatureName)
	if err != nil {
		return nil, err
	}
	if err := verifySignature(r.Version, manifest, bundle); err != nil {
		return nil, fmt.Errorf("release signature: %w", err)
	}
	if err := r.store(signatureName, bytes.NewReader(bundle), ""); err != nil {
		return nil, err
	}
	if err := r.store(manifestName, bytes.NewReader(manifest), ""); err != nil {
		return nil, err
	}
	return manifest, nil
}

func readMetadata(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxMetadata+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxMetadata {
		return nil, errors.New("invalid release metadata size")
	}
	return data, nil
}

func parseManifest(data []byte) (map[string]string, error) {
	sums := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 || name == "" || strings.ContainsAny(name, "/\\ \t\r\x00") || sums[name] != "" {
			return nil, errors.New("invalid or duplicate SHA256SUMS entry")
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return nil, errors.New("invalid release SHA-256 digest")
		}
		sums[name] = strings.ToLower(sum)
	}
	return sums, nil
}
