// Package fouineclient resolves the Fouine binary for connected clients.
package fouineclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/hibouhq/hibou/internal/cliclient"
)

var errFouineIntegrity = errors.New("fouine artifact integrity verification failed")

const maxFouineBinarySize = 200 << 20

// Resolve selects Fouine from an explicit path, the configured Hibou server,
// or local installations. An empty serverURL enables offline resolution.
// Downloads use the Hibou binary API and are cached by verified SHA-256
// under UserCacheDir. Local resolution checks that cache, then PATH.
func Resolve(ctx context.Context, override, serverURL string) (string, error) {
	override = strings.TrimSpace(override)

	if override != "" {
		absolute, err := filepath.Abs(override)
		if err != nil {
			return "", fmt.Errorf("resolve fouine path: %w", err)
		}
		if info, err := os.Stat(absolute); err == nil && info.Mode().IsRegular() {
			return absolute, nil
		}
		return "", fmt.Errorf("configured fouinePath %q does not exist", override)
	}

	var serverErr error
	if serverURL != "" {
		p, err := resolveFouineFromHibouServer(ctx, serverURL)
		if err == nil {
			return p, nil
		}
		if ctx.Err() != nil || errors.Is(err, errFouineIntegrity) {
			return "", err
		}
		serverErr = err
	}

	if cached := findLatestCachedFouine(); cached != "" {
		return cached, nil
	}

	if p, err := exec.LookPath("fouine"); err == nil && filepath.IsAbs(p) {
		return p, nil
	}
	if serverErr != nil {
		return "", fmt.Errorf("get fouine from Hibou: %w", serverErr)
	}
	return "", errors.New("fouine binary not found in verified cache or PATH")
}

func resolveFouineFromHibouServer(ctx context.Context, serverURL string) (string, error) {
	key := runtime.GOOS + "/" + runtime.GOARCH
	binName := "fouine"
	if runtime.GOOS == "windows" {
		binName = "fouine.exe"
	}

	base := strings.TrimSpace(serverURL)
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	base = strings.TrimRight(base, "/")
	endpoint, err := url.Parse(base)
	if err != nil || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return "", fmt.Errorf("%w: invalid Fouine server URL", errFouineIntegrity)
	}
	if err := cliclient.CheckServerURL(base, false); err != nil {
		return "", fmt.Errorf("%w: Fouine downloads require HTTPS or a loopback server", errFouineIntegrity)
	}
	client := &http.Client{
		Timeout: 3 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 || req.URL.User != nil ||
				!strings.EqualFold(req.URL.Scheme, endpoint.Scheme) ||
				!strings.EqualFold(req.URL.Host, endpoint.Host) {
				return fmt.Errorf("%w: rejected Fouine download redirect outside configured Hibou origin or redirect limit reached", errFouineIntegrity)
			}
			return nil
		},
	}
	metaCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(metaCtx, http.MethodGet, base+"/api/v1/bin/version", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req) // #nosec G107 -- configured hibou server URL
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("bin version HTTP %d", resp.StatusCode)
	}
	var env struct {
		Data struct {
			Fouine *struct {
				SHA256 map[string]string `json:"sha256"`
			} `json:"fouine"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&env); err != nil {
		return "", err
	}
	if env.Data.Fouine == nil {
		return "", errors.New("server does not serve fouine binary")
	}
	expected := strings.ToLower(env.Data.Fouine.SHA256[key])
	if expected == "" {
		return "", fmt.Errorf("server has no fouine binary for %s", key)
	}
	if !validFouineChecksum(expected) {
		return "", fmt.Errorf("%w: server returned an invalid fouine checksum for %s", errFouineIntegrity, key)
	}
	cacheBase, err := os.UserCacheDir()
	if err != nil || cacheBase == "" {
		return "", errors.New("no cache directory")
	}
	// A rolling upgrade can serve distinct artifacts from the same Hibou
	// version. Keep their verified bytes in separate cache entries.
	dir := filepath.Join(cacheBase, "hibou", "bin", "fouine", expected)
	target := filepath.Join(dir, binName)
	if cachedFouineMatches(target, expected) {
		// Prefer this release offline after a rollback to a cached digest.
		now := time.Now()
		_ = os.Chtimes(target, now, now)
		return target, nil
	}

	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/api/v1/bin/fouine/%s/%s", base, runtime.GOOS, runtime.GOARCH), nil)
	if err != nil {
		return "", err
	}
	dlResp, err := client.Do(dlReq) // #nosec G107 -- configured hibou server URL
	if err != nil {
		return "", err
	}
	defer func() { _ = dlResp.Body.Close() }()
	if dlResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fouine download HTTP %d", dlResp.StatusCode)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".fouine-*")
	if err != nil {
		return "", err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(dlResp.Body, maxFouineBinarySize+1))
	if err != nil {
		return "", err
	}
	if n > maxFouineBinarySize {
		return "", fmt.Errorf("%w: fouine binary is too large", errFouineIntegrity)
	}
	if actual := hex.EncodeToString(hash.Sum(nil)); actual != expected {
		return "", fmt.Errorf("%w: fouine checksum mismatch: got %s want %s", errFouineIntegrity, actual, expected)
	}
	if err := tmp.Chmod(0o700); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		// On Windows an already-running instance can prevent replacement by
		// a concurrent download of the same verified artifact.
		if cachedFouineMatches(target, expected) {
			return target, nil
		}
		return "", err
	}
	return target, nil
}

func findLatestCachedFouine() string {
	cacheBase, err := os.UserCacheDir()
	if err != nil || cacheBase == "" {
		return ""
	}
	binName := "fouine"
	if runtime.GOOS == "windows" {
		binName = "fouine.exe"
	}
	root := filepath.Join(cacheBase, "hibou", "bin", "fouine")
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	type cand struct {
		path string
		sum  string
		mod  time.Time
	}
	var cands []cand
	for _, e := range entries {
		if !e.IsDir() || !validFouineChecksum(e.Name()) {
			continue
		}
		p := filepath.Join(root, e.Name(), binName)
		if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() {
			cands = append(cands, cand{path: p, sum: e.Name(), mod: info.ModTime()})
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.After(cands[j].mod) })
	for _, entry := range cands {
		if cachedFouineMatches(entry.path, entry.sum) {
			return entry.path
		}
	}
	return ""
}

func validFouineChecksum(sum string) bool {
	if len(sum) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(sum)
	return err == nil
}

func cachedFouineMatches(path, expected string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFouineBinarySize {
		return false
	}
	file, err := os.Open(path) // #nosec G304 -- under UserCacheDir/hibou/bin/fouine
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		return false
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, maxFouineBinarySize+1))
	return err == nil && n <= maxFouineBinarySize && hex.EncodeToString(hash.Sum(nil)) == expected
}
