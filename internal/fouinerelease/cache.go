package fouinerelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func checkRedirect(req *http.Request, via []*http.Request) error {
	u := req.URL
	if len(via) > 3 || u.Scheme != "https" || u.User != nil ||
		(u.Host != "release-assets.githubusercontent.com" && u.Host != "objects.githubusercontent.com") {
		return errors.New("unexpected GitHub release redirect")
	}
	return nil
}

// Only fixed release assets are requested. Never log the redirect URL, which
// can contain a temporary GitHub authorization token.
func (r *Release) download(ctx context.Context, name string) (io.ReadCloser, error) {
	if r.offline {
		return nil, errors.New("fouine is offline")
	}
	url := "https://github.com/hibouhq/fouine/releases/download/v" + r.Version + "/" + name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.client.Do(req) // #nosec G107 -- fixed GitHub origin, stable version and fixed asset names
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("download %s from GitHub failed; check HTTPS access to GitHub release assets", name)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("download %s: GitHub returned HTTP %d", name, resp.StatusCode)
	}
	return resp.Body, nil
}

func (r *Release) ensure(ctx context.Context, name string) error {
	sum := r.sums[name]
	if sum == "" {
		return fmt.Errorf("missing signed checksum for %s", name)
	}
	err := r.check(name)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if r.offline {
		return fmt.Errorf("missing offline asset %s: %w", name, err)
	}
	body, err := r.download(ctx, name)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	return r.store(name, body, sum)
}

func assetLimit(name string) int64 {
	switch {
	case strings.HasSuffix(name, ".rpack"):
		return maxRules
	case strings.HasPrefix(name, "fouine-"):
		return maxBinary
	default:
		return maxNotice
	}
}

func verifyBytes(name string, src io.Reader, dst io.Writer, expected string) error {
	h := sha256.New()
	limit := assetLimit(name)
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, limit+1))
	if err != nil {
		return err
	}
	if n == 0 || n > limit {
		return fmt.Errorf("invalid size for %s", name)
	}
	if hex.EncodeToString(h.Sum(nil)) != expected {
		return fmt.Errorf("SHA-256 mismatch for %s", name)
	}
	return nil
}

// Metadata has already passed signature verification. All other files are
// hashed while streaming into a private file on the same filesystem.
func (r *Release) store(name string, src io.Reader, expected string) error {
	tmp, err := os.CreateTemp(r.dir, ".download-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	defer func() { _ = tmp.Close() }()
	if name == manifestName || name == signatureName {
		_, err = io.Copy(tmp, src)
	} else {
		err = verifyBytes(name, src, tmp, expected)
	}
	if err != nil {
		return err
	}
	mode := os.FileMode(0o400)
	if assetLimit(name) == maxBinary {
		mode = 0o500
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	dest := filepath.Join(r.dir, name)
	if err := os.Rename(tmp.Name(), dest); err != nil {
		// A second server sharing the cache may have won the race.
		if expected != "" && r.check(name) == nil {
			return nil
		}
		return err
	}
	return nil
}

func openRegular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular cache file: %s", path)
	}
	f, err := os.Open(path) // #nosec G304 -- generated name in the operator's cache directory
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		_ = f.Close()
		return nil, errors.New("cache file changed while opening")
	}
	return f, nil
}

func (r *Release) recordVerified(name string, info os.FileInfo) {
	if r.verified == nil || info == nil {
		return
	}
	r.verifiedMu.Lock()
	r.verified[name] = info
	r.verifiedMu.Unlock()
}

// openCachedVerified skips re-hashing large binaries across HTTP downloads when
// the open descriptor still matches the previously verified inode, size, and
// mtime. Startup and VerifyRuntime always perform full byte verification.
func (r *Release) openCachedVerified(name string) (*os.File, error) {
	f, err := openRegular(filepath.Join(r.dir, name))
	if err != nil {
		return nil, err
	}
	cur, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	r.verifiedMu.Lock()
	prev := r.verified[name]
	r.verifiedMu.Unlock()
	if prev != nil && os.SameFile(prev, cur) && prev.Size() == cur.Size() && prev.ModTime().Equal(cur.ModTime()) {
		return f, nil
	}
	if err := verifyBytes(name, f, io.Discard, r.sums[name]); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	r.recordVerified(name, cur)
	return f, nil
}

func (r *Release) openVerified(name string) (*os.File, error) {
	f, err := openRegular(filepath.Join(r.dir, name))
	if err != nil {
		return nil, err
	}
	cur, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := verifyBytes(name, f, io.Discard, r.sums[name]); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	r.recordVerified(name, cur)
	return f, nil
}

func (r *Release) check(name string) error {
	f, err := r.openVerified(name)
	if err != nil {
		return err
	}
	return f.Close()
}
