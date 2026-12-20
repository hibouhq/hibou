package fouinerelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenBinaryCachesVerificationAndDetectsChanges(t *testing.T) {
	dir := t.TempDir()
	const name = "fouine-linux-amd64"
	good := []byte("verified binary bytes")
	sum := sha256.Sum256(good)
	sumHex := hex.EncodeToString(sum[:])

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, good, 0o500); err != nil {
		t.Fatal(err)
	}
	r := &Release{
		Version:      "0.5.0",
		BinaryPath:   path,
		RulePackPath: filepath.Join(dir, "fouine-rules-v0.5.0.rpack"),
		dir:          dir,
		offline:      true,
		sums:         map[string]string{name: sumHex},
		available:    map[string]string{"linux/amd64": sumHex},
		verified:     make(map[string]os.FileInfo),
	}

	rules := []byte("rules")
	rSum := sha256.Sum256(rules)
	r.sums["fouine-rules-v0.5.0.rpack"] = hex.EncodeToString(rSum[:])
	if err := os.WriteFile(r.RulePackPath, rules, 0o400); err != nil {
		t.Fatal(err)
	}

	// First open hashes and caches FileInfo; second open reuses it.
	for range 2 {
		f, err := r.OpenBinary(context.Background(), "linux", "amd64")
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil || string(data) != string(good) {
			t.Fatalf("read %q, err=%v", data, err)
		}
	}

	// Same-size in-place corruption with preserved mtime: VerifyRuntime still catches it.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), good...)
	corrupt[0] ^= 0xff
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, corrupt, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := r.VerifyRuntime(); err == nil {
		t.Fatal("VerifyRuntime accepted in-place corrupted binary")
	}

	// Atomic replacement changes inode, so OpenBinary re-hashes and rejects it.
	tmp := filepath.Join(dir, "replacement")
	if err := os.WriteFile(tmp, corrupt, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	if f, err := r.OpenBinary(context.Background(), "linux", "amd64"); err == nil {
		_ = f.Close()
		t.Fatal("OpenBinary accepted replaced corrupted binary")
	}
}
