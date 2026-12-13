package secretscan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/gitexec"
	"github.com/hibouhq/hibou/internal/gitmirror"
)

func TestManifestsFromMirrorMatchesCloneAndReusesEntry(t *testing.T) {
	origin := t.TempDir()
	gitOrSkip(t, origin, "init", "-q", "-b", "main")
	gitOrSkip(t, origin, "config", "uploadpack.allowFilter", "true")
	gitOrSkip(t, origin, "config", "uploadpack.allowReachableSHA1InWant", "true")
	write := func(rel, content string) {
		full := filepath.Join(origin, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/app\n")
	write("web/package.json", `{"name":"web"}`)
	write("web/package-lock.json", `{"name":"web","lockfileVersion":3}`)
	write("main.go", "package main\n")
	gitOrSkip(t, origin, "add", ".")
	gitOrSkip(t, origin, "commit", "-q", "-m", "first")
	first := gitOrSkip(t, origin, "rev-parse", "HEAD")
	write("go.mod", "module example.com/app\n\ngo 1.22\n")
	gitOrSkip(t, origin, "commit", "-q", "-am", "second")

	selector := func(p string) bool {
		base := filepath.Base(p)
		return base == "go.mod" || base == "package.json" || base == "package-lock.json"
	}
	clone, err := CheckoutManifests(context.Background(), t.TempDir(), origin, "main", first, "", selector)
	if err != nil {
		t.Fatalf("CheckoutManifests: %v", err)
	}
	defer clone.Close()

	cache, err := gitmirror.New(filepath.Join(t.TempDir(), "mirror"))
	if err != nil {
		t.Fatal(err)
	}
	key := gitmirror.Key{Organization: uuid.New(), Repository: uuid.New(), Binding: "github\x001\x002"}
	scratch := t.TempDir()
	var fetches atomic.Int32
	populate := func(ctx context.Context, dir, commit string) error {
		fetches.Add(1)
		return FetchMirrorCommit(ctx, dir, scratch, origin, "", commit)
	}
	read := func() *ManifestCheckout {
		t.Helper()
		var checkout *ManifestCheckout
		err := cache.WithCommit(context.Background(), key, first, populate, func(ctx context.Context, repo gitexec.Config) error {
			var err error
			checkout, err = ManifestsFromMirror(ctx, repo, scratch, first, selector)
			return err
		})
		if err != nil {
			t.Fatalf("mirror read: %v", err)
		}
		return checkout
	}
	mirrored := read()
	defer mirrored.Close()
	if mirrored.Commit != first || mirrored.Digest != clone.Digest || mirrored.TreeTruncated {
		t.Fatalf("mirror checkout %s/%s, want %s/%s", mirrored.Commit, mirrored.Digest, first, clone.Digest)
	}
	if strings.Join(mirrored.Paths, ",") != strings.Join(clone.Paths, ",") {
		t.Fatalf("paths %v, want %v", mirrored.Paths, clone.Paths)
	}
	for _, p := range clone.Paths {
		want, _ := os.ReadFile(filepath.Join(clone.Dir, p))
		got, err := os.ReadFile(filepath.Join(mirrored.Dir, p))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s = %q (%v), want %q", p, got, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(mirrored.Dir, "main.go")); !os.IsNotExist(err) {
		t.Errorf("unselected file materialized: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mirrored.Dir, ".git")); !os.IsNotExist(err) {
		t.Errorf("checkout must not carry Git metadata: %v", err)
	}

	again := read()
	again.Close()
	if n := fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1 for a warm mirror", n)
	}
	if _, err := os.Stat(again.Dir); !os.IsNotExist(err) {
		t.Errorf("Close left the checkout behind: %v", err)
	}
}

func TestManifestsFromMirrorSkipsSymlinks(t *testing.T) {
	origin := t.TempDir()
	gitOrSkip(t, origin, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(origin, "package.json"), []byte(`{"name":"root"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(origin, "linked"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(origin, "linked", "package.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	gitOrSkip(t, origin, "add", ".")
	gitOrSkip(t, origin, "commit", "-q", "-m", "links")
	commit := gitOrSkip(t, origin, "rev-parse", "HEAD")

	bare := filepath.Join(t.TempDir(), "mirror.git")
	gitOrSkip(t, origin, "init", "-q", "--bare", bare)
	if err := FetchMirrorCommit(context.Background(), bare, t.TempDir(), origin, "", commit); err != nil {
		t.Fatalf("FetchMirrorCommit: %v", err)
	}
	if pinned := gitOrSkip(t, bare, "rev-parse", "refs/hibou/commits/"+commit); pinned != commit {
		t.Fatalf("pin = %s, want %s", pinned, commit)
	}
	checkout, err := ManifestsFromMirror(context.Background(), gitexec.Config{Dir: bare}, t.TempDir(), commit,
		func(p string) bool { return filepath.Base(p) == "package.json" })
	if err != nil {
		t.Fatalf("ManifestsFromMirror: %v", err)
	}
	defer checkout.Close()
	if strings.Join(checkout.Paths, ",") != "package.json" {
		t.Fatalf("paths %v, want only the regular file", checkout.Paths)
	}
	if _, err := os.Lstat(filepath.Join(checkout.Dir, "linked", "package.json")); !os.IsNotExist(err) {
		t.Fatalf("symlink materialized: %v", err)
	}
}

func TestFetchMirrorCommitRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	if err := FetchMirrorCommit(context.Background(), dir, dir, "https://example.test/r.git", "", "HEAD"); err == nil {
		t.Fatal("revision expression accepted as commit")
	}
	if err := FetchMirrorCommit(context.Background(), dir, dir, "file:///tmp/r.git", "secret-token", strings.Repeat("a", 40)); err == nil {
		t.Fatal("token sent to non-http clone URL")
	}
}

func TestSafeTreePath(t *testing.T) {
	for _, p := range []string{"go.mod", "a/b/package.json", ".github/x.yml"} {
		if !safeTreePath(p) {
			t.Errorf("%q rejected", p)
		}
	}
	for _, p := range []string{"", "/etc/passwd", "../x", "a/../b", "a//b", "./a", ".git/config", "a/.GIT/hooks", `a\b`} {
		if safeTreePath(p) {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestManagedRepoFromMirrorHasGitObjectsAndFiles(t *testing.T) {
	origin := t.TempDir()
	gitOrSkip(t, origin, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(origin, "go.mod"), []byte("module example.com/app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitOrSkip(t, origin, "add", ".")
	gitOrSkip(t, origin, "commit", "-q", "-m", "init")
	commit := gitOrSkip(t, origin, "rev-parse", "HEAD")

	bare := filepath.Join(t.TempDir(), "mirror.git")
	gitOrSkip(t, origin, "init", "-q", "--bare", bare)
	if err := FetchMirrorCommit(context.Background(), bare, t.TempDir(), origin, "", commit); err != nil {
		t.Fatalf("FetchMirrorCommit: %v", err)
	}

	checkout, err := ManagedRepoFromMirror(context.Background(), gitexec.Config{Dir: bare}, t.TempDir(), commit,
		func(p string) bool { return p == "go.mod" })
	if err != nil {
		t.Fatalf("ManagedRepoFromMirror: %v", err)
	}
	defer checkout.Close()

	if checkout.Commit != commit || strings.Join(checkout.Paths, ",") != "go.mod" {
		t.Fatalf("got commit=%s paths=%v", checkout.Commit, checkout.Paths)
	}
	got, err := os.ReadFile(filepath.Join(checkout.Dir, "go.mod"))
	if err != nil || string(got) != "module example.com/app\n" {
		t.Fatalf("go.mod = %q (%v)", got, err)
	}
	if _, err := os.Stat(filepath.Join(checkout.Dir, "main.go")); !os.IsNotExist(err) {
		t.Fatalf("unselected file materialized: %v", err)
	}
	tree := gitOrSkip(t, checkout.Dir, "ls-tree", "-r", "--name-only", commit)
	if !strings.Contains(tree, "go.mod") {
		t.Fatalf("ls-tree in managed repo = %q", tree)
	}
}

func TestHistoryMirrorSecretScanReuse(t *testing.T) {
	origin := t.TempDir()
	gitOrSkip(t, origin, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(origin, "secret.txt"), []byte("nothing here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitOrSkip(t, origin, "add", ".")
	gitOrSkip(t, origin, "commit", "-q", "-m", "first")
	first := gitOrSkip(t, origin, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(origin, "secret.txt"), []byte("hibou_pat_0123456789abcdef0123456789abcdef01234567\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitOrSkip(t, origin, "commit", "-q", "-am", "second")
	second := gitOrSkip(t, origin, "rev-parse", "HEAD")

	cache, err := gitmirror.New(filepath.Join(t.TempDir(), "mirror"))
	if err != nil {
		t.Fatal(err)
	}
	key := gitmirror.Key{Organization: uuid.New(), Repository: uuid.New(), Binding: "github\x001\x002"}
	p := NewHibouTokenProvider(zerolog.Nop())
	findings, err := p.ScanDiff(context.Background(), ScanDiffOptions{
		CloneURL:    origin,
		Branch:      "main",
		FromCommit:  first,
		ToCommit:    second,
		TempDir:     t.TempDir(),
		MirrorCache: cache,
		MirrorKey:   key,
	})
	if err != nil {
		t.Fatalf("ScanDiff via mirror: %v", err)
	}
	if len(findings) != 0 {
		// Fake token doesn't pass checksum, which is expected; check that ScanDiff succeeded cleanly.
		t.Logf("findings = %d", len(findings))
	}
	if cache.UsageBytes() <= 0 {
		t.Fatal("expected history mirror cache entry to occupy > 0 bytes")
	}
}
