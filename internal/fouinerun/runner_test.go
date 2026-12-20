//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package fouinerun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/gitexec"
)

func TestCheckoutFromMirrorTrustBoundaryAndCaps(t *testing.T) {
	ctx := context.Background()
	origin := t.TempDir()
	runGit := func(dir string, args ...string) string {
		t.Helper()
		out, err := gitexec.Run(ctx, gitexec.Config{Dir: dir, LocalOnly: true}, nil, args...)
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("", "init", "-q", "-b", "main", origin)
	if err := os.MkdirAll(filepath.Join(origin, ".fouine", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, ".fouineignore"), []byte("vendor/**\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, ".fouine", "rules", "custom.yaml"), []byte("target-rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, "app.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(origin, "add", ".")
	runGit(origin, "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-q", "-m", "main")
	mainCommit := runGit(origin, "rev-parse", "HEAD")

	// PR branch tries to weaken .fouineignore and inject a custom sanitizer/rule.
	runGit(origin, "checkout", "-q", "-b", "pr-1")
	if err := os.WriteFile(filepath.Join(origin, ".fouineignore"), []byte("**\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, ".fouine", "rules", "custom.yaml"), []byte("pr-evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, "big.bin"), []byte(strings.Repeat("x", 2048)), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/etc/passwd", filepath.Join(origin, "link.go"))
	runGit(origin, "add", ".")
	runGit(origin, "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-q", "-m", "pr")
	prCommit := runGit(origin, "rev-parse", "HEAD")

	dst := t.TempDir()
	res, err := CheckoutFromMirror(ctx, gitexec.Config{Dir: origin}, dst, prCommit, CheckoutOptions{
		TargetBranchCommit: mainCommit,
		MaxFileBytes:       1024,
		MaxCheckoutBytes:   64 << 10,
		MaxFiles:           100,
	})
	if err != nil {
		t.Fatalf("CheckoutFromMirror: %v", err)
	}
	if res.SkippedOversize != 1 {
		t.Fatalf("SkippedOversize = %d, want 1", res.SkippedOversize)
	}
	if res.SkippedSpecial < 1 {
		t.Fatalf("SkippedSpecial = %d, want >= 1 for symlink", res.SkippedSpecial)
	}
	if _, err := os.Lstat(filepath.Join(dst, "link.go")); !os.IsNotExist(err) {
		t.Fatal("symlink was materialized")
	}
	if _, err := os.Stat(filepath.Join(dst, "big.bin")); !os.IsNotExist(err) {
		t.Fatal("oversized file was materialized")
	}
	ignoreBytes, err := os.ReadFile(filepath.Join(dst, ".fouineignore"))
	if err != nil || string(ignoreBytes) != "vendor/**\n" {
		t.Fatalf(".fouineignore = %q (%v), want target branch content", ignoreBytes, err)
	}
	customBytes, err := os.ReadFile(filepath.Join(dst, ".fouine", "rules", "custom.yaml"))
	if err != nil || string(customBytes) != "target-rule\n" {
		t.Fatalf(".fouine/rules/custom.yaml = %q (%v), want target branch content", customBytes, err)
	}

	// Enforce MaxCheckoutBytes before writing.
	if _, err := CheckoutFromMirror(ctx, gitexec.Config{Dir: origin}, t.TempDir(), prCommit, CheckoutOptions{
		MaxFileBytes:     4096,
		MaxCheckoutBytes: 100,
	}); !errors.Is(err, ErrCheckoutCapExceeded) {
		t.Fatalf("err = %v, want ErrCheckoutCapExceeded", err)
	}
}

func TestRunScrubsEnvAndKillsProcessGroup(t *testing.T) {
	t.Setenv("HIBOU_SECRET_KEY", "must-not-leak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "must-not-leak")

	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src")
	if err := os.Mkdir(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Script checks env, verifies --managed and writes valid SARIF.
	script := filepath.Join(dir, "fake-fouine")
	body := `#!/bin/sh
set -eu
env | grep -E '^(HIBOU_|AWS_)' && exit 99
managed=false
test_paths=false
rule_paths=false
rust_tests=false
sarif=""
prev=""
for a in "$@"; do
  case "$a" in
    --managed) managed=true ;;
    '--exclude=crates/*/tests/**') test_paths=true ;;
    '--exclude=rules/**') rule_paths=true ;;
    --exclude-rust-tests) rust_tests=true ;;
  esac
  if [ "$prev" = "--sarif-output" ]; then sarif="$a"; fi
  prev="$a"
done
"$managed" && "$test_paths" && "$rule_paths" && "$rust_tests" || exit 98
printf '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fouine"}},"results":[]}]}' > "$sarif"
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), RunConfig{
		BinaryPath:       script,
		SourceDir:        srcDir,
		ScratchDir:       dir,
		Jobs:             2,
		MaxMemory:        "512MiB",
		ExcludePaths:     []string{"crates/*/tests/**", "rules/**"},
		ExcludeRustTests: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(string(res.SARIF), `"fouine"`) {
		t.Fatalf("unexpected SARIF: %s", res.SARIF)
	}

	// Verify process-group kill on timeout even with a background child sleeping.
	pidFile := filepath.Join(dir, "child.pid")
	hangScript := filepath.Join(dir, "hang-fouine")
	hangBody := "#!/bin/sh\nsleep 30 &\necho $! > " + pidFile + "\nwait\n"
	if err := os.WriteFile(hangScript, []byte(hangBody), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = Run(ctx, RunConfig{
		BinaryPath: hangScript,
		SourceDir:  srcDir,
		ScratchDir: dir,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hang err = %v, want DeadlineExceeded", err)
	}
}
