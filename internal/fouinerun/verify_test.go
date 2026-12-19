//go:build unix

package fouinerun

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseVerifySummary(t *testing.T) {
	ok := parseVerifySummary("verified 12 rules (18 positive, 6 negative assertions): 0 failures")
	if !ok.Passed || ok.RulesChecked != 12 || ok.AssertionsTotal != 24 || ok.AssertionsPass != 24 {
		t.Fatalf("unexpected ok summary: %+v", ok)
	}
	fail := parseVerifySummary("verified 4 rules (5 positive, 2 negative assertions): 1 failures\n  FAIL a.go:3 [R1]: missing")
	if fail.Passed || fail.AssertionsTotal != 7 || fail.AssertionsPass != 6 {
		t.Fatalf("unexpected fail summary: %+v", fail)
	}
}

func TestExtractFixtureBundle_JSONAndTarGzAndSecurity(t *testing.T) {
	// 1. Valid JSON map fixture bundle.
	dir1 := t.TempDir()
	rawJSON, _ := json.Marshal(map[string]string{
		"sub/example.go": "package p\n",
	})
	if err := extractFixtureBundle(dir1, rawJSON); err != nil {
		t.Fatalf("extract json bundle: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir1, "sub", "example.go"))
	if err != nil || string(got) != "package p\n" {
		t.Fatalf("unexpected extracted json file: %q err=%v", got, err)
	}

	// 2. JSON path traversal rejected.
	dir2 := t.TempDir()
	badJSON, _ := json.Marshal(map[string]string{
		"../escape.go": "package bad\n",
	})
	if err := extractFixtureBundle(dir2, badJSON); err == nil {
		t.Fatalf("expected path traversal rejection for JSON bundle")
	}

	// 3. Valid tar.gz bundle.
	dir3 := t.TempDir()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	content := []byte("package t\n")
	if err := tw.WriteHeader(&tar.Header{Name: "fixtures/ok.go", Mode: 0o600, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	if err := extractFixtureBundle(dir3, buf.Bytes()); err != nil {
		t.Fatalf("extract tar.gz bundle: %v", err)
	}
	got3, err := os.ReadFile(filepath.Join(dir3, "fixtures", "ok.go"))
	if err != nil || string(got3) != "package t\n" {
		t.Fatalf("unexpected tar.gz content: %q err=%v", got3, err)
	}

	// 4. Tar symlink entry rejected.
	dir4 := t.TempDir()
	var symBuf bytes.Buffer
	symTw := tar.NewWriter(&symBuf)
	_ = symTw.WriteHeader(&tar.Header{Name: "evil", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	_ = symTw.Close()
	if err := extractFixtureBundle(dir4, symBuf.Bytes()); err == nil || !strings.Contains(err.Error(), "unsupported tar entry type") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	// 5. Canceled context returns Incomplete result without hanging.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := VerifyRulepack(ctx, VerifyConfig{
		BinaryPath:   "/bin/sh",
		RuntimeBytes: []byte("dummy"),
		TestsBytes:   rawJSON,
	})
	if err != nil {
		// Depending on exec start vs canceled ctx, either Incomplete or start error is acceptable; check no hang.
		return
	}
	if res == nil || !res.Incomplete || res.Passed {
		t.Fatalf("expected Incomplete result on canceled ctx, got %+v", res)
	}
}

func TestVerifyRulepack_LiveFouineBinary(t *testing.T) {
	bin := filepath.Join("..", "..", "fouine", "target", "debug", "fouine")
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("debug fouine binary not found at %s: %v", bin, err)
	}
	absBin, err := filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	if err := os.Mkdir(rulesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ruleYAML := `rules:
  - id: acme/LIVE-VERIFY-001
    languages: [go]
    severity: ERROR
    concern: security
    message: Avoid dangerous eval call
    pattern: dangerousEval(...)
    metadata:
      cwe: ["CWE-94"]
`
	if err := os.WriteFile(filepath.Join(rulesDir, "live.yaml"), []byte(ruleYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	rpackPath := filepath.Join(tmp, "live.rpack")
	cmd := exec.Command(absBin, "rules", "compile", rulesDir, "--namespace", "acme", "-o", rpackPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fouine rules compile failed: %v\n%s", err, string(out))
	}
	rtBytes, err := os.ReadFile(rpackPath)
	if err != nil {
		t.Fatal(err)
	}

	passBundle, _ := json.Marshal(map[string]string{
		"sample.go": `package sample

func bad() {
	// ruleid: acme/LIVE-VERIFY-001
	dangerousEval("x")
	// ruleid: acme/LIVE-VERIFY-001
	dangerousEval("y")
}

func good() {
	// ok: acme/LIVE-VERIFY-001
	safeEval("x")
	// ok: acme/LIVE-VERIFY-001
	safeEval("y")
}
`,
	})
	passRes, err := VerifyRulepack(context.Background(), VerifyConfig{
		BinaryPath:    absBin,
		RuntimeBytes:  rtBytes,
		TestsBytes:    passBundle,
		MinAssertions: 2,
	})
	if err != nil {
		t.Fatalf("VerifyRulepack pass case error: %v", err)
	}
	if !passRes.Passed || passRes.Incomplete || passRes.AssertionsTotal != 4 || passRes.AssertionsPass != 4 {
		t.Fatalf("expected passing live verification (4/4), got %+v", passRes)
	}

	failBundle, _ := json.Marshal(map[string]string{
		"sample.go": `package sample

func bad() {
	// ok: acme/LIVE-VERIFY-001
	dangerousEval("x")
}
`,
	})
	failRes, err := VerifyRulepack(context.Background(), VerifyConfig{
		BinaryPath:    absBin,
		RuntimeBytes:  rtBytes,
		TestsBytes:    failBundle,
		MinAssertions: 1,
	})
	if err != nil {
		t.Fatalf("VerifyRulepack fail case error: %v", err)
	}
	if failRes.Passed || failRes.Incomplete {
		t.Fatalf("expected deterministic failure on bad ok: annotation, got %+v", failRes)
	}
}
