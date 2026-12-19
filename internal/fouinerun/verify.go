//go:build unix

package fouinerun

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const (
	maxVerifyFiles      = 64
	maxVerifyTotalBytes = 32 * 1024 * 1024
	maxVerifyOutput     = 64 << 10
)

var verifySummaryRe = regexp.MustCompile(`verified\s+(\d+)\s+rules\s+\((\d+)\s+positive,\s+(\d+)\s+negative\s+assertions\):\s+(\d+)\s+failures`)

// VerifyRulepack runs `fouine rules verify --rpack <candidate> <testsDir>` in an
// isolated, credential-scrubbed, process-group-bounded subprocess without exposing
// repository or Hibou credentials. Supports tar.gz, tar, or JSON fixture bundles.
func VerifyRulepack(ctx context.Context, cfg VerifyConfig) (*VerifyResult, error) {
	bin := strings.TrimSpace(cfg.BinaryPath)
	if bin == "" {
		return nil, errors.New("fouine binary path is required")
	}
	if len(cfg.RuntimeBytes) == 0 {
		return nil, errors.New("runtime rulepack bytes are required")
	}
	if len(cfg.TestsBytes) == 0 {
		return nil, errors.New("isolated test fixture bytes are required")
	}
	if len(cfg.TestsBytes) > maxVerifyTotalBytes {
		return nil, fmt.Errorf("test bundle exceeds %d bytes", maxVerifyTotalBytes)
	}

	scratch := strings.TrimSpace(cfg.ScratchDir)
	if scratch == "" {
		scratch = os.TempDir()
	}
	work, err := os.MkdirTemp(scratch, "hibou-fouine-verify-*")
	if err != nil {
		return nil, fmt.Errorf("create verify sandbox dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(work) }()

	home := filepath.Join(work, "home")
	tmpDir := filepath.Join(work, "tmp")
	testsDir := filepath.Join(work, "tests")
	for _, d := range []string{home, tmpDir, testsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, err
		}
	}

	rpackPath := filepath.Join(work, "candidate.rpack")
	if err := os.WriteFile(rpackPath, cfg.RuntimeBytes, 0o400); err != nil {
		return nil, fmt.Errorf("write candidate rulepack: %w", err)
	}

	if err := extractFixtureBundle(testsDir, cfg.TestsBytes); err != nil {
		return nil, fmt.Errorf("extract test bundle: %w", err)
	}

	args := []string{"rules", "verify", "--rpack", rpackPath}
	if cfg.MinAssertions > 0 {
		args = append(args, "--min-assertions", strconv.Itoa(cfg.MinAssertions))
	}
	args = append(args, testsDir)

	// #nosec G204 -- fixed operator-configured binary and structured argv.
	cmd := exec.Command(bin, args...)
	cmd.Dir = work
	cmd.Env = scrubbedEnv(home, tmpDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, n: maxVerifyOutput}
	cmd.Stderr = &limitedWriter{w: &stderr, n: maxVerifyOutput}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start fouine verify: %w", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitDone:
	case <-ctx.Done():
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		<-waitDone
		return &VerifyResult{
			Passed:      false,
			Incomplete:  true,
			Diagnostics: "verification timed out or canceled: " + ctx.Err().Error(),
		}, nil
	}

	combined := strings.TrimSpace(stdout.String())
	if errText := strings.TrimSpace(stderr.String()); errText != "" {
		if combined != "" {
			combined += "\n"
		}
		combined += errText
	}
	if len(combined) > 8192 {
		combined = combined[:8192]
	}

	res := parseVerifySummary(combined)
	if waitErr == nil && res.AssertionsTotal >= cfg.MinAssertions {
		res.Passed = true
		return res, nil
	}
	// If the summary matched, exit non-zero means deterministic assertion failure.
	// If no summary matched, treat as incomplete (crash / bad binary / malformed bundle).
	if res.RulesChecked > 0 || res.AssertionsTotal > 0 {
		res.Passed = false
		return res, nil
	}
	res.Passed = false
	res.Incomplete = true
	if waitErr != nil && res.Diagnostics == "" {
		res.Diagnostics = waitErr.Error()
	}
	return res, nil
}

func parseVerifySummary(output string) *VerifyResult {
	res := &VerifyResult{Diagnostics: output}
	m := verifySummaryRe.FindStringSubmatch(output)
	if len(m) != 5 {
		return res
	}
	rules, _ := strconv.Atoi(m[1])
	pos, _ := strconv.Atoi(m[2])
	neg, _ := strconv.Atoi(m[3])
	fails, _ := strconv.Atoi(m[4])
	total := pos + neg
	pass := total - fails
	if pass < 0 {
		pass = 0
	}
	res.RulesChecked = rules
	res.AssertionsTotal = total
	res.AssertionsPass = pass
	res.Passed = fails == 0
	return res
}

func safeFixturePath(dstDir, raw string) (string, error) {
	cleaned := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "./")
	if cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.Contains(cleaned, "\x00") {
		return "", fmt.Errorf("invalid fixture path %q", raw)
	}
	norm := filepath.Clean(filepath.FromSlash(cleaned))
	if norm == "." || norm == ".." || strings.HasPrefix(norm, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path traversal rejected for fixture %q", raw)
	}
	if !filepath.IsLocal(norm) {
		return "", fmt.Errorf("non-local fixture path rejected: %q", raw)
	}
	full := filepath.Join(dstDir, norm)
	rel, err := filepath.Rel(dstDir, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("fixture escapes sandbox: %q", raw)
	}
	return full, nil
}

func extractFixtureBundle(dstDir string, data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var files map[string]string
		if err := json.Unmarshal(trimmed, &files); err != nil {
			return fmt.Errorf("invalid json fixture map: %w", err)
		}
		if len(files) == 0 {
			return errors.New("empty fixture bundle")
		}
		if len(files) > maxVerifyFiles {
			return fmt.Errorf("too many fixture files: %d > %d", len(files), maxVerifyFiles)
		}
		var total int64
		for name, content := range files {
			target, err := safeFixturePath(dstDir, name)
			if err != nil {
				return err
			}
			total += int64(len(content))
			if total > maxVerifyTotalBytes {
				return fmt.Errorf("extracted fixture bytes exceed %d", maxVerifyTotalBytes)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(target, []byte(content), 0o400); err != nil {
				return err
			}
		}
		return nil
	}

	var r io.Reader = bytes.NewReader(data)
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("open gzip fixture archive: %w", err)
		}
		defer func() { _ = gz.Close() }()
		r = io.LimitReader(gz, maxVerifyTotalBytes+1)
	}

	tr := tar.NewReader(r)
	var filesSeen int
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar fixture archive: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
		filesSeen++
		if filesSeen > maxVerifyFiles {
			return fmt.Errorf("too many fixture files: %d > %d", filesSeen, maxVerifyFiles)
		}
		target, err := safeFixturePath(dstDir, hdr.Name)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		remaining := maxVerifyTotalBytes - total
		if remaining < 0 {
			return fmt.Errorf("extracted fixture bytes exceed %d", maxVerifyTotalBytes)
		}
		content, err := io.ReadAll(io.LimitReader(tr, remaining+1))
		if err != nil {
			return err
		}
		total += int64(len(content))
		if total > maxVerifyTotalBytes {
			return fmt.Errorf("extracted fixture bytes exceed %d", maxVerifyTotalBytes)
		}
		if err := os.WriteFile(target, content, 0o400); err != nil {
			return err
		}
	}
	if filesSeen == 0 {
		return errors.New("empty tar fixture bundle")
	}
	return nil
}
