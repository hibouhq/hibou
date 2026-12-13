package fouinerun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const maxSARIFOutputBytes = 64 << 20

type RunConfig struct {
	BinaryPath   string
	RulePackPath string
	SourceDir    string
	CacheDir     string
	ScratchDir   string
	Jobs         int
	MaxMemory    string
	NoRepoRules  bool
}

type RunResult struct {
	SARIF  []byte
	Stderr string
}

// Run executes `fouine scan --managed` in a credential-scrubbed, networkless
// subprocess inside its own process group. On context cancellation or timeout,
// the entire process group is killed so no child process outlives the lease.
func Run(ctx context.Context, cfg RunConfig) (*RunResult, error) {
	bin := strings.TrimSpace(cfg.BinaryPath)
	if bin == "" {
		return nil, errors.New("fouine binary path is required")
	}
	if _, err := os.Stat(cfg.SourceDir); err != nil {
		return nil, fmt.Errorf("source directory unavailable: %w", err)
	}
	scratch := strings.TrimSpace(cfg.ScratchDir)
	if scratch == "" {
		scratch = os.TempDir()
	}
	work, err := os.MkdirTemp(scratch, "hibou-fouine-run-*")
	if err != nil {
		return nil, fmt.Errorf("create fouine run dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(work) }()

	home := filepath.Join(work, "home")
	tmpDir := filepath.Join(work, "tmp")
	for _, d := range []string{home, tmpDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, err
		}
	}
	sarifPath := filepath.Join(work, "out.sarif")

	args := []string{"scan", "--managed", "--sarif-output", sarifPath}
	if cfg.Jobs > 0 {
		args = append(args, "--jobs", strconv.Itoa(cfg.Jobs))
	}
	if strings.TrimSpace(cfg.MaxMemory) != "" {
		args = append(args, "--max-memory", strings.TrimSpace(cfg.MaxMemory))
	}
	if strings.TrimSpace(cfg.RulePackPath) != "" {
		if _, err := os.Stat(cfg.RulePackPath); err == nil {
			args = append(args, "--rpack", cfg.RulePackPath)
		}
	}
	if strings.TrimSpace(cfg.CacheDir) != "" {
		args = append(args, "--cache-dir", cfg.CacheDir)
	} else {
		args = append(args, "--no-cache")
	}
	if cfg.NoRepoRules {
		args = append(args, "--no-repo-rules")
	}
	args = append(args, "--", cfg.SourceDir)

	// #nosec G204 -- fixed operator-configured binary and structured argv.
	cmd := exec.Command(bin, args...)
	cmd.Dir = cfg.SourceDir
	cmd.Env = scrubbedEnv(home, tmpDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, n: 64 << 10}
	cmd.Stdout = io.Discard

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start fouine: %w", err)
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
		return nil, ctx.Err()
	}

	if waitErr != nil {
		return nil, fmt.Errorf("fouine scan failed: %w: %s", waitErr, strings.TrimSpace(stderr.String()))
	}

	sarifBytes, err := readBoundedFile(sarifPath, maxSARIFOutputBytes)
	if err != nil {
		return nil, fmt.Errorf("read fouine SARIF output: %w", err)
	}
	return &RunResult{
		SARIF:  sarifBytes,
		Stderr: strings.TrimSpace(stderr.String()),
	}, nil
}

// scrubbedEnv enforces the strict ADR-066 allowlist: PATH, HOME, TMPDIR only.
// Zero HIBOU_*, AWS_*, DB, S3, or forge credentials are ever inherited.
func scrubbedEnv(home, tmpDir string) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin"
	}
	return []string{
		"PATH=" + pathVal,
		"HOME=" + home,
		"TMPDIR=" + tmpDir,
	}
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("SARIF output exceeds %d byte limit", maxBytes)
	}
	return data, nil
}
