package remediation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/hibouhq/hibou/internal/executil"
)

// Tool is an operator/local-user approved, preinstalled executable. It is not
// populated from repository files or a remote remediation request.
type Tool struct {
	Path          string
	VersionOutput string
	// PATH is profile-owned: scripts such as npm need the pinned language runtime.
	PATH                 string
	RuntimePath          string
	RuntimeVersionOutput string
	RegistryURL          string
	RegistryOrigin       string
}

func (t Tool) validate() error {
	if !filepath.IsAbs(t.Path) || t.VersionOutput == "" || t.PATH == "" {
		return errors.New("tool requires an approved absolute path, exact version output and runtime PATH")
	}
	info, err := os.Stat(t.Path)
	if err != nil {
		return fmt.Errorf("tool unavailable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("tool is not a regular executable")
	}
	if t.RuntimePath != "" && (!filepath.IsAbs(t.RuntimePath) || t.RuntimeVersionOutput == "") {
		return errors.New("runtime requires an approved absolute path and exact version")
	}
	return nil
}

// Run never inherits the Hibou process environment or executes a shell command.
// The caller must provide an isolated/trusted execution environment; this
// minimal environment is not a sandbox.
func (t Tool) Run(ctx context.Context, root, home string, args ...string) error {
	if err := t.validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	version, err := t.command(ctx, root, home, "--version")
	if err != nil {
		return fmt.Errorf("check tool identity: %w", err)
	}
	if strings.TrimPrefix(strings.TrimSpace(string(version)), "v") != strings.TrimPrefix(t.VersionOutput, "v") {
		return errors.New("installed tool version differs from the approved profile")
	}
	if t.RuntimePath != "" {
		runtime := t
		runtime.Path = t.RuntimePath
		version, err := runtime.command(ctx, root, home, "--version")
		if err != nil {
			return fmt.Errorf("check runtime identity: %w", err)
		}
		if strings.TrimPrefix(strings.TrimSpace(string(version)), "v") != strings.TrimPrefix(t.RuntimeVersionOutput, "v") {
			return errors.New("installed runtime differs from the approved profile")
		}
	}
	if _, err := t.command(ctx, root, home, args...); err != nil {
		return fmt.Errorf("dependency tool failed: %w", err)
	}
	return nil
}

// InspectLocalNPM is called only after IDE workspace trust/user consent.
// It locates existing tools, never downloads or installs them.
func InspectLocalNPM(ctx context.Context) (Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	npm, err := exec.LookPath("npm")
	if err != nil {
		return Tool{}, errors.New("npm is not installed; no automatic installation was attempted")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		return Tool{}, errors.New("node.js is not installed")
	}
	npm, err = filepath.Abs(npm)
	if err != nil {
		return Tool{}, err
	}
	node, err = filepath.Abs(node)
	if err != nil {
		return Tool{}, err
	}
	home, err := os.MkdirTemp("", "hibou-tool-inspect-")
	if err != nil {
		return Tool{}, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	tool := Tool{Path: npm, PATH: filepath.Dir(node) + string(os.PathListSeparator) + os.Getenv("PATH")}
	version, err := tool.command(ctx, home, home, "--version")
	if err != nil {
		return Tool{}, err
	}
	tool.VersionOutput = strings.TrimSpace(string(version))
	runtime := tool
	runtime.Path = node
	version, err = runtime.command(ctx, home, home, "--version")
	if err != nil {
		return Tool{}, err
	}
	tool.RuntimePath, tool.RuntimeVersionOutput = node, strings.TrimSpace(string(version))
	return tool, nil
}

func (t Tool) command(ctx context.Context, root, home string, args ...string) ([]byte, error) {
	// #nosec G204 -- executable belongs to the approved profile; arguments are adapter-owned, never shell commands.
	cmd := exec.CommandContext(ctx, t.Path, args...)
	if err := superviseProcess(cmd); err != nil {
		return nil, err
	}
	cmd.Dir = root
	cmd.Env = []string{
		"PATH=" + t.PATH, "HOME=" + home, "LANG=C", "CI=true",
		"TMPDIR=" + home, "GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"NPM_CONFIG_USERCONFIG=" + filepath.Join(home, "user.npmrc"), "NPM_CONFIG_GLOBALCONFIG=" + filepath.Join(home, "global.npmrc"),
		"NPM_CONFIG_AUDIT=false", "NPM_CONFIG_FUND=false", "NPM_CONFIG_IGNORE_SCRIPTS=true",
		"NPM_CONFIG_UPDATE_NOTIFIER=false",
		"COREPACK_ENABLE_NETWORK=0", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0", "MISE_AUTO_INSTALL=0",
		"PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_INPUT=1",
		"PYTHONNOUSERSITE=1", "PYTHONDONTWRITEBYTECODE=1",
	}
	if t.RegistryURL != "" {
		cmd.Env = append(cmd.Env, "NPM_CONFIG_REGISTRY="+t.RegistryURL)
	}
	output := executil.NewBuffer(64 << 10)
	cmd.Stdout, cmd.Stderr = output, output
	if err := errors.Join(cmd.Run(), output.Err()); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Tool output can contain private registry information. It must not be
		// interpolated into an API/LSP error without credential redaction.
		return nil, &toolFailure{cause: err, diagnostics: append([]byte(nil), output.Bytes()...)}
	}
	return output.Bytes(), nil
}

type toolFailure struct {
	cause       error
	diagnostics []byte
}

var npmErrorCode = regexp.MustCompile(`(?m)npm (?:error|ERR!) code ([A-Z0-9_]+)`)

func (e *toolFailure) Error() string {
	code := ""
	if match := npmErrorCode.FindSubmatch(e.diagnostics); len(match) == 2 {
		switch string(match[1]) {
		case "EUSAGE", "ELOCKVERIFY", "EBADENGINE", "ETARGET", "EINTEGRITY", "E401", "E403", "E404", "ERESOLVE", "ENOTFOUND", "ECONNREFUSED", "ETIMEDOUT":
			code = " (" + string(match[1]) + ")"
		}
	}
	return fmt.Sprintf("process execution%s: %v", code, e.cause)
}

func (e *toolFailure) Unwrap() error { return e.cause }
