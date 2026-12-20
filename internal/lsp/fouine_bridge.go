package lsp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hibouhq/hibou/internal/changes"
)

// localEngineStatus mirrors Fouine's local workspace engine state inside hibou/status.
type localEngineStatus struct {
	State        string         `json:"state"` // starting | ready | scanning | unavailable | error
	Engine       string         `json:"engine"`
	Version      string         `json:"version,omitempty"`
	RuleCount    int            `json:"ruleCount,omitempty"`
	IndexedFiles int            `json:"indexedFiles,omitempty"`
	Scanning     bool           `json:"scanning,omitempty"`
	Counts       map[string]int `json:"counts,omitempty"`
	Error        string         `json:"error,omitempty"`
}

// fouineBridge supervises one `fouine lsp --stdio --managed` child process
// for a workspace root inside Connected Mode (ADR-062 §3 & §4).
type fouineBridge struct {
	s    *Server
	ws   *workspace
	root string

	mu      sync.Mutex
	cmd     *exec.Cmd
	conn    *conn
	ready   bool
	stopped bool
	cancel  context.CancelFunc
}

func newFouineBridge(s *Server, ws *workspace) *fouineBridge {
	return &fouineBridge{s: s, ws: ws, root: ws.root}
}

func (b *fouineBridge) start(sessionCtx context.Context) {
	if !b.s.localAnalysisEnabled() {
		return
	}
	b.mu.Lock()
	if b.stopped || b.cancel != nil {
		b.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(sessionCtx)
	b.cancel = cancel
	b.mu.Unlock()

	go b.supervise(ctx)
}

func (b *fouineBridge) stop() {
	b.mu.Lock()
	b.stopped = true
	cancel := b.cancel
	c := b.conn
	cmd := b.cmd
	b.mu.Unlock()

	if c != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), time.Second)
		_ = c.call(shutCtx, "shutdown", nil, nil)
		_ = c.notify("exit", nil)
		shutCancel()
	}
	if cancel != nil {
		cancel()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (b *fouineBridge) supervise(ctx context.Context) {
	const maxRestarts = 3
	for attempt := 0; attempt <= maxRestarts; attempt++ {
		if ctx.Err() != nil {
			return
		}
		bin, err := b.s.resolveFouineBinary(ctx)
		if err != nil {
			b.ws.setLocalStatus(&localEngineStatus{
				State:  "unavailable",
				Engine: "fouine",
				Error:  err.Error(),
			})
			b.s.notifyWorkspaceStatus(b.ws)
			return
		}

		b.ws.setLocalStatus(&localEngineStatus{
			State:    "starting",
			Engine:   "fouine",
			Scanning: true,
		})
		b.s.notifyWorkspaceStatus(b.ws)

		err = b.runOnce(ctx, bin)
		if ctx.Err() != nil {
			return
		}
		if attempt == maxRestarts {
			msg := "fouine local engine stopped"
			if err != nil {
				msg = err.Error()
			}
			b.ws.setLocalStatus(&localEngineStatus{
				State:  "error",
				Engine: "fouine",
				Error:  msg,
			})
			b.s.notifyWorkspaceStatus(b.ws)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
}

func (b *fouineBridge) runOnce(ctx context.Context, bin string) error {
	args := []string{"lsp", "--stdio", "--managed", "--workspace", b.root}
	if cacheBase, err := os.UserCacheDir(); err == nil && cacheBase != "" {
		args = append(args, "--cache-dir", filepath.Join(cacheBase, "hibou", "fouine-cache"))
	}
	b.s.mu.Lock()
	includeWorktrees := b.s.opts.IncludeWorktrees
	b.s.mu.Unlock()
	if !includeWorktrees {
		for _, pat := range []string{".claude/worktrees/**", ".worktrees/**", ".kilo/worktrees/**", ".cursor/worktrees/**"} {
			args = append(args, "--exclude", pat)
		}
	}

	cmd := exec.CommandContext(ctx, bin, args...) // #nosec G204 -- bin resolved via explicit setting, verified server download, or PATH
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = b.s.cfg.Log
	if err := cmd.Start(); err != nil {
		return err
	}

	c := newConn(stdout, stdin, func(hCtx context.Context, method string, params json.RawMessage) (any, error) {
		b.handleNotification(hCtx, method, params)
		return nil, nil
	})

	b.mu.Lock()
	b.cmd, b.conn = cmd, c
	b.mu.Unlock()

	errCh := make(chan error, 1)
	go func() { errCh <- c.run(ctx) }()

	b.s.mu.Lock()
	snippetSupport := b.s.caps.Workspace.WorkspaceEdit.SnippetEditSupport && b.s.caps.Workspace.WorkspaceEdit.DocumentChanges
	b.s.mu.Unlock()

	initParams := map[string]any{
		"processId": nil,
		"rootUri":   pathToURI(b.root),
		"workspaceFolders": []workspaceFolder{{
			URI:  pathToURI(b.root),
			Name: filepath.Base(b.root),
		}},
		"capabilities": map[string]any{
			"workspace": map[string]any{
				"workspaceEdit": map[string]any{
					"documentChanges":    true,
					"snippetEditSupport": snippetSupport,
				},
			},
		},
	}
	if err := c.call(ctx, "initialize", initParams, nil); err != nil {
		_ = cmd.Process.Kill()
		<-errCh
		_ = cmd.Wait()
		return err
	}
	_ = c.notify("initialized", map[string]any{})

	b.mu.Lock()
	b.ready = true
	b.mu.Unlock()

	// Forward any already-open documents in this workspace.
	for _, d := range b.s.docsOf(b.ws) {
		b.didOpen(d.uri, d.version, d.text)
	}
	b.refreshFromChild(ctx, c)

	runErr := <-errCh
	b.mu.Lock()
	b.ready = false
	b.conn = nil
	b.cmd = nil
	b.mu.Unlock()
	_ = cmd.Wait()
	return runErr
}

func (b *fouineBridge) handleNotification(ctx context.Context, method string, params json.RawMessage) {
	switch method {
	case "textDocument/publishDiagnostics":
		var p publishDiagnosticsParams
		if json.Unmarshal(params, &p) != nil {
			return
		}
		if !b.ws.setFouineDiagnostics(p.URI, p.Diagnostics) {
			return
		}
		if doc := b.s.doc(p.URI); doc != nil {
			b.s.publish(ctx, doc)
		} else {
			b.s.publishMergedClosedURI(ctx, b.ws, p.URI)
		}
	case "fouine/statusChanged":
		var st fouineStatusPayload
		if json.Unmarshal(params, &st) != nil {
			return
		}
		b.applyChildStatus(st)
		b.mu.Lock()
		c := b.conn
		b.mu.Unlock()
		if c != nil && st.State == "ready" {
			go b.fetchChildFindings(ctx, c)
		}
	}
}

type fouineStatusPayload struct {
	State        string         `json:"state"`
	EngineVer    string         `json:"engineVersion"`
	RuleCount    int            `json:"ruleCount"`
	IndexedFiles int            `json:"indexedFiles"`
	Counts       map[string]int `json:"counts"`
	Message      string         `json:"message"`
}

func (b *fouineBridge) applyChildStatus(st fouineStatusPayload) {
	state := st.State
	if state == "" {
		state = "ready"
	}
	b.ws.setLocalStatus(&localEngineStatus{
		State:        state,
		Engine:       "fouine",
		Version:      st.EngineVer,
		RuleCount:    st.RuleCount,
		IndexedFiles: st.IndexedFiles,
		Scanning:     state == "scanning",
		Counts:       st.Counts,
		Error:        st.Message,
	})
	b.s.notifyWorkspaceStatus(b.ws)
}

func (b *fouineBridge) refreshFromChild(ctx context.Context, c *conn) {
	var st fouineStatusPayload
	if err := c.call(ctx, "fouine/status", nil, &st); err == nil {
		b.applyChildStatus(st)
	}
	b.fetchChildFindings(ctx, c)
}

func (b *fouineBridge) fetchChildFindings(ctx context.Context, c *conn) {
	var res struct {
		Findings []panelFinding `json:"findings"`
	}
	if err := c.call(ctx, "fouine/findings", map[string]any{}, &res); err != nil {
		return
	}
	for i := range res.Findings {
		res.Findings[i].Root = b.root
		res.Findings[i].Provenance = "local"
		if res.Findings[i].RuleID == "" {
			res.Findings[i].RuleID = res.Findings[i].Rule
		}
		if res.Findings[i].Category == "" {
			res.Findings[i].Category = res.Findings[i].Type
		}
	}
	b.ws.setLocalFindings(res.Findings)
	b.s.notifyWorkspaceStatus(b.ws)
}

func (b *fouineBridge) didOpen(uri string, version int, text string) {
	b.mu.Lock()
	c, ready := b.conn, b.ready
	b.mu.Unlock()
	if !ready || c == nil {
		return
	}
	_ = c.notify("textDocument/didOpen", map[string]any{
		"textDocument": map[string]any{
			"uri":     uri,
			"version": version,
			"text":    text,
		},
	})
}

func (b *fouineBridge) didChange(uri string, version int, text string) {
	b.mu.Lock()
	c, ready := b.conn, b.ready
	b.mu.Unlock()
	if !ready || c == nil {
		return
	}
	_ = c.notify("textDocument/didChange", map[string]any{
		"textDocument": map[string]any{
			"uri":     uri,
			"version": version,
		},
		"contentChanges": []map[string]any{{"text": text}},
	})
}

func (b *fouineBridge) didClose(uri string) {
	b.mu.Lock()
	c, ready := b.conn, b.ready
	b.mu.Unlock()
	if !ready || c == nil {
		return
	}
	_ = c.notify("textDocument/didClose", map[string]any{
		"textDocument": map[string]any{"uri": uri},
	})
}

func (b *fouineBridge) didSave(uri string) {
	b.mu.Lock()
	c, ready := b.conn, b.ready
	b.mu.Unlock()
	if !ready || c == nil {
		return
	}
	_ = c.notify("textDocument/didSave", map[string]any{
		"textDocument": map[string]any{"uri": uri},
	})
}

func (b *fouineBridge) rescan(ctx context.Context) error {
	b.mu.Lock()
	c, ready := b.conn, b.ready
	b.mu.Unlock()
	if !ready || c == nil {
		return errors.New("local fouine engine is not running")
	}
	if err := c.call(ctx, "fouine/rescan", nil, nil); err != nil {
		return err
	}
	b.refreshFromChild(ctx, c)
	return nil
}

func (b *fouineBridge) changes(ctx context.Context, p changes.ChangesParams) (*changes.ChangesResult, error) {
	if b == nil {
		return nil, errors.New("local fouine engine is disabled")
	}
	b.mu.Lock()
	c, ready := b.conn, b.ready
	b.mu.Unlock()
	if !ready || c == nil {
		return nil, errors.New("local fouine engine is not running")
	}
	var res changes.ChangesResult
	if err := c.call(ctx, "fouine/changes", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (b *fouineBridge) hover(ctx context.Context, p textDocumentPositionParams) *hover {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	c, ready := b.conn, b.ready
	b.mu.Unlock()
	if !ready || c == nil {
		return nil
	}
	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var raw json.RawMessage
	if err := c.call(callCtx, "textDocument/hover", p, &raw); err != nil {
		return nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var h hover
	if err := json.Unmarshal(raw, &h); err != nil || strings.TrimSpace(h.Contents.Value) == "" {
		return nil
	}
	return &h
}

const maxInlayHints = 500

func (b *fouineBridge) inlayHints(ctx context.Context, p inlayHintParams) []json.RawMessage {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	c, ready := b.conn, b.ready
	b.mu.Unlock()
	if !ready || c == nil {
		return nil
	}
	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var raw json.RawMessage
	if err := c.call(callCtx, "textDocument/inlayHint", p, &raw); err != nil {
		return nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var hints []json.RawMessage
	if err := json.Unmarshal(raw, &hints); err != nil {
		return nil
	}
	if len(hints) > maxInlayHints {
		hints = hints[:maxInlayHints]
	}
	return hints
}

func (b *fouineBridge) codeActions(ctx context.Context, p codeActionParams) []codeAction {
	if b == nil {
		return nil
	}
	var fouineDiags []diagnostic
	for _, diag := range p.Context.Diagnostics {
		if diag.Source == "fouine" {
			fouineDiags = append(fouineDiags, diag)
		}
	}
	if len(fouineDiags) == 0 {
		return nil
	}
	b.mu.Lock()
	c, ready := b.conn, b.ready
	b.mu.Unlock()
	if !ready || c == nil {
		return nil
	}
	forwarded := codeActionParams{
		TextDocument: p.TextDocument,
		Range:        p.Range,
	}
	forwarded.Context.Diagnostics = fouineDiags

	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var actions []codeAction
	if err := c.call(callCtx, "textDocument/codeAction", forwarded, &actions); err != nil {
		return nil
	}
	return actions
}

// resolveFouineBinary resolves `fouine` in Connected Mode without touching
// GitHub (ADR-062 §4):
//  1. Explicit `fouinePath` initialization option
//  2. Configured Hibou server `/api/v1/bin/version` + `/api/v1/bin/fouine/{os}/{arch}`
//     (cached under UserCacheDir with offline-first cache fallback)
//  3. Local PATH (`exec.LookPath("fouine")`)
func (s *Server) resolveFouineBinary(ctx context.Context) (string, error) {
	s.mu.Lock()
	override := strings.TrimSpace(s.opts.FouinePath)
	serverURL := s.server
	s.mu.Unlock()

	if override != "" {
		if info, err := os.Stat(override); err == nil && !info.IsDir() {
			return override, nil
		}
		return "", fmt.Errorf("configured fouinePath %q does not exist", override)
	}

	if serverURL != "" {
		if p, err := resolveFouineFromHibouServer(ctx, serverURL); err == nil && p != "" {
			return p, nil
		}
	}

	if cached := findLatestCachedFouine(); cached != "" {
		return cached, nil
	}

	if p, err := exec.LookPath("fouine"); err == nil && p != "" {
		return p, nil
	}
	return "", errors.New("fouine binary not found in hibou server bundle, local cache, or PATH")
}

func resolveFouineFromHibouServer(ctx context.Context, serverURL string) (string, error) {
	key := runtime.GOOS + "/" + runtime.GOARCH
	binName := "fouine"
	if runtime.GOOS == "windows" {
		binName = "fouine.exe"
	}

	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(serverURL, "/")+"/api/v1/bin/version", nil)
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
			Version string `json:"version"`
			Fouine  *struct {
				Version string            `json:"version"`
				SHA256  map[string]string `json:"sha256"`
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
	ver := env.Data.Fouine.Version
	if ver == "" {
		ver = env.Data.Version
	}
	safeVer := sanitizeVersionDir(ver)
	cacheBase, err := os.UserCacheDir()
	if err != nil || cacheBase == "" {
		return "", errors.New("no cache directory")
	}
	dir := filepath.Join(cacheBase, "hibou", "bin", "fouine", safeVer)
	target := filepath.Join(dir, binName)
	if data, err := os.ReadFile(target); err == nil { // #nosec G304 -- under UserCacheDir/hibou/bin/fouine
		sum := sha256HexBytes(data)
		if sum == expected {
			return target, nil
		}
	}

	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/api/v1/bin/fouine/%s/%s", strings.TrimRight(serverURL, "/"), runtime.GOOS, runtime.GOARCH), nil)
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
	data, err := io.ReadAll(io.LimitReader(dlResp.Body, 200<<20))
	if err != nil {
		return "", err
	}
	if actual := sha256HexBytes(data); actual != expected {
		return "", fmt.Errorf("fouine checksum mismatch: got %s want %s", actual, expected)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil { // #nosec G306 -- executable binary
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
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
		mod  time.Time
	}
	var cands []cand
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(root, e.Name(), binName)
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			cands = append(cands, cand{path: p, mod: info.ModTime()})
		}
	}
	if len(cands) == 0 {
		return ""
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.After(cands[j].mod) })
	return cands[0].path
}

func sanitizeVersionDir(v string) string {
	var b strings.Builder
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 64 {
		out = out[:64]
	}
	if out == "" {
		return "unknown"
	}
	return out
}

func sha256HexBytes(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
