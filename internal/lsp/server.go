package lsp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hibouhq/hibou/internal/changes"
	"github.com/hibouhq/hibou/internal/cliclient"
	"github.com/hibouhq/hibou/internal/cliconfig"
)

// protocolVersion is the version of the hibou/* extension protocol. The IDE
// extensions are released on their own (hibouhq/hibou-ide) while this server
// ships with each hibou release, so one extension version talks to many
// server versions. Additive changes (a new request) only extend
// hibouRequests; an incompatible change increments protocolVersion.
const protocolVersion = 1

// hibouRequests lists the hibou/* requests this server answers, advertised at
// initialize so a client can hide features an older server lacks.
var hibouRequests = []string{
	"hibou/status", "hibou/findings", "hibou/changes", "hibou/refresh",
	"hibou/login/start", "hibou/login/wait", "hibou/login/cancel", "hibou/logout", "hibou/setToken",
	"hibou/suppressionEdit", "hibou/triage", "hibou/coverage", "hibou/secretCheck",
	"hibou/rescanLocal",
	"hibou/presets", "hibou/presetSave", "hibou/presetDelete", "hibou/cweSets", "hibou/cweSearch",
	"hibou/remediationApply",
	"hibou/remediationPrepare", "hibou/remediationGenerate", "hibou/remediationRevise",
	"hibou/remediationManagedGenerate", "hibou/remediationManagedPublish", "hibou/remediationCancel",
}

// Commands the server executes itself (advertised in executeCommandProvider).
// LSP clients register them as editor commands, so they live under their own
// hibou.server.* prefix: a name the extension also registers would collide.
const (
	cmdOpenFinding = "hibou.server.openFinding"
	cmdRefresh     = "hibou.server.refresh"
)

// Commands the clients implement, because they need user input the protocol
// cannot ask for. They are deliberately not advertised, so the LSP client
// routes them to the IDE instead of back to the server.
const (
	clientCmdSuppress = "hibou.suppress"
	clientCmdTriage   = "hibou.triage"
)

// Options are the initializationOptions the IDE clients send.
type Options struct {
	// Server is the hibou base URL. Empty falls back to HIBOU_SERVER, then the
	// CLI's saved login.
	Server string `json:"server"`
	// ClientID is the ADR-043 device-flow client: hibou-vscode or hibou-intellij.
	ClientID string `json:"clientId"`
	// ClientName labels the device-flow token ("IDE — VS Code on <name>").
	ClientName string `json:"clientName"`
	// Org ("provider/slug") and Repo override git-remote detection.
	Org  string `json:"org"`
	Repo string `json:"repo"`
	// PollSeconds is how often the server checks hibou for a newer snapshot
	// and gate verdict. 0 means the default; below 30 is raised to 30.
	PollSeconds int `json:"pollSeconds"`
	// ShowSuppressed also shows suppressed and accepted findings, as hints.
	ShowSuppressed *bool `json:"showSuppressed"`
	// NotifyPush reports confirmed branch pushes in connected mode by default.
	NotifyPush *bool `json:"notifyPush"`
	// SecretCheck enables hibou/secretCheck, which sends the staged diff to
	// the server (ADR-042 phase 3). Off unless the user turned it on.
	SecretCheck bool `json:"secretCheck"`
	// Mode is "connected" or "local" (defaults to "connected").
	Mode string `json:"mode"`
	// LocalAnalysis keeps local Fouine analysis running alongside server snapshots
	// (default true in Connected Mode, ADR-062 §3).
	LocalAnalysis *bool `json:"localAnalysis"`
	// FouinePath overrides local fouine binary discovery when set.
	FouinePath string `json:"fouinePath"`
	// IncludeWorktrees controls whether linked/ephemeral git worktrees are shown.
	IncludeWorktrees bool `json:"includeWorktrees"`
}

const (
	defaultPoll  = 120 * time.Second
	minPoll      = 30 * time.Second
	headCheck    = 5 * time.Second
	agentProduct = "hibou-lsp"
)

// Config is how `hibou lsp` is started.
type Config struct {
	In      io.Reader
	Out     io.Writer
	Log     io.Writer // stderr; never stdout, which carries the protocol
	Version string
}

// Server is one language-server session.
type Server struct {
	cfg  Config
	conn *conn

	mu          sync.Mutex
	initialized bool
	shutdown    bool
	caps        clientCapabilities
	opts        Options
	server      string
	token       string
	tokenSource string // "client", "env", "cli-config", "login", ""
	user        string
	roots       []string
	workspaces  map[string]*workspace // by git root
	rootOfDir   map[string]string     // dir -> git root ("" = not in a repo)
	docs        map[string]*document  // by URI
	sessionCtx  context.Context
	cancelLoops context.CancelFunc

	login                     *pendingLogin
	remediationMu             sync.Mutex
	remediationDrafts         map[string]*localRemediationDraft
	remediationToolInspector  localToolInspector
	remediationBackendFactory localBackendFactory
	managedArtifacts          map[string]*managedRemediationReady
}

type document struct {
	uri     string
	path    string // absolute, OS-native
	version int
	text    string
	lines   []string
	ws      *workspace
	rel     string // slash path relative to the git root
}

// Run serves one session until the client exits. It returns nil after an
// orderly shutdown/exit sequence.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	s := &Server{
		cfg:        cfg,
		workspaces: map[string]*workspace{},
		rootOfDir:  map[string]string{},
		docs:       map[string]*document{},
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.conn = newConn(cfg.In, cfg.Out, func(reqCtx context.Context, method string, params json.RawMessage) (any, error) {
		return s.handle(reqCtx, ctx, cancel, method, params)
	})
	err := s.conn.run(ctx)
	s.mu.Lock()
	clean := s.shutdown
	if s.cancelLoops != nil {
		s.cancelLoops()
	}
	s.mu.Unlock()
	for _, ws := range s.allWorkspaces() {
		if ws.fouine != nil {
			ws.fouine.stop()
		}
	}
	if errors.Is(err, context.Canceled) && clean {
		return nil
	}
	if err == nil && !clean {
		return errors.New("client closed the connection without shutdown")
	}
	return err
}

func (s *Server) handle(ctx, sessionCtx context.Context, stop context.CancelFunc, method string, params json.RawMessage) (any, error) {
	s.mu.Lock()
	ready, down := s.initialized, s.shutdown
	s.mu.Unlock()
	if !ready && method != "initialize" && method != "exit" {
		return nil, &rpcError{Code: codeServerNotInitialized, Message: "server not initialized"}
	}
	if down && method != "exit" {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "server is shutting down"}
	}

	switch method {
	case "initialize":
		return s.initialize(params)
	case "initialized":
		s.startLoops(sessionCtx)
		return nil, nil
	case "shutdown":
		s.mu.Lock()
		s.shutdown = true
		s.mu.Unlock()
		return nil, nil
	case "exit":
		stop()
		return nil, nil
	case "textDocument/didOpen":
		var p didOpenParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		s.didOpen(sessionCtx, p)
		return nil, nil
	case "textDocument/didChange":
		var p didChangeParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		s.didChange(p)
		return nil, nil
	case "textDocument/didClose":
		var p didCloseParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		s.didClose(p)
		return nil, nil
	case "textDocument/didSave":
		var p didCloseParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		s.didSave(p)
		return nil, nil
	case "workspace/didChangeConfiguration", "workspace/didChangeWatchedFiles", "$/setTrace":
		return nil, nil
	case "textDocument/hover":
		var p textDocumentPositionParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.hover(ctx, p), nil
	case "textDocument/inlayHint":
		var p inlayHintParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.inlayHints(ctx, p), nil
	case "textDocument/codeAction":
		var p codeActionParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.codeActions(ctx, p), nil
	case "workspace/executeCommand":
		var p executeCommandParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.executeCommand(ctx, sessionCtx, p)
	case "hibou/status":
		return s.statuses(), nil
	case "hibou/findings":
		var p findingsParams
		_ = decode(params, &p)
		return s.findingsFor(ctx, p), nil
	case "hibou/changes":
		var p changes.ChangesParams
		_ = decode(params, &p)
		return s.changes(ctx, p)
	case "hibou/repositories":
		// The client's own list of repositories (VS Code's git: what Source
		// Control shows), so hibou tracks the same ones.
		var p struct {
			Roots []string `json:"roots"`
		}
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		go s.trackRepositories(sessionCtx, p.Roots)
		return nil, nil
	case "hibou/presets":
		return s.presets(ctx)
	case "hibou/presetSave":
		var p presetSaveParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.presetSave(ctx, p)
	case "hibou/presetDelete":
		var p presetDeleteParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.presetDelete(ctx, p)
	case "hibou/rescanLocal":
		var p struct {
			Root string `json:"root"`
		}
		_ = decode(params, &p)
		return s.rescanLocal(ctx, p.Root)
	case "hibou/cweSets":
		return s.cweSets(ctx)
	case "hibou/cweSearch":
		var p cweSearchParams
		_ = decode(params, &p)
		return s.cweSearch(ctx, p)
	case "hibou/refresh":
		s.refreshAll(sessionCtx, true)
		return s.statuses(), nil
	case "hibou/login/start":
		return s.loginStart(ctx)
	case "hibou/login/wait":
		return s.loginWait(ctx, sessionCtx)
	case "hibou/login/cancel":
		s.loginCancel()
		return nil, nil
	case "hibou/logout":
		return nil, s.logout(ctx, sessionCtx)
	case "hibou/setToken":
		var p struct {
			Token string `json:"token"`
		}
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return nil, s.setToken(ctx, sessionCtx, p.Token, "client")
	case "hibou/suppressionEdit":
		var p suppressionEditParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.suppressionEdit(ctx, p)
	case "hibou/triage":
		var p triageParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.triage(ctx, sessionCtx, p)
	case "hibou/secretCheck":
		var p struct {
			Root string `json:"root"`
		}
		_ = decode(params, &p)
		return s.secretCheck(ctx, p.Root)
	case "hibou/remediationApply":
		var p remediationApplyParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.remediationApply(ctx, p)
	case "hibou/remediationPrepare":
		var p remediationPrepareParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.remediationPrepare(ctx, p)
	case "hibou/remediationGenerate":
		var p remediationGenerateParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.remediationGenerate(ctx, p)
	case "hibou/remediationRevise":
		var p remediationGenerateParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.remediationRevise(ctx, p)
	case "hibou/remediationManagedGenerate":
		var p managedRemediationParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.remediationManagedGenerate(ctx, p)
	case "hibou/remediationManagedPublish":
		var p managedRemediationParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.remediationManagedPublish(ctx, p)
	case "hibou/remediationCancel":
		var p managedRemediationParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.remediationManagedCancel(ctx, p)
	case "hibou/coverage":
		var p struct {
			URI string `json:"uri"`
		}
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.coverage(ctx, p.URI)
	}
	if strings.HasPrefix(method, "$/") {
		return nil, nil
	}
	return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found: " + method}
}

func decode(params json.RawMessage, out any) error {
	if len(params) == 0 {
		return nil
	}
	if err := json.Unmarshal(params, out); err != nil {
		return &rpcError{Code: codeInvalidParams, Message: err.Error()}
	}
	return nil
}

func (s *Server) initialize(params json.RawMessage) (any, error) {
	var p initializeParams
	if err := decode(params, &p); err != nil {
		return nil, err
	}
	var opts Options
	if len(p.InitializationOptions) > 0 && string(p.InitializationOptions) != "null" {
		if err := json.Unmarshal(p.InitializationOptions, &opts); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: "initializationOptions: " + err.Error()}
		}
	}

	var roots []string
	for _, f := range p.WorkspaceFolders {
		if path, ok := uriToPath(f.URI); ok {
			roots = append(roots, path)
		}
	}
	if len(roots) == 0 {
		if path, ok := uriToPath(p.RootURI); ok {
			roots = append(roots, path)
		}
	}

	server, token, source := resolveCredentials(opts.Server)

	s.mu.Lock()
	s.caps = p.Capabilities
	s.opts = opts
	s.server = server
	s.token = token
	s.tokenSource = source
	s.roots = roots
	s.initialized = true
	s.mu.Unlock()

	return map[string]any{
		"capabilities": map[string]any{
			"positionEncoding": "utf-16",
			"textDocumentSync": map[string]any{
				"openClose": true,
				"change":    1, // full
				"save":      true,
			},
			"hoverProvider":     true,
			"inlayHintProvider": true,
			"codeActionProvider": map[string]any{
				"codeActionKinds": []string{"quickfix"},
			},
			"executeCommandProvider": map[string]any{
				"commands": []string{cmdOpenFinding, cmdRefresh},
			},
			"experimental": map[string]any{
				"hibou": map[string]any{
					"protocol": protocolVersion,
					"requests": hibouRequests,
				},
			},
		},
		"serverInfo": map[string]any{"name": agentProduct, "version": s.cfg.Version},
	}, nil
}

// resolveCredentials picks the server and token. The token comes from the
// HIBOU_TOKEN environment variable the IDE sets when spawning the server
// (ADR-042 §3: never a command-line argument), else from the CLI's saved
// login when it is for the same server.
func resolveCredentials(serverOpt string) (server, token, source string) {
	cfg, _ := cliconfig.Load()
	server = normalizeServer(serverOpt)
	if server == "" {
		server = normalizeServer(os.Getenv("HIBOU_SERVER"))
	}
	if server == "" {
		server = normalizeServer(cfg.Server)
	}
	if t := strings.TrimSpace(os.Getenv("HIBOU_TOKEN")); t != "" {
		return server, t, "env"
	}
	if server != "" && normalizeServer(cfg.Server) == server && strings.TrimSpace(cfg.Token) != "" {
		return server, strings.TrimSpace(cfg.Token), "cli-config"
	}
	return server, "", ""
}

// normalizeServer applies ADR-043's URL rules: default to https, drop the
// trailing slash.
func normalizeServer(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	return strings.TrimRight(raw, "/")
}

func (s *Server) api() (*apiClient, error) {
	s.mu.Lock()
	server, token := s.server, s.token
	s.mu.Unlock()
	if server == "" {
		return nil, errUnconfigured
	}
	if err := cliclient.CheckServerURL(server, os.Getenv(cliclient.InsecureHTTPEnv) == "1"); err != nil {
		return nil, err
	}
	return &apiClient{
		server: server,
		token:  token,
		http:   &http.Client{Timeout: 30 * time.Second, CheckRedirect: cliclient.CheckRedirect},
		agent:  agentProduct + "/" + s.cfg.Version,
	}, nil
}

var errUnconfigured = errors.New("no hibou server configured")

func (s *Server) pollInterval() time.Duration {
	s.mu.Lock()
	secs := s.opts.PollSeconds
	s.mu.Unlock()
	if secs <= 0 {
		return defaultPoll
	}
	if d := time.Duration(secs) * time.Second; d > minPoll {
		return d
	}
	return minPoll
}

func (s *Server) showSuppressed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opts.ShowSuppressed != nil && *s.opts.ShowSuppressed
}

func (s *Server) localAnalysisEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opts.LocalAnalysis == nil {
		return true
	}
	return *s.opts.LocalAnalysis
}

// startLoops discovers the workspace folders' repositories and starts the
// refresh loop: a cheap local HEAD check every few seconds and a server poll
// at the configured interval. /api/v1/ws only accepts browser sessions, so
// polling is the way a token client learns about new snapshots.
func (s *Server) startLoops(ctx context.Context) {
	loopCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.sessionCtx = loopCtx
	s.cancelLoops = cancel
	roots := append([]string(nil), s.roots...)
	includeWorktrees := s.opts.IncludeWorktrees
	s.mu.Unlock()

	go func() {
		for _, root := range roots {
			if ws := s.workspaceFor(loopCtx, root); ws != nil && ws.fouine != nil {
				ws.fouine.start(loopCtx)
			}
			// Nested checkouts (a sample project, a separate repository kept
			// inside the folder) are registered for repo switching, while their
			// Fouine child process starts lazily when a file inside them is opened.
			for _, nested := range nestedRepos(root, includeWorktrees) {
				s.workspaceFor(loopCtx, nested)
			}
		}
		s.refreshAll(loopCtx, true)

		heads := time.NewTicker(headCheck)
		defer heads.Stop()
		lastPoll := time.Now()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-heads.C:
				remote := time.Since(lastPoll) >= s.pollInterval()
				if remote {
					lastPoll = time.Now()
				}
				for _, ws := range s.allWorkspaces() {
					if remote || ws.headMoved(loopCtx) {
						s.refreshWorkspace(loopCtx, ws, remote)
					}
				}
			}
		}
	}()
}

func (s *Server) allWorkspaces() []*workspace {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*workspace, 0, len(s.workspaces))
	for _, ws := range s.workspaces {
		out = append(out, ws)
	}
	return out
}

func (s *Server) refreshAll(ctx context.Context, remote bool) {
	for _, ws := range s.allWorkspaces() {
		s.refreshWorkspace(ctx, ws, remote)
	}
}

// workspaceFor returns the workspace of the git work tree containing path,
// creating it on first use. It returns nil outside a git repository.
func (s *Server) workspaceFor(ctx context.Context, path string) *workspace {
	dir := path
	if info, err := os.Stat(path); err == nil && !info.IsDir() {
		dir = filepath.Dir(path)
	}
	s.mu.Lock()
	root, known := s.rootOfDir[dir]
	s.mu.Unlock()
	if !known {
		found, err := findRepoRoot(ctx, dir)
		if err != nil {
			found = ""
		} else {
			found = filepath.Clean(filepath.FromSlash(found))
		}
		root = found
		s.mu.Lock()
		s.rootOfDir[dir] = root
		s.mu.Unlock()
	}
	if root == "" {
		return nil
	}
	s.mu.Lock()
	if ws := s.workspaces[root]; ws != nil {
		s.mu.Unlock()
		return ws
	}
	ws := newWorkspace(s, root)
	for _, r := range s.roots {
		cleanR := filepath.Clean(r)
		if cleanR == root {
			ws.isPrimary = true
			break
		}
		if rel, err := filepath.Rel(cleanR, root); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			ws.relPath = filepath.ToSlash(rel)
		}
	}
	ws.isWorktree = isEphemeralWorktreePath(root)
	ws.fouine = newFouineBridge(s, ws)
	sessionCtx := s.sessionCtx
	localEnabled := s.opts.LocalAnalysis == nil || *s.opts.LocalAnalysis
	s.workspaces[root] = ws
	s.mu.Unlock()

	if !ws.isWorktree && ws.git.isLinkedWorktree(ctx) {
		ws.mu.Lock()
		ws.isWorktree = true
		ws.mu.Unlock()
	}
	if sessionCtx != nil {
		go ws.watchPushes(sessionCtx)
	}
	if sessionCtx != nil && localEnabled && ws.isPrimary {
		ws.fouine.start(sessionCtx)
	}
	return ws
}

func (s *Server) didOpen(ctx context.Context, p didOpenParams) {
	path, ok := uriToPath(p.TextDocument.URI)
	if !ok {
		return
	}
	doc := &document{uri: p.TextDocument.URI, path: path, version: p.TextDocument.Version}
	doc.setText(p.TextDocument.Text)
	s.mu.Lock()
	s.docs[doc.uri] = doc
	s.mu.Unlock()

	// Workspace discovery runs git; keep it off the notification path so the
	// next document sync is not delayed.
	go func() {
		ws := s.workspaceFor(ctx, path)
		if ws == nil {
			return
		}
		rel, err := filepath.Rel(ws.root, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return
		}
		s.mu.Lock()
		doc.ws, doc.rel = ws, filepath.ToSlash(rel)
		fouine := ws.fouine
		sessionCtx := s.sessionCtx
		localEnabled := s.opts.LocalAnalysis == nil || *s.opts.LocalAnalysis
		s.mu.Unlock()
		if fouine != nil {
			if sessionCtx != nil && localEnabled {
				fouine.start(sessionCtx)
			}
			fouine.didOpen(doc.uri, doc.version, doc.text)
		}
		if ws.isNew() {
			s.refreshWorkspace(ctx, ws, true)
			return
		}
		s.publish(ctx, doc)
	}()
}

func (s *Server) didChange(p didChangeParams) {
	if len(p.ContentChanges) == 0 {
		return
	}
	var fouine *fouineBridge
	var docURI, docText string
	var docVer int
	s.mu.Lock()
	doc := s.docs[p.TextDocument.URI]
	if doc != nil {
		doc.version = p.TextDocument.Version
		doc.setText(p.ContentChanges[len(p.ContentChanges)-1].Text)
		if doc.ws != nil {
			fouine = doc.ws.fouine
		}
		docURI, docVer, docText = doc.uri, doc.version, doc.text
	}
	s.mu.Unlock()
	if fouine != nil {
		fouine.didChange(docURI, docVer, docText)
	}
	if doc != nil {
		s.schedulePublish(doc)
	}
}

func (s *Server) didSave(p didCloseParams) {
	var fouine *fouineBridge
	s.mu.Lock()
	if doc := s.docs[p.TextDocument.URI]; doc != nil && doc.ws != nil {
		fouine = doc.ws.fouine
	}
	s.mu.Unlock()
	if fouine != nil {
		fouine.didSave(p.TextDocument.URI)
	}
}

func (s *Server) didClose(p didCloseParams) {
	s.mu.Lock()
	doc := s.docs[p.TextDocument.URI]
	delete(s.docs, p.TextDocument.URI)
	var ws *workspace
	var rel string
	var fouine *fouineBridge
	if doc != nil {
		ws, rel = doc.ws, doc.rel
		if ws != nil {
			fouine = ws.fouine
		}
	}
	s.mu.Unlock()
	if fouine != nil {
		fouine.didClose(p.TextDocument.URI)
	}
	// A closed file keeps its findings in the problems panel, now from the
	// saved file on disk.
	if ws != nil && ws.hasFindings(rel) && s.publishDiskFile(context.Background(), ws, rel, p.TextDocument.URI) {
		ws.mu.Lock()
		if ws.diskURIs == nil {
			ws.diskURIs = map[string]bool{}
		}
		ws.diskURIs[p.TextDocument.URI] = true
		ws.mu.Unlock()
		return
	}
	_ = s.conn.notify("textDocument/publishDiagnostics", publishDiagnosticsParams{URI: p.TextDocument.URI, Diagnostics: []diagnostic{}})
}

func (d *document) setText(text string) {
	d.text = text
	d.lines = splitLines(text)
}

// debounce for republishing diagnostics while the user types.
var (
	publishTimersMu sync.Mutex
	publishTimers   = map[string]*time.Timer{}
)

const publishDebounce = 300 * time.Millisecond

func (s *Server) schedulePublish(doc *document) {
	publishTimersMu.Lock()
	defer publishTimersMu.Unlock()
	if t := publishTimers[doc.uri]; t != nil {
		t.Stop()
	}
	publishTimers[doc.uri] = time.AfterFunc(publishDebounce, func() {
		publishTimersMu.Lock()
		delete(publishTimers, doc.uri)
		publishTimersMu.Unlock()
		s.publish(context.Background(), doc)
	})
}

func (s *Server) docsOf(ws *workspace) []*document {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*document
	for _, d := range s.docs {
		if d.ws == ws {
			out = append(out, d)
		}
	}
	return out
}

func (s *Server) doc(uri string) *document {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.docs[uri]
}

// snapshotDoc copies the fields a reader needs, so it can work without
// holding the server lock while the user keeps typing.
func (s *Server) snapshotDoc(d *document) document {
	s.mu.Lock()
	defer s.mu.Unlock()
	return document{uri: d.uri, path: d.path, version: d.version, text: d.text, lines: d.lines, ws: d.ws, rel: d.rel}
}

var windowsDrivePath = regexp.MustCompile(`^/[A-Za-z]:`)

// uriToPath converts a file:// URI to an OS path.
func uriToPath(uri string) (string, bool) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "file" {
		return "", false
	}
	p := u.Path
	if windowsDrivePath.MatchString(p) {
		p = p[1:]
	}
	if p == "" {
		return "", false
	}
	return filepath.Clean(filepath.FromSlash(p)), true
}

// pathToURI is the inverse of uriToPath.
func pathToURI(path string) string {
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}

func (s *Server) showMessage(kind int, msg string) {
	_ = s.conn.notify("window/showMessage", showMessageParams{Type: kind, Message: msg})
}
