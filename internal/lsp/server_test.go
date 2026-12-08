package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/devicelogin"
)

// testClient drives a Server over in-memory pipes.
type testClient struct {
	t      *testing.T
	w      io.Writer
	nextID atomic.Int64

	mu        sync.Mutex
	responses map[int64]chan message
	notes     chan message
}

func startServer(t *testing.T) (*testClient, func()) {
	t.Helper()
	clientToServerR, clientToServerW := io.Pipe()
	serverToClientR, serverToClientW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{In: clientToServerR, Out: serverToClientW, Log: io.Discard, Version: "test"})
		_ = serverToClientW.Close()
	}()

	c := &testClient{t: t, w: clientToServerW, responses: map[int64]chan message{}, notes: make(chan message, 64)}
	go c.readLoop(serverToClientR)
	return c, func() {
		cancel()
		_ = clientToServerW.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	}
}

func (c *testClient) readLoop(r io.Reader) {
	conn := newConn(r, io.Discard, nil)
	for {
		msg, err := conn.read()
		if err != nil {
			return
		}
		switch {
		case msg.Method != "" && msg.ID != nil:
			// Server-to-client request (window/showDocument): acknowledge.
			c.send(map[string]any{"jsonrpc": "2.0", "id": *msg.ID, "result": map[string]any{"success": true}})
		case msg.Method != "":
			c.notes <- *msg
		default:
			var id int64
			_ = json.Unmarshal(*msg.ID, &id)
			c.mu.Lock()
			ch := c.responses[id]
			c.mu.Unlock()
			if ch != nil {
				ch <- *msg
			}
		}
	}
}

func (c *testClient) send(v any) {
	data, err := json.Marshal(v)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := fmt.Fprintf(c.w, "Content-Length: %d\r\n\r\n%s", len(data), data); err != nil {
		c.t.Fatal(err)
	}
}

func (c *testClient) call(method string, params any, out any) error {
	c.t.Helper()
	id := c.nextID.Add(1)
	ch := make(chan message, 1)
	c.mu.Lock()
	c.responses[id] = ch
	c.mu.Unlock()
	c.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	select {
	case msg := <-ch:
		if msg.Error != nil {
			return msg.Error
		}
		if out != nil {
			return json.Unmarshal(msg.Result, out)
		}
		return nil
	case <-time.After(10 * time.Second):
		c.t.Fatalf("%s: no response", method)
		return nil
	}
}

func (c *testClient) notify(method string, params any) {
	c.send(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

// waitDiagnostics returns the first non-empty diagnostics published for the
// open document uri (publishes for open documents carry a version).
func (c *testClient) waitDiagnostics(uri string) []diagnostic {
	return c.waitDiagnosticsFor(uri, true)
}

// waitDiagnosticsFor waits for diagnostics of the open buffer (open=true) or
// of the closed file read from disk (open=false, no version).
func (c *testClient) waitDiagnosticsFor(uri string, open bool) []diagnostic {
	c.t.Helper()
	deadline := time.After(15 * time.Second)
	for {
		select {
		case msg := <-c.notes:
			if msg.Method != "textDocument/publishDiagnostics" {
				continue
			}
			var p publishDiagnosticsParams
			_ = json.Unmarshal(msg.Params, &p)
			if p.URI == uri && len(p.Diagnostics) > 0 && (p.Version != nil) == open {
				return p.Diagnostics
			}
		case <-deadline:
			c.t.Fatal("no diagnostics published")
			return nil
		}
	}
}

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

const scannedSource = `package main

func main() {
	password := "hunter2"
	_ = password
}
`

// fakeMarkedFalsePositive makes fakeHibou report the finding as a false
// positive, as if marked in the web UI after the scan (no new snapshot).
var fakeMarkedFalsePositive atomic.Bool

// fakeHibou serves the endpoints the language server reads.
func fakeHibou(t *testing.T, commit string, acceptances *atomic.Int32) *httptest.Server {
	t.Helper()
	finding := map[string]any{
		"id": "11111111-1111-1111-1111-111111111111", "type": "sast", "title": "Hardcoded credentials",
		"description": "Potential hardcoded credentials", "severity": "high", "status": "detected",
		"primary_identifier_kind": "rule", "primary_identifier_value": "G101", "scanner_name": "gosec",
		"file_path": "main.go", "start_line": 4, "end_line": 4, "fingerprint": "fp-1",
		"cwes": []map[string]any{{"id": 798, "name": "Use of Hard-coded Credentials"}},
	}
	list := func(w http.ResponseWriter, items any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": items, "pagination": map[string]int{"page": 1, "per_page": 100, "total": 1}})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/users/me", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hb_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"display_name": "Dev"}})
	})
	mux.HandleFunc("GET /api/v1/orgs", func(w http.ResponseWriter, r *http.Request) {
		list(w, []map[string]any{{"slug": "other", "provider": "github"}, {"slug": "acme", "provider": "github"}})
	})
	mux.HandleFunc("GET /api/v1/orgs/github/acme/repos/app", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"slug": "app", "default_branch": "main"}})
	})
	mux.HandleFunc("GET /api/v1/orgs/github/acme/repos/app/snapshots", func(w http.ResponseWriter, r *http.Request) {
		if ref := r.URL.Query().Get("ref"); ref != "main" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		list(w, []map[string]any{{"id": "snap-1", "commit_sha": commit, "status": "complete", "created_at": time.Now().Format(time.RFC3339)}})
	})
	mux.HandleFunc("GET /api/v1/orgs/github/acme/repos/app/refs/enhanced", func(w http.ResponseWriter, r *http.Request) {
		list(w, []map[string]any{{"name": "refs/pull/7", "ref_type": "pull_request", "pr_number": "7", "pr_state": "open", "pr_source_branch": "main"}})
	})
	mux.HandleFunc("GET /api/v1/orgs/github/acme/repos/app/pulls/7/gate", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"pr_number": 7, "state": "failure", "passed": false, "reasons": []string{"1 new high finding"}}})
	})
	mux.HandleFunc("GET /api/v1/orgs/github/acme/repos/app/findings", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "bad syntax" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 400, "message": "invalid filter query"}})
			return
		}
		if q := r.URL.Query().Get("q"); q != "" && q != "severity:high" {
			list(w, []map[string]any{})
			return
		}
		if r.URL.Query().Get("snapshot") != "snap-1" {
			t.Errorf("findings asked for snapshot %q", r.URL.Query().Get("snapshot"))
		}
		if fakeMarkedFalsePositive.Load() {
			marked := map[string]any{}
			for k, v := range finding {
				marked[k] = v
			}
			marked["acceptance"] = map[string]any{"reason_kind": "false_positive", "reason": "test data", "created_at": time.Now().Format(time.RFC3339)}
			list(w, []map[string]any{marked})
			return
		}
		list(w, []map[string]any{finding})
	})
	mux.HandleFunc("PUT /api/v1/orgs/github/acme/repos/app/vulnerabilities/11111111-1111-1111-1111-111111111111/acceptance", func(w http.ResponseWriter, r *http.Request) {
		var body acceptanceRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Status != "accepted" || body.ReasonKind != "false_positive" || body.Reason != "test data" {
			t.Errorf("unexpected acceptance body %+v", body)
		}
		acceptances.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 403, "message": "token lacks triage:write"}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestServerEndToEnd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("HIBOU_SERVER", "")
	t.Setenv("HIBOU_TOKEN", "hb_test")

	repo := t.TempDir()
	gitCmd(t, repo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte(scannedSource), 0o600); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, repo, "add", "main.go")
	gitCmd(t, repo, "commit", "-q", "-m", "init")
	gitCmd(t, repo, "remote", "add", "origin", "git@github.com:acme/app.git")
	commit := gitCmd(t, repo, "rev-parse", "HEAD")

	var acceptances atomic.Int32
	api := fakeHibou(t, commit, &acceptances)

	c, stop := startServer(t)
	defer stop()

	var initResult map[string]any
	if err := c.call("initialize", map[string]any{
		"processId":             nil,
		"workspaceFolders":      []map[string]string{{"uri": pathToURI(repo), "name": "app"}},
		"capabilities":          map[string]any{},
		"initializationOptions": map[string]any{"server": api.URL, "clientId": "hibou-vscode"},
	}, &initResult); err != nil {
		t.Fatal(err)
	}
	c.notify("initialized", map[string]any{})

	// Before the file is opened, its findings are published from disk so the
	// editor's problems panel lists them.
	uri := pathToURI(filepath.Join(repo, "main.go"))
	if disk := c.waitDiagnosticsFor(uri, false); len(disk) != 1 || disk[0].Range.Start.Line != 3 {
		t.Fatalf("closed file diagnostics = %+v, want one on line 3", disk)
	}
	caps, _ := initResult["capabilities"].(map[string]any)
	exp, _ := caps["experimental"].(map[string]any)
	hib, _ := exp["hibou"].(map[string]any)
	if hib["protocol"] != float64(protocolVersion) || len(hib["requests"].([]any)) != len(hibouRequests) {
		t.Fatalf("initialize must advertise the hibou protocol, got %v", exp)
	}

	// The buffer gained two lines above the finding since the scan.
	edited := strings.Replace(scannedSource, "func main() {\n", "// added\n// added\nfunc main() {\n", 1)
	c.notify("textDocument/didOpen", map[string]any{"textDocument": map[string]any{"uri": uri, "languageId": "go", "version": 1, "text": edited}})

	diags := c.waitDiagnostics(uri)
	if len(diags) != 1 {
		t.Fatalf("got %d diagnostics, want 1: %+v", len(diags), diags)
	}
	d := diags[0]
	if d.Range.Start.Line != 5 || d.Severity != severityError || d.Code != "G101" || !strings.Contains(d.Message, "CWE-798") {
		t.Fatalf("unexpected diagnostic %+v", d)
	}
	if strings.Contains(d.Message, "code changed") {
		t.Fatalf("an unchanged line was reported as edited: %q", d.Message)
	}
	if d.CodeDescription == nil || !strings.Contains(d.CodeDescription.Href, "/orgs/github/acme/repos/app/vulnerabilities?finding=fp-1") {
		t.Fatalf("missing deep link: %+v", d.CodeDescription)
	}

	var h hover
	if err := c.call("textDocument/hover", map[string]any{"textDocument": map[string]string{"uri": uri}, "position": map[string]int{"line": 5, "character": 3}}, &h); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.Contents.Value, "G101") || !strings.Contains(h.Contents.Value, "Open in hibou") {
		t.Fatalf("hover = %q", h.Contents.Value)
	}

	var actions []codeAction
	if err := c.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]string{"uri": uri}, "range": d.Range,
		"context": map[string]any{"diagnostics": []diagnostic{d}},
	}, &actions); err != nil {
		t.Fatal(err)
	}
	var suppress *codeAction
	for i := range actions {
		if strings.Contains(actions[i].Title, "gosec directive") {
			suppress = &actions[i]
		}
	}
	// No snippetEditSupport advertised: the client must ask for the reason.
	if suppress == nil || suppress.Command == nil || suppress.Command.Command != clientCmdSuppress {
		t.Fatalf("no client-side suppress action in %+v", actions)
	}

	var edit workspaceEdit
	if err := c.call("hibou/suppressionEdit", map[string]any{"uri": uri, "fingerprint": "fp-1", "line": 5, "reason": "test fixture,\nnot a real secret"}, &edit); err != nil {
		t.Fatal(err)
	}
	edits := edit.Changes[uri]
	if len(edits) != 1 || edits[0].NewText != " // #nosec G101 -- test fixture, not a real secret" || edits[0].Range.Start.Line != 5 {
		t.Fatalf("unexpected edit %+v", edits)
	}

	// Once the directive is in the buffer, the finding reads as suppressed
	// (greyed) without waiting for the next scan.
	lines := strings.Split(edited, "\n")
	lines[5] += edits[0].NewText
	c.notify("textDocument/didChange", map[string]any{
		"textDocument":   map[string]any{"uri": uri, "version": 2},
		"contentChanges": []map[string]any{{"text": strings.Join(lines, "\n")}},
	})
	deadline := time.After(10 * time.Second)
	for suppressed := false; !suppressed; {
		select {
		case msg := <-c.notes:
			var p publishDiagnosticsParams
			_ = json.Unmarshal(msg.Params, &p)
			if p.URI == uri && p.Version != nil && *p.Version == 2 && len(p.Diagnostics) == 1 {
				d := p.Diagnostics[0]
				if d.Severity != severityHint || !strings.HasPrefix(d.Message, "Suppressed in source") {
					t.Fatalf("after the directive: %+v", d)
				}
				suppressed = true
			}
		case <-deadline:
			t.Fatal("no diagnostics for the suppressed buffer")
		}
	}

	var statuses []status
	if err := c.call("hibou/status", nil, &statuses); err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 1 || statuses[0].State != stateReady || statuses[0].Counts["high"] != 1 || statuses[0].Gate == nil || statuses[0].Gate.PR != "7" || statuses[0].Snapshot == nil || !statuses[0].Snapshot.AtHead {
		t.Fatalf("unexpected status %+v", statuses)
	}

	var panel findingsResult
	if err := c.call("hibou/findings", map[string]any{}, &panel); err != nil {
		t.Fatal(err)
	}
	if len(panel.Findings) != 1 || panel.Findings[0].Range.Start.Line != 5 || panel.Findings[0].URI != uri {
		t.Fatalf("panel must map onto the open buffer: %+v", panel)
	}
	if err := c.call("hibou/findings", map[string]any{"query": "severity:high"}, &panel); err != nil || len(panel.Findings) != 1 || panel.Error != "" {
		t.Fatalf("filtered panel = %+v, %v", panel, err)
	}
	if err := c.call("hibou/findings", map[string]any{"query": "severity:low"}, &panel); err != nil || len(panel.Findings) != 0 {
		t.Fatalf("the query must reach the server: %+v, %v", panel, err)
	}
	if err := c.call("hibou/findings", map[string]any{"query": "bad syntax"}, &panel); err != nil || !strings.Contains(panel.Error, "invalid filter") {
		t.Fatalf("an invalid query must come back as an error message: %+v, %v", panel, err)
	}

	var tr triageResult
	if err := c.call("hibou/triage", map[string]any{"uri": uri, "fingerprint": "fp-1", "action": "false_positive", "reason": "test data"}, &tr); err != nil {
		t.Fatal(err)
	}
	if tr.OK || !strings.Contains(tr.WebURL, "finding=fp-1") || acceptances.Load() != 1 {
		t.Fatalf("a 403 must point to the browser: %+v", tr)
	}

	// After the refusal, the editor stops offering changes that will fail.
	// Drop the directive first, so the finding is triageable again.
	c.notify("textDocument/didChange", map[string]any{
		"textDocument":   map[string]any{"uri": uri, "version": 3},
		"contentChanges": []map[string]any{{"text": edited}},
	})
	if diags := c.waitDiagnostics(uri); len(diags) != 1 || diags[0].Severity != severityError {
		t.Fatalf("after removing the directive: %+v", diags)
	}
	actions = nil
	if err := c.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]string{"uri": uri}, "range": d.Range,
		"context": map[string]any{"diagnostics": []diagnostic{d}},
	}, &actions); err != nil {
		t.Fatal(err)
	}
	for _, a := range actions {
		if a.Command != nil && a.Command.Command == clientCmdTriage {
			t.Fatalf("triage action %q still offered after a 403", a.Title)
		}
	}
	if !slices.ContainsFunc(actions, func(a codeAction) bool { return strings.HasPrefix(a.Title, "hibou: triage in the browser") }) {
		t.Fatalf("no browser triage action in %+v", actions)
	}

	if err := c.call("shutdown", nil, nil); err != nil {
		t.Fatal(err)
	}
	c.notify("exit", nil)
}

func TestLoginAsksForTriageAndFallsBackOnOlderServers(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("HIBOU_SERVER", "")
	t.Setenv("HIBOU_TOKEN", "")

	var scopes []string
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/device/code", func(w http.ResponseWriter, r *http.Request) {
		var body devicelogin.CodeRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		scopes = append(scopes, body.Scope)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if body.Scope != "read-only" { // a server older than the triage preset
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(devicelogin.ErrorResponse{Error: devicelogin.ErrCodeInvalidScope, ErrorDescription: "scope must be cli or read-only"})
			return
		}
		_ = json.NewEncoder(w).Encode(devicelogin.Authorization{DeviceCode: "dc", UserCode: "BCDF-GHJK", VerificationURI: "http://x/device", ExpiresIn: 600, Interval: 5})
	})
	api := httptest.NewServer(mux)
	t.Cleanup(api.Close)

	c, stop := startServer(t)
	defer stop()
	if err := c.call("initialize", map[string]any{
		"processId": nil, "capabilities": map[string]any{},
		"initializationOptions": map[string]any{"server": api.URL, "clientId": "hibou-intellij"},
	}, nil); err != nil {
		t.Fatal(err)
	}
	c.notify("initialized", map[string]any{})

	var start loginStartResult
	if err := c.call("hibou/login/start", nil, &start); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if start.UserCode != "BCDF-GHJK" || strings.Join(scopes, ",") != "triage,read-only" {
		t.Fatalf("login start = %+v after scopes %v, want triage then read-only", start, scopes)
	}
}

func TestTriageActionsFollowTheServerVerdict(t *testing.T) {
	open := apiFinding{Fingerprint: "fp", Status: "detected"}
	triage := func(actions []codeAction) (n int) {
		for _, a := range actions {
			if a.Command != nil && a.Command.Command == clientCmdTriage {
				n++
			}
		}
		return n
	}
	if got := triageActions(nil, "file:///x", open, false, true); triage(got) != 2 {
		t.Fatalf("allowed: %+v, want accept and false positive", got)
	}
	got := triageActions(nil, "file:///x", open, false, false)
	if len(got) != 1 || triage(got) != 0 || got[0].Command.Command != cmdOpenFinding {
		t.Fatalf("refused: %+v, want one browser action", got)
	}
	// Nothing to triage: no browser action either.
	if got := triageActions(nil, "file:///x", open, true, false); len(got) != 0 {
		t.Fatalf("suppressed in source: %+v, want none", got)
	}
}

func TestServerMarksEditedFindingLines(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("HIBOU_TOKEN", "hb_test")

	repo := t.TempDir()
	gitCmd(t, repo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte(scannedSource), 0o600); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, repo, "add", "main.go")
	gitCmd(t, repo, "commit", "-q", "-m", "init")
	gitCmd(t, repo, "remote", "add", "origin", "https://github.com/acme/app")
	commit := gitCmd(t, repo, "rev-parse", "HEAD")
	// A later local commit: the scan is of an ancestor of HEAD.
	gitCmd(t, repo, "commit", "-q", "--allow-empty", "-m", "local")

	var acceptances atomic.Int32
	api := fakeHibou(t, commit, &acceptances)
	c, stop := startServer(t)
	defer stop()
	if err := c.call("initialize", map[string]any{
		"rootUri": pathToURI(repo), "capabilities": map[string]any{"workspace": map[string]any{"workspaceEdit": map[string]any{"documentChanges": true, "snippetEditSupport": true}}},
		"initializationOptions": map[string]any{"server": api.URL},
	}, nil); err != nil {
		t.Fatal(err)
	}
	c.notify("initialized", map[string]any{})

	fixed := strings.Replace(scannedSource, `password := "hunter2"`, `password := os.Getenv("PASSWORD")`, 1)
	uri := pathToURI(filepath.Join(repo, "main.go"))
	c.notify("textDocument/didOpen", map[string]any{"textDocument": map[string]any{"uri": uri, "languageId": "go", "version": 1, "text": fixed}})
	diags := c.waitDiagnostics(uri)
	if len(diags) != 1 || diags[0].Range.Start.Line != 3 || !strings.Contains(diags[0].Message, "may already be fixed") {
		t.Fatalf("edited line must stay visible and be flagged: %+v", diags)
	}

	var statuses []status
	if err := c.call("hibou/status", nil, &statuses); err != nil {
		t.Fatal(err)
	}
	if statuses[0].Snapshot == nil || statuses[0].Snapshot.AtHead {
		t.Fatalf("snapshot of an ancestor must not be reported at HEAD: %+v", statuses[0].Snapshot)
	}

	// With snippet support the suppression is a one-step snippet edit.
	var actions []codeAction
	if err := c.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]string{"uri": uri}, "range": diags[0].Range,
		"context": map[string]any{"diagnostics": diags},
	}, &actions); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range actions {
		if a.Edit != nil && len(a.Edit.DocumentChanges) == 1 {
			snippet := a.Edit.DocumentChanges[0].Edits[0].Snippet.Value
			if snippet != " // #nosec G101 -- ${1:why this is safe}" {
				t.Fatalf("snippet = %q", snippet)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("no snippet suppression in %+v", actions)
	}
	_ = c.call("shutdown", nil, nil)
	c.notify("exit", nil)
}

func TestJSONRPCFraming(t *testing.T) {
	t.Parallel()

	in := "Content-Length: 2\r\n\r\n{}" + "Content-Type: x\r\n\r\n"
	c := newConn(bufio.NewReader(strings.NewReader(in)), io.Discard, nil)
	if _, err := c.read(); err != nil {
		t.Fatalf("first message: %v", err)
	}
	if _, err := c.read(); err == nil || !strings.Contains(err.Error(), "Content-Length") {
		t.Fatalf("missing Content-Length must fail, got %v", err)
	}
	big := fmt.Sprintf("Content-Length: %d\r\n\r\n", maxMessageBytes+1)
	c = newConn(strings.NewReader(big), io.Discard, nil)
	if _, err := c.read(); err == nil {
		t.Fatal("oversized message accepted")
	}
}

func TestSecretCheckSendsOnlyTheStagedDiffWhenEnabled(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("HIBOU_TOKEN", "hb_test")

	repo := t.TempDir()
	gitCmd(t, repo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "app.env"), []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, repo, "add", "app.env")
	gitCmd(t, repo, "commit", "-q", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, "app.env"), []byte("A=1\nAWS_SECRET=staged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, repo, "add", "app.env")
	// An unstaged edit must not be sent.
	if err := os.WriteFile(filepath.Join(repo, "app.env"), []byte("A=1\nAWS_SECRET=staged\nUNSTAGED=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var bodies []string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/secret-scan/check", func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") != "text/x-diff" {
			t.Errorf("content type %q", r.Header.Get("Content-Type"))
		}
		bodies = append(bodies, string(data))
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"block":    true,
			"findings": []map[string]any{{"tool": "gitleaks", "rule_id": "aws", "severity": "high", "file_path": "app.env", "line": 2, "secret_type": "aws", "verified": false}},
		}})
	})
	api := httptest.NewServer(mux)
	defer api.Close()

	run := func(enabled bool) (*secretCheckResult, error) {
		c, stop := startServer(t)
		defer stop()
		if err := c.call("initialize", map[string]any{
			"rootUri": pathToURI(repo), "capabilities": map[string]any{},
			"initializationOptions": map[string]any{"server": api.URL, "secretCheck": enabled},
		}, nil); err != nil {
			t.Fatal(err)
		}
		c.notify("initialized", map[string]any{})
		// Workspace discovery runs in the background after initialized.
		deadline := time.Now().Add(10 * time.Second)
		var res secretCheckResult
		for {
			err := c.call("hibou/secretCheck", map[string]any{}, &res)
			if err != nil || res.Message != "Nothing staged to check." || time.Now().After(deadline) {
				_ = c.call("shutdown", nil, nil)
				c.notify("exit", nil)
				return &res, err
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	if _, err := run(false); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("secret check must be off by default, got %v", err)
	}
	if len(bodies) != 0 {
		t.Fatal("a disabled check sent the diff")
	}

	res, err := run(true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Block || len(res.Findings) != 1 || res.Findings[0].Line != 1 || !strings.HasSuffix(res.Findings[0].URI, "/app.env") {
		t.Fatalf("unexpected result %+v", res)
	}
	if len(bodies) != 1 || !strings.Contains(bodies[0], "+AWS_SECRET=staged") || strings.Contains(bodies[0], "UNSTAGED") {
		t.Fatalf("sent %q", bodies)
	}
}

// A carried (unconfirmed) finding's lines refer to the commit where it was
// last seen, not to the snapshot's commit: mapping it from the snapshot put it
// on stale lines once the file had grown.
func TestPlaceMapsCarriedFindingsFromLastSeenCommit(t *testing.T) {
	repo := t.TempDir()
	gitCmd(t, repo, "init", "-q", "-b", "main")
	write := func(content string) {
		if err := os.WriteFile(filepath.Join(repo, "a.go"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package a\nvar secret = 1\n")
	gitCmd(t, repo, "add", "a.go")
	gitCmd(t, repo, "commit", "-q", "-m", "old")
	old := gitCmd(t, repo, "rev-parse", "HEAD")
	write("package a\n// one\n// two\n// three\nvar secret = 1\n")
	gitCmd(t, repo, "commit", "-q", "-am", "grow")
	head := gitCmd(t, repo, "rev-parse", "HEAD")

	s := &Server{docs: map[string]*document{}, workspaces: map[string]*workspace{}, rootOfDir: map[string]string{}}
	ws := newWorkspace(s, repo)
	ws.state = stateReady
	ws.snapshot = &pickedSnapshot{ID: "s", Commit: head}
	ws.findings = []apiFinding{
		{Fingerprint: "new", Status: "detected", Presence: "reported", StartLine: 5, EndLine: 5, FilePath: "a.go"},
		{Fingerprint: "old", Status: "detected", Presence: "unconfirmed", LastSeenCommit: old, StartLine: 2, EndLine: 2, FilePath: "a.go"},
	}
	ws.byPath = map[string][]int{"a.go": {0, 1}}

	d := document{uri: "file:///a.go", ws: ws, rel: "a.go"}
	d.setText("package a\n// one\n// two\n// three\nvar secret = 1\n")
	for _, p := range s.place(context.Background(), d) {
		if p.start != 4 {
			t.Errorf("%s placed on line %d, want 4", p.f.Fingerprint, p.start)
		}
	}
}

// A secret's lines refer to the commit the history scan found it in. One
// replaced since is history-only (nothing to underline, still to rotate); one
// still present is placed on its current line.
func TestPlaceSecretsFromTheirCommit(t *testing.T) {
	repo := t.TempDir()
	gitCmd(t, repo, "init", "-q", "-b", "main")
	write := func(content string) {
		if err := os.WriteFile(filepath.Join(repo, "a.go"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package a\nvar gone = \"0123456789abcdef\"\nvar kept = \"fedcba9876543210\"\n}\n")
	gitCmd(t, repo, "add", "a.go")
	gitCmd(t, repo, "commit", "-q", "-m", "secrets")
	found := gitCmd(t, repo, "rev-parse", "HEAD")
	current := "package a\n// moved\nvar gone = defaultSecret\nvar kept = \"fedcba9876543210\"\n}\n"
	write(current)
	gitCmd(t, repo, "commit", "-q", "-am", "replace one")
	head := gitCmd(t, repo, "rev-parse", "HEAD")

	s := &Server{docs: map[string]*document{}, workspaces: map[string]*workspace{}, rootOfDir: map[string]string{}}
	ws := newWorkspace(s, repo)
	ws.state = stateReady
	ws.snapshot = &pickedSnapshot{ID: "s", Commit: head}
	ws.findings = []apiFinding{
		{Fingerprint: "gone", Type: "secret", Status: "detected", Presence: "not_rechecked", LastSeenCommit: head, CommitSHA: found, StartLine: 2, EndLine: 2, FilePath: "a.go"},
		{Fingerprint: "kept", Type: "secret", Status: "detected", Presence: "reported", CommitSHA: found, StartLine: 3, EndLine: 3, FilePath: "a.go"},
	}
	ws.byPath = map[string][]int{"a.go": {0, 1}}
	d := document{uri: "file:///a.go", ws: ws, rel: "a.go"}
	d.setText(current)

	got := map[string]placedFinding{}
	for _, p := range s.place(context.Background(), d) {
		got[p.f.Fingerprint] = p
	}
	if !got["gone"].historyOnly {
		t.Errorf("a replaced secret must be history-only, got %+v", got["gone"])
	}
	if k := got["kept"]; k.historyOnly || k.start != 3 {
		t.Errorf("a secret still present must sit on line 3, got %+v", k)
	}
}

// Triage done in the web UI changes a finding without a new snapshot; a
// refresh must still bring it to the editor.
func TestWebUITriageReachesTheEditorWithoutANewScan(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("HIBOU_TOKEN", "hb_test")
	fakeMarkedFalsePositive.Store(false)
	t.Cleanup(func() { fakeMarkedFalsePositive.Store(false) })

	repo := t.TempDir()
	gitCmd(t, repo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte(scannedSource), 0o600); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, repo, "add", "main.go")
	gitCmd(t, repo, "commit", "-q", "-m", "init")
	gitCmd(t, repo, "remote", "add", "origin", "https://github.com/acme/app")
	var acceptances atomic.Int32
	api := fakeHibou(t, gitCmd(t, repo, "rev-parse", "HEAD"), &acceptances)

	c, stop := startServer(t)
	defer stop()
	if err := c.call("initialize", map[string]any{"rootUri": pathToURI(repo), "capabilities": map[string]any{}, "initializationOptions": map[string]any{"server": api.URL}}, nil); err != nil {
		t.Fatal(err)
	}
	c.notify("initialized", map[string]any{})
	uri := pathToURI(filepath.Join(repo, "main.go"))
	c.notify("textDocument/didOpen", map[string]any{"textDocument": map[string]any{"uri": uri, "languageId": "go", "version": 1, "text": scannedSource}})
	if d := c.waitDiagnostics(uri); d[0].Severity != severityError {
		t.Fatalf("before triage: %+v", d)
	}

	fakeMarkedFalsePositive.Store(true)
	if err := c.call("hibou/refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case msg := <-c.notes:
			var p publishDiagnosticsParams
			_ = json.Unmarshal(msg.Params, &p)
			if p.URI == uri && p.Version != nil && len(p.Diagnostics) == 0 {
				_ = c.call("shutdown", nil, nil)
				c.notify("exit", nil)
				return // accepted findings are hidden by default
			}
		case <-deadline:
			t.Fatal("the false positive marked on the server never reached the editor")
		}
	}
}

func TestWorktreeFilteringAndLinkedWorktreeDetection(t *testing.T) {
	t.Parallel()

	for _, p := range []string{
		"/repo/.claude/worktrees/feat-1",
		"/repo/.worktrees/agent-a",
		"/repo/.kilo/worktrees/k1",
		"/repo/.cursor/worktrees/c1",
	} {
		if !isEphemeralWorktreePath(p) {
			t.Errorf("isEphemeralWorktreePath(%q) = false, want true", p)
		}
	}
	if isEphemeralWorktreePath("/repo/services/payments") {
		t.Error("normal nested dir flagged as ephemeral worktree")
	}

	mainRepo := t.TempDir()
	gitCmd(t, mainRepo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(mainRepo, "a.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, mainRepo, "add", "a.go")
	gitCmd(t, mainRepo, "commit", "-q", "-m", "init")

	if (git{root: mainRepo}).isLinkedWorktree(context.Background()) {
		t.Fatal("primary repo must not be flagged as linked worktree")
	}

	wtDir := filepath.Join(t.TempDir(), "wt-branch")
	gitCmd(t, mainRepo, "worktree", "add", "-q", wtDir, "-b", "feat/wt")
	if !(git{root: wtDir}).isLinkedWorktree(context.Background()) {
		t.Fatal("linked git worktree must be detected via git-dir vs git-common-dir")
	}
}

func TestOfflineLocalFindingsFallbackAndDeduplication(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	s := &Server{
		docs:       map[string]*document{},
		workspaces: map[string]*workspace{},
		rootOfDir:  map[string]string{},
		opts:       Options{Mode: "connected"},
	}
	ws := newWorkspace(s, repo)
	ws.state = stateSignedOut
	ws.setLocalStatus(&localEngineStatus{
		State:     "ready",
		Engine:    "fouine",
		RuleCount: 42,
		Counts:    map[string]int{"high": 2},
	})
	ws.setLocalFindings([]panelFinding{
		{
			Fingerprint: "fp-local-1",
			Root:        repo,
			Title:       "SQL injection via user input",
			Severity:    "high",
			Status:      "detected",
			Type:        "sast",
			Category:    "sast",
			Rule:        "go.sqli.1",
			RuleID:      "go.sqli.1",
			Path:        "app/db.go",
			URI:         pathToURI(filepath.Join(repo, "app/db.go")),
			Range:       lspRange{Start: position{Line: 10}, End: position{Line: 10, Character: 20}},
		},
		{
			Fingerprint: "fp-local-2",
			Root:        repo,
			Title:       "AWS Access Key ID",
			Severity:    "high",
			Status:      "detected",
			Type:        "secret",
			Category:    "secret",
			Rule:        "kingfisher.aws.1",
			RuleID:      "kingfisher.aws.1",
			Path:        ".env",
			URI:         pathToURI(filepath.Join(repo, ".env")),
			Range:       lspRange{Start: position{Line: 2}, End: position{Line: 2, Character: 30}},
		},
	})
	s.workspaces[repo] = ws

	// While signed out, status exposes local counts and findingsFor returns local findings.
	st := ws.status()
	if st.Counts["high"] != 2 || st.Local == nil || st.Local.RuleCount != 42 {
		t.Fatalf("signedOut status should retain local fallback counts: %+v", st)
	}
	offlineRes := s.findingsFor(context.Background(), findingsParams{Root: repo})
	if len(offlineRes.Findings) != 2 {
		t.Fatalf("offline findings = %d, want 2: %+v", len(offlineRes.Findings), offlineRes.Findings)
	}
	if offlineRes.Findings[0].Provenance != "local" {
		t.Errorf("expected local provenance, got %+v", offlineRes.Findings[0])
	}

	// Once ready with matching server finding within +-3 lines, server copy wins and deduplicates.
	ws.mu.Lock()
	ws.state = stateReady
	ws.repo = &repoRef{Provider: "github", Org: "acme", Repo: "app"}
	ws.snapshot = &pickedSnapshot{ID: "snap-1", Commit: "abc123"}
	ws.findings = []apiFinding{
		{
			ID:                     "v1",
			Fingerprint:            "fp-server-1",
			Title:                  "SQL injection (server confirmed)",
			Severity:               "high",
			Status:                 "detected",
			Type:                   "sast",
			ScannerName:            "fouine",
			PrimaryIdentifierKind:  "rule",
			PrimaryIdentifierValue: "go.sqli.1",
			FilePath:               "app/db.go",
			StartLine:              12, // 0-based 11 (within +-3 of local 10)
			EndLine:                12,
		},
	}
	ws.mu.Unlock()

	merged := s.findingsFor(context.Background(), findingsParams{Root: repo})
	if len(merged.Findings) != 2 {
		t.Fatalf("merged findings = %d, want 2 (1 server deduped + 1 unique local): %+v", len(merged.Findings), merged.Findings)
	}
	byRule := map[string]panelFinding{}
	for _, f := range merged.Findings {
		byRule[f.RuleID] = f
	}
	if byRule["go.sqli.1"].Provenance != "server" || byRule["kingfisher.aws.1"].Provenance != "local" {
		t.Fatalf("unexpected provenance after dedup: %+v", byRule)
	}
}

func TestPresetSaveDeleteAndCapabilities(t *testing.T) {
	t.Parallel()

	var deletedID string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users/me/search-presets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"id": "p1", "name": "Crit", "query": "severity:critical"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users/me/search-presets":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"id": "p2", "name": body["name"], "query": body["query"]},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/users/me/search-presets/p2":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"id": "p2", "name": body["name"], "query": body["query"]},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/users/me/search-presets/"):
			deletedID = strings.TrimPrefix(r.URL.Path, "/api/v1/users/me/search-presets/")
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()

	s := &Server{server: api.URL, token: "hb_tok", cfg: Config{Version: "test"}}
	list, err := s.presets(context.Background())
	if err != nil || len(list.Presets) != 1 || list.Presets[0].Scope != "user" || !list.Presets[0].Editable {
		t.Fatalf("presets = %+v, err=%v", list, err)
	}
	created, err := s.presetSave(context.Background(), presetSaveParams{Name: "Secrets", Query: "type:secret"})
	if err != nil {
		t.Fatalf("presetSave create: %v", err)
	}
	if p, _ := created["preset"].(apiSearchPreset); p.ID != "p2" || p.Scope != "user" || !p.Editable {
		t.Fatalf("unexpected created preset: %+v", created)
	}
	if _, err := s.presetSave(context.Background(), presetSaveParams{ID: "p2", Name: "All Secrets", Query: "type:secret"}); err != nil {
		t.Fatalf("presetSave update: %v", err)
	}
	if delRes, err := s.presetDelete(context.Background(), presetDeleteParams{ID: "p2"}); err != nil || deletedID != "p2" || delRes["ok"] != true {
		t.Fatalf("presetDelete = %+v, deletedID=%q, err=%v", delRes, deletedID, err)
	}
	if !slices.Contains(hibouRequests, "hibou/presetSave") || !slices.Contains(hibouRequests, "hibou/presetDelete") || !slices.Contains(hibouRequests, "hibou/rescanLocal") {
		t.Fatalf("hibouRequests missing new ADR-062 capabilities: %v", hibouRequests)
	}
}
