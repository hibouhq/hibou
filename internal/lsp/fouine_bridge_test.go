package lsp

import (
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func newMockFouineBridge(t *testing.T, handler handlerFunc) (*Server, *workspace, string) {
	t.Helper()
	bridgeToChildR, bridgeToChildW := io.Pipe()
	childToBridgeR, childToBridgeW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	childConn := newConn(bridgeToChildR, childToBridgeW, handler)
	bridgeConn := newConn(childToBridgeR, bridgeToChildW, func(context.Context, string, json.RawMessage) (any, error) {
		return nil, nil
	})

	childDone := make(chan struct{})
	bridgeDone := make(chan struct{})
	go func() {
		_ = childConn.run(ctx)
		close(childDone)
	}()
	go func() {
		_ = bridgeConn.run(ctx)
		close(bridgeDone)
	}()

	t.Cleanup(func() {
		cancel()
		_ = bridgeToChildW.Close()
		_ = childToBridgeW.Close()
		_ = bridgeToChildR.Close()
		_ = childToBridgeR.Close()
		<-childDone
		<-bridgeDone
	})

	repo := t.TempDir()
	uri := pathToURI(filepath.Join(repo, "taint_demo_sink.go"))
	s := &Server{
		docs:       map[string]*document{},
		workspaces: map[string]*workspace{},
	}
	ws := &workspace{
		s:     s,
		root:  repo,
		state: stateSignedOut,
	}
	ws.fouine = &fouineBridge{
		s:     s,
		ws:    ws,
		root:  repo,
		conn:  bridgeConn,
		ready: true,
	}
	s.workspaces[repo] = ws
	s.docs[uri] = &document{
		uri:     uri,
		version: 1,
		text:    "package server\n\nfunc sink(script string) {\n\texec.Command(\"sh\", \"-c\", script)\n}\n",
		lines: []string{
			"package server",
			"",
			"func sink(script string) {",
			"\texec.Command(\"sh\", \"-c\", script)",
			"}",
		},
		ws: ws,
	}
	return s, ws, uri
}

func TestFouineBridgeForwardsCodeActions(t *testing.T) {
	t.Parallel()

	var childCalls atomic.Int32
	s, _, uri := newMockFouineBridge(t, func(ctx context.Context, method string, params json.RawMessage) (any, error) {
		if method != "textDocument/codeAction" {
			return nil, nil
		}
		childCalls.Add(1)
		var req codeActionParams
		if err := json.Unmarshal(params, &req); err != nil {
			t.Fatalf("unmarshal forwarded codeActionParams: %v", err)
		}
		// Only source:"fouine" diagnostics should be forwarded to the child engine.
		if len(req.Context.Diagnostics) != 1 || req.Context.Diagnostics[0].Source != "fouine" || req.Context.Diagnostics[0].Code != "H-GO-002" {
			t.Fatalf("unexpected forwarded diagnostics: %+v", req.Context.Diagnostics)
		}
		line := req.Context.Diagnostics[0].Range.Start.Line
		r := lspRange{Start: position{Line: line}, End: position{Line: line}}
		return []codeAction{
			{
				Title: "Suppress H-GO-002 with justification (#nosec)",
				Kind:  "quickfix",
				Edit: &workspaceEdit{
					Changes: map[string][]textEdit{
						req.TextDocument.URI: {{Range: r, NewText: "\t// #nosec H-GO-002 -- justification\n"}},
					},
				},
			},
			{
				Title: "Suppress H-GO-002 with justification (fouine:disable)",
				Kind:  "quickfix",
				Edit: &workspaceEdit{
					Changes: map[string][]textEdit{
						req.TextDocument.URI: {{Range: r, NewText: "\t// fouine:disable H-GO-002 -- justification\n"}},
					},
				},
			},
		}, nil
	})

	// Pure "hibou" diagnostics must not trigger an RPC to the fouine child.
	hibouOnly := codeActionParams{
		TextDocument: textDocumentIdentifier{URI: uri},
		Range:        lspRange{Start: position{Line: 3}, End: position{Line: 3}},
	}
	hibouOnly.Context.Diagnostics = []diagnostic{{
		Source:  "hibou",
		Code:    "H-GO-002",
		Range:   lspRange{Start: position{Line: 3}, End: position{Line: 3}},
		Message: "server finding",
	}}
	if got := s.codeActions(context.Background(), hibouOnly); len(got) != 0 {
		t.Fatalf("expected 0 actions for unmatched hibou diag, got %d", len(got))
	}
	if calls := childCalls.Load(); calls != 0 {
		t.Fatalf("child codeAction called %d times for non-fouine diagnostics, want 0", calls)
	}

	// Mixed diagnostics (one "hibou" + one "fouine") should forward the "fouine" diagnostic and return quick-fixes.
	mixed := codeActionParams{
		TextDocument: textDocumentIdentifier{URI: uri},
		Range:        lspRange{Start: position{Line: 3}, End: position{Line: 3}},
	}
	mixed.Context.Diagnostics = []diagnostic{
		hibouOnly.Context.Diagnostics[0],
		{
			Source:  "fouine",
			Code:    "H-GO-002",
			Range:   lspRange{Start: position{Line: 3, Character: 8}, End: position{Line: 3, Character: 36}},
			Message: "[CWE-78] H-GO-002 (command-injection)",
		},
	}
	actions := s.codeActions(context.Background(), mixed)
	if calls := childCalls.Load(); calls != 1 {
		t.Fatalf("child codeAction called %d times, want 1", calls)
	}
	if len(actions) != 2 {
		t.Fatalf("codeActions count = %d, want 2: %+v", len(actions), actions)
	}
	if !strings.Contains(actions[0].Title, "#nosec") || !strings.Contains(actions[1].Title, "fouine:disable") {
		t.Fatalf("unexpected quick-fix titles: %+v", actions)
	}
}

func TestFouineBridgeForwardsHover(t *testing.T) {
	t.Parallel()

	var returnNull atomic.Bool
	expectedRange := lspRange{
		Start: position{Line: 3, Character: 8},
		End:   position{Line: 3, Character: 36},
	}

	s, _, uri := newMockFouineBridge(t, func(ctx context.Context, method string, params json.RawMessage) (any, error) {
		if method != "textDocument/hover" {
			return nil, nil
		}
		if returnNull.Load() {
			return nil, nil
		}
		return &hover{
			Contents: markupContent{
				Kind:  "markdown",
				Value: "**H-GO-002 (`command-injection`)** — High\n\nData / Provenance Flow:\n1. `server.go:10`",
			},
			Range: &expectedRange,
		}, nil
	})

	pos := textDocumentPositionParams{
		TextDocument: textDocumentIdentifier{URI: uri},
		Position:     position{Line: 3, Character: 10},
	}

	got := s.hover(context.Background(), pos)
	if got == nil {
		t.Fatal("expected hover from fouineBridge, got nil")
	}
	if !strings.Contains(got.Contents.Value, "H-GO-002") || !strings.Contains(got.Contents.Value, "Data / Provenance Flow") {
		t.Fatalf("unexpected hover contents: %q", got.Contents.Value)
	}
	if got.Range == nil || *got.Range != expectedRange {
		t.Fatalf("unexpected hover range: %+v", got.Range)
	}

	returnNull.Store(true)
	if got := s.hover(context.Background(), pos); got != nil {
		t.Fatalf("expected nil when child returns null hover, got %+v", got)
	}
}
