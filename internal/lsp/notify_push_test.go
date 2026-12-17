package lsp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/pushhint"
)

func TestNotifyPush(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	gitCmd(t, dir, "init", "-b", "main")
	gitCmd(t, dir, "remote", "add", "origin", "git@github.com:acme/app.git")
	gitCmd(t, dir, "commit", "--allow-empty", "-m", "first")
	head := gitCmd(t, dir, "rev-parse", "HEAD")
	ref := "refs/remotes/origin/main"
	gitCmd(t, dir, "update-ref", "-m", "fetch origin", ref, head)
	gitCmd(t, dir, "commit", "--allow-empty", "-m", "second")
	next := gitCmd(t, dir, "rev-parse", "HEAD")
	id := uuid.NewString()
	info := apiRepo{ID: id, HTMLURL: "https://github.com/acme/app"}
	hints := make(chan pushhint.Request, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test" {
			t.Error("missing auth")
		}
		switch r.URL.Path {
		case "/api/v1/orgs/github/acme/repos/app":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": info})
		case "/api/v1/repos/" + id + "/push-hints":
			var body pushhint.Request
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			hints <- body
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, `{"data":{"woken":true,"delivery_mode":"poll"}}`)
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("HIBOU_SERVER", srv.URL)
	t.Setenv("HIBOU_TOKEN", "test")
	result, err := NotifyPush(t.Context(), PushOptions{Remote: "origin"})
	if err != nil || !result.Woken {
		t.Fatal(result, err)
	}
	if got := <-hints; got.Source != "cli" || got.Updates[0].To != head {
		t.Fatalf("expected tracking ref, got %+v", got)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := NotifyPush(ctx, PushOptions{Remote: "origin", ExplicitTarget: true, Wait: true, Update: pushhint.Update{Ref: "refs/heads/main", To: next}}); err == nil {
		t.Fatal("unconfirmed push accepted")
	}
	ws := newWorkspace(&Server{server: srv.URL, token: "test"}, dir)
	ws.repoInfo = info
	root, err := os.OpenRoot(filepath.Join(dir, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	before, err := ws.git.trackingRefs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ws.reportPushes(t.Context(), root, nil, before)
	if len(hints) != 0 {
		t.Fatal("fetch or failed push emitted hint")
	}
	gitCmd(t, dir, "update-ref", "-m", "update by push", ref, next)
	after, err := ws.git.trackingRefs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ws.reportPushes(t.Context(), root, before, after)
	select {
	case got := <-hints:
		if got.Source != "lsp" || got.Updates[0].From != head || got.Updates[0].To != next {
			t.Fatal(got)
		}
	default:
		t.Fatal("missing LSP hint")
	}
	gitCmd(t, dir, "remote", "set-url", "--push", "origin", "git@github.com:fork/app.git")
	ws.reportPushes(t.Context(), root, before, after)
	if len(hints) != 0 {
		t.Fatal("mismatched push URL emitted a hint")
	}
}

func TestPushEntryRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "logs/refs/remotes/origin")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 40)
	if err := os.WriteFile(filepath.Join(path, "other"), []byte(strings.Repeat("0", 40)+" "+sha+" user\tpush\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", filepath.Join(path, "main")); err != nil {
		t.Skip(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, ok := pushEntry(root, "origin/main", "", sha); ok {
		t.Fatal("followed symlink")
	}
}

func TestPushNotificationModes(t *testing.T) {
	off := false
	if !(Options{}).pushNotificationsEnabled() || !(Options{Mode: "connected"}).pushNotificationsEnabled() ||
		(Options{Mode: "local"}).pushNotificationsEnabled() || (Options{NotifyPush: &off}).pushNotificationsEnabled() {
		t.Fatal("wrong notification mode")
	}
}

func TestWatchPushes(t *testing.T) {
	dir := t.TempDir()
	gitCmd(t, dir, "init", "-b", "main")
	gitCmd(t, dir, "remote", "add", "origin", "https://github.com/acme/app.git")
	gitCmd(t, dir, "commit", "--allow-empty", "-m", "first")
	head := gitCmd(t, dir, "rev-parse", "HEAD")
	got := make(chan pushhint.Request, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body pushhint.Request
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		select {
		case got <- body:
		default:
			t.Error("too many hints")
		}
		fmt.Fprint(w, `{"data":{"woken":false}}`)
	}))
	defer srv.Close()
	ws := newWorkspace(&Server{server: srv.URL, token: "test"}, dir)
	ws.repoInfo = apiRepo{ID: uuid.NewString(), HTMLURL: "https://github.com/acme/app"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); ws.watchPushes(ctx) }()
	// Wait for the watcher to start without assuming a fixed Git startup time.
	for i := range 6 {
		name := fmt.Sprintf("topic/%d", i)
		gitCmd(t, dir, "update-ref", "-m", "update by push", "refs/remotes/origin/"+name, head)
		select {
		case hint := <-got:
			if hint.Source != "lsp" || len(hint.Updates) == 0 || hint.Updates[0].To != head {
				t.Fatal(hint)
			}
			cancel()
			select {
			case <-done:
				return
			case <-time.After(2 * time.Second):
				t.Fatal("watcher did not stop")
			}
		case <-done:
			t.Fatal("watcher stopped early")
		case <-time.After(650 * time.Millisecond):
		}
	}
	t.Fatal("watcher missed branch pushes")
}

func TestParsePrePushUpdates(t *testing.T) {
	zero := strings.Repeat("0", 40)
	sha1 := strings.Repeat("a", 40)
	sha2 := strings.Repeat("b", 40)
	input := strings.Join([]string{
		"refs/heads/main " + sha1 + " refs/heads/main " + sha2,
		"(delete) " + zero + " refs/heads/stale " + sha1,
		"refs/tags/v1.0.0 " + sha2 + " refs/tags/v1.0.0 " + zero,
		"refs/notes/commits " + sha1 + " refs/notes/commits " + zero,
	}, "\n")
	updates, err := ParsePrePushUpdates(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParsePrePushUpdates: %v", err)
	}
	if len(updates) != 3 {
		t.Fatalf("got %d updates, want 3: %+v", len(updates), updates)
	}
	if updates[0].Ref != "refs/heads/main" || updates[0].From != sha2 || updates[0].To != sha1 {
		t.Fatalf("unexpected branch update: %+v", updates[0])
	}
	if updates[1].Ref != "refs/heads/stale" || updates[1].From != sha1 || updates[1].To != "" {
		t.Fatalf("unexpected branch deletion: %+v", updates[1])
	}
	if updates[2].Ref != "refs/tags/v1.0.0" || updates[2].From != "" || updates[2].To != sha2 {
		t.Fatalf("unexpected tag push: %+v", updates[2])
	}
}

func TestReportPushesDetectsDeletedTrackingRef(t *testing.T) {
	dir := t.TempDir()
	gitCmd(t, dir, "init", "-b", "main")
	gitCmd(t, dir, "remote", "add", "origin", "git@github.com:acme/app.git")
	gitCmd(t, dir, "commit", "--allow-empty", "-m", "first")
	head := gitCmd(t, dir, "rev-parse", "HEAD")

	id := uuid.NewString()
	info := apiRepo{ID: id, HTMLURL: "https://github.com/acme/app"}
	hints := make(chan pushhint.Request, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/repos/"+id+"/push-hints" {
			var body pushhint.Request
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			hints <- body
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"data":{"woken":true,"delivery_mode":"poll"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	ws := newWorkspace(&Server{server: srv.URL, token: "test"}, dir)
	ws.repoInfo = info
	root, err := os.OpenRoot(filepath.Join(dir, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	before := map[string]string{"origin/feature": head}
	after := map[string]string{}
	ws.reportPushes(t.Context(), root, before, after)

	select {
	case got := <-hints:
		if got.Source != "lsp" || len(got.Updates) != 1 || got.Updates[0].Ref != "refs/heads/feature" || got.Updates[0].From != head || got.Updates[0].To != "" {
			t.Fatalf("unexpected deletion hint: %+v", got)
		}
	default:
		t.Fatal("expected deletion push hint")
	}
}
