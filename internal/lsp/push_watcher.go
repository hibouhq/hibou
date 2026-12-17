package lsp

import (
	"context"
	"io/fs"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/hibouhq/hibou/internal/pushhint"
)

func (g git) trackingRefs(ctx context.Context) (map[string]string, error) {
	raw, err := g.output(ctx, "for-each-ref", "--format=%(refname)%09%(objectname)%09%(symref)", "refs/remotes/")
	if err != nil {
		return nil, err
	}
	refs := make(map[string]string)
	for line := range strings.SplitSeq(raw, "\n") {
		name, rest, ok := strings.Cut(line, "\t")
		sha, sym, _ := strings.Cut(rest, "\t")
		if ok && sym == "" {
			refs[strings.TrimPrefix(name, "refs/remotes/")] = sha
		}
	}
	return refs, nil
}

// Read only a complete final reflog entry. A truncated entry, an ambiguous
// update, or a stale log after a fetch is insufficient evidence of a push.
func pushEntry(root *os.Root, name, old, head string) (pushhint.Update, bool) {
	var u pushhint.Update
	_, branch, ok := strings.Cut(name, "/")
	if !ok || strings.ContainsAny(name, "\\:") || !fs.ValidPath(name) {
		return u, false
	}
	path := filepath.FromSlash("logs/refs/remotes/" + name)
	for dir := path; dir != "."; dir = filepath.Dir(dir) {
		info, err := root.Lstat(dir)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || dir == path && !info.Mode().IsRegular() {
			return u, false
		}
	}
	file, err := root.Open(path)
	if err != nil {
		return u, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return u, false
	}
	size := min(info.Size(), 1024)
	data := make([]byte, size)
	if _, err = file.ReadAt(data, info.Size()-size); err != nil {
		return u, false
	}
	log := string(data)
	if !strings.HasSuffix(log, "\n") {
		return u, false
	}
	log = strings.TrimSuffix(log, "\n")
	pos := strings.LastIndexByte(log, '\n')
	if pos < 0 && info.Size() > size {
		return u, false
	}
	entry, reason, ok := strings.Cut(log[pos+1:], "\t")
	if !ok || (reason != "update by push" && reason != "push" && !strings.HasPrefix(reason, "push ") && !strings.HasPrefix(reason, "update by push ")) {
		return u, false
	}
	fields := strings.Fields(entry)
	if len(fields) < 3 || fields[1] != head || old != "" && fields[0] != old {
		return u, false
	}
	u = pushhint.Update{Ref: "refs/heads/" + branch, From: fields[0], To: head}
	return u, u.Valid()
}

func (o Options) pushNotificationsEnabled() bool {
	return (o.Mode == "" || o.Mode == "connected") && (o.NotifyPush == nil || *o.NotifyPush)
}

// Watch only Git metadata. There is one local Git snapshot per batch, no
// per-ref Git calls on fetch, and no polling of idle worktrees.
func (w *workspace) watchPushes(ctx context.Context) {
	w.s.mu.Lock()
	opts := w.s.opts
	w.s.mu.Unlock()
	if !opts.pushNotificationsEnabled() {
		return
	}
	dir, err := w.git.output(ctx, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil || !filepath.IsAbs(dir) {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return
	}
	defer watcher.Close()
	refsDir := filepath.Join(dir, "refs")
	remotes := filepath.Join(refsDir, "remotes")
	if watcher.Add(dir) != nil || watcher.Add(refsDir) != nil {
		return
	}
	// Limit OS watches in repositories with deeply nested branch names.
	const maxWatchDirs = 512
	addDirs := func(path string) {
		if strings.HasSuffix(path, ".lock") {
			return
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() {
			return
		}
		count := len(watcher.WatchList())

		_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				if count >= maxWatchDirs {
					return fs.SkipAll
				}
				if watcher.Add(p) == nil {
					count++
				}
			}
			return ctx.Err()
		})
	}
	addDirs(remotes)
	before, err := w.git.trackingRefs(ctx)
	if err != nil {
		return
	}
	var cancelRefresh context.CancelFunc
	defer func() {
		if cancelRefresh != nil {
			cancelRefresh()
		}
	}()
	var tick <-chan time.Time
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-watcher.Errors:
			if !ok {
				return
			}
		case ev, ok := <-watcher.Events:
			if !ok {
				return
			}
			if ev.Name != filepath.Join(dir, "packed-refs") && ev.Name != remotes && !strings.HasPrefix(ev.Name, remotes+string(filepath.Separator)) {
				continue
			}
			if ev.Has(fsnotify.Create) {
				addDirs(ev.Name)
			}
		case <-tick:
			tick = nil
			after, err := w.git.trackingRefs(ctx)
			if err == nil {
				if u, ok := w.reportPushes(ctx, root, before, after); ok {
					if cancelRefresh != nil {
						cancelRefresh()
					}
					refresh, cancel := context.WithTimeout(ctx, 3*time.Minute)
					cancelRefresh = cancel
					go func() {
						defer cancel()
						w.awaitPushedSnapshot(refresh, u)
					}()
				}
				before = after
			}
			continue
		}
		timer.Reset(300 * time.Millisecond)
		tick = timer.C
	}
}

func (w *workspace) reportPushes(ctx context.Context, root *os.Root, before, after map[string]string) (pushhint.Update, bool) {
	w.mu.Lock()
	state, info, branch := w.state, w.repoInfo, w.branch
	w.mu.Unlock()
	if info.ID == "" || state != stateReady && state != stateNoSnapshot {
		return pushhint.Update{}, false
	}
	client, err := w.s.api()
	if err != nil || client.token == "" {
		return pushhint.Update{}, false
	}
	batch := map[string][]pushhint.Update{}
	for name, sha := range after {
		if before[name] == sha {
			continue
		}
		if u, ok := pushEntry(root, name, before[name], sha); ok {
			remoteName, _, _ := strings.Cut(name, "/")
			batch[remoteName] = append(batch[remoteName], u)
		}
	}
	for name, oldSHA := range before {
		if _, exists := after[name]; exists || oldSHA == "" {
			continue
		}
		remoteName, branchName, ok := strings.Cut(name, "/")
		if !ok || strings.ContainsAny(name, "\\:") || !fs.ValidPath(name) {
			continue
		}
		u := pushhint.Update{Ref: "refs/heads/" + branchName, From: oldSHA, To: ""}
		if u.Valid() {
			batch[remoteName] = append(batch[remoteName], u)
		}
	}
	// The wake is repository-wide. One bounded notification covers the
	// whole batch, even when a push updates more than eight branches.
	for name, updates := range batch {
		dest, err := w.git.pushRemote(ctx, name)
		if err != nil {
			continue
		}
		bound, err := parseRemote(info.HTMLURL)
		if err != nil || dest != bound {
			continue
		}
		send, cancel := context.WithTimeout(ctx, 5*time.Second)
		result, err := client.sendHint(send, info, dest, pushhint.Request{Source: "lsp", Updates: updates[:min(8, len(updates))]})
		cancel()
		if err == nil && result.Woken {
			for _, u := range updates {
				if u.Ref == "refs/heads/"+branch {
					return u, true
				}
			}
		}
		return pushhint.Update{}, false
	}
	return pushhint.Update{}, false
}

// Follow only the newest push on the checked-out branch. A recorded snapshot
// can trigger a refresh, but cannot establish completion of every engine.
func (w *workspace) awaitPushedSnapshot(ctx context.Context, u pushhint.Update) {
	branch := strings.TrimPrefix(u.Ref, "refs/heads/")
	for delay := 2 * time.Second; ; delay = min(delay*2, 12*time.Second) {
		select {
		case <-ctx.Done():
			return
			// #nosec G404 -- Polling jitter only, no security decision relies on this value.
		case <-time.After(delay + time.Duration(rand.IntN(500))*time.Millisecond):
		}
		w.mu.Lock()
		ref, info, snap := w.repo, w.repoInfo, w.snapshot
		w.mu.Unlock()
		if ref == nil || snap != nil && snap.Commit == u.To {
			return
		}
		head, err := w.git.head(ctx)
		if err != nil || head != u.To || w.git.branch(ctx) != branch {
			return
		}
		client, err := w.s.api()
		if err != nil || client.token == "" {
			return
		}
		if info.ID != "" {
			var comp struct {
				Superseded bool `json:"superseded"`
				Complete   bool `json:"complete"`
			}
			compErr := client.get(ctx, "/repos/"+url.PathEscape(info.ID)+"/commits/"+url.PathEscape(head)+"/completion", url.Values{"ref": {branch}}, &comp)
			if compErr == nil {
				if comp.Superseded {
					return
				}
				if comp.Complete {
					if ctx.Err() == nil {
						w.s.refreshWorkspace(ctx, w, true)
					}
					return
				}
				continue
			}
			if !isStatus(compErr, 404) {
				return
			}
		}
		var rows []apiSnapshot
		err = client.get(ctx, repoPath(*ref)+"/snapshots", url.Values{"ref": {branch}, "per_page": {"1"}}, &rows)
		if err != nil && !isStatus(err, 404) {
			return
		}
		if len(rows) == 0 || rows[0].CommitSHA != head {
			continue
		}
		switch rows[0].Status {
		case "failed", "purged":
			return
		case "complete", "active", "archived":
			if ctx.Err() == nil {
				w.s.refreshWorkspace(ctx, w, true)
			}
			return
		}
	}
}
