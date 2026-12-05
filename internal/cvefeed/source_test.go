package cvefeed

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/gitexec"
	"github.com/hibouhq/hibou/internal/gitoid"
)

func TestRecordPath(t *testing.T) {
	cases := map[string]string{
		"CVE-2026-59084": "cves/2026/59xxx/CVE-2026-59084.json",
		"CVE-2026-1234":  "cves/2026/1xxx/CVE-2026-1234.json",
		"CVE-1999-0001":  "cves/1999/0xxx/CVE-1999-0001.json",
	}
	for id, want := range cases {
		got, err := RecordPath(id)
		if err != nil {
			t.Fatalf("RecordPath(%s): %v", id, err)
		}
		if got != want {
			t.Errorf("RecordPath(%s) = %q, want %q", id, got, want)
		}
	}
}

// Ids reach a filesystem path and a URL, and they arrive from git output and
// from callers. Anything that is not a CVE id must be refused before it gets
// near either.
func TestRecordPathRejectsMalformedIDs(t *testing.T) {
	for _, id := range []string{
		"", "CVE-2026", "cve-2026-1234", "CVE-20x6-1234",
		"../../etc/passwd", "CVE-2026-1234/../../../etc/passwd",
		"CVE-2026-1234.json", "GHSA-cwxf-7cw2-7r32",
	} {
		if _, err := RecordPath(id); err == nil {
			t.Errorf("RecordPath(%q) accepted a malformed id", id)
		}
	}
}

func TestCVEIDsFromPaths(t *testing.T) {
	out := strings.Join([]string{
		"cves/2026/59xxx/CVE-2026-59084.json",
		"cves/2026/59xxx/CVE-2026-59083.json",
		"cves/2026/59xxx/CVE-2026-59084.json", // duplicate
		"cves/delta.json",                     // not a record
		"README.md",
		"cves/2026/59xxx/notes.txt",
	}, "\n")

	got := cveIDsFromPaths(out)
	if len(got) != 2 || got[0] != "CVE-2026-59084" || got[1] != "CVE-2026-59083" {
		t.Fatalf("cveIDsFromPaths = %v", got)
	}
}

// A real clone-fetch-diff cycle against a local repository: no network, but the
// same git plumbing the production path uses.
func TestGitSourceAgainstLocalRepo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	ctx := context.Background()

	upstream := t.TempDir()
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(dir, rel, body string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	git(upstream, "init", "--quiet", "--initial-branch=main")
	git(upstream, "config", "user.email", "t@example.invalid")
	git(upstream, "config", "user.name", "t")
	write(upstream, "cves/2026/59xxx/CVE-2026-59084.json", `{"cveMetadata":{"cveId":"CVE-2026-59084","state":"PUBLISHED"}}`)
	git(upstream, "add", ".")
	git(upstream, "commit", "--quiet", "-m", "first")

	source := &GitSource{Dir: t.TempDir(), Remote: "file://" + filepath.ToSlash(upstream)}

	// First sweep anchors without reporting: a fresh install must not queue
	// the entire corpus.
	ids, rev, err := source.Changed(ctx)
	if err != nil {
		t.Fatalf("first Changed: %v", err)
	}
	if len(ids) != 0 {
		t.Errorf("first sweep reported %v, want nothing", ids)
	}
	if rev == "" {
		t.Fatal("first sweep recorded no revision")
	}

	// The blobless clone can still read a record, fetching the blob on demand.
	data, err := source.Record(ctx, "CVE-2026-59084")
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if projection, err := Decode(data); err != nil || projection.ID != "CVE-2026-59084" {
		t.Fatalf("decoded %+v, err %v", projection, err)
	}

	// A later commit is reported, and only the record that moved.
	source.Revision = rev
	write(upstream, "cves/2026/59xxx/CVE-2026-59083.json", `{"cveMetadata":{"cveId":"CVE-2026-59083","state":"PUBLISHED"}}`)
	write(upstream, "README.md", "not a record")
	git(upstream, "add", ".")
	git(upstream, "commit", "--quiet", "-m", "second")

	ids, rev2, err := source.Changed(ctx)
	if err != nil {
		t.Fatalf("second Changed: %v", err)
	}
	if len(ids) != 1 || ids[0] != "CVE-2026-59083" {
		t.Fatalf("second sweep reported %v, want just CVE-2026-59083", ids)
	}
	if rev2 == rev {
		t.Error("revision did not advance")
	}

	// Deleted files must not be queued into the pending retry loop.
	source.Revision = rev2
	if err := os.Remove(filepath.Join(upstream, "cves/2026/59xxx/CVE-2026-59083.json")); err != nil {
		t.Fatal(err)
	}
	git(upstream, "add", "-A")
	git(upstream, "commit", "--quiet", "-m", "delete record")
	ids, rev3, err := source.Changed(ctx)
	if err != nil {
		t.Fatalf("Changed after delete: %v", err)
	}
	if len(ids) != 0 || rev3 == rev2 {
		t.Fatalf("deleted file should not be reported as changed: ids=%v rev3=%s rev2=%s", ids, rev3, rev2)
	}

	// A lost revision must not silently advance past updates it cannot compare.
	source.Revision = strings.Repeat("0", 40)
	ids, _, err = source.Changed(ctx)
	if err == nil || len(ids) != 0 {
		t.Fatalf("lost revision: ids=%v err=%v, want explicit recovery failure", ids, err)
	}
}

var _ Source = (*GitSource)(nil)

// The seed commit reaches a command line, and a short ref would be ambiguous —
// resolving one means guessing at which commit the corpus was seeded from, which
// is the single thing that must not be guessed. Only a full SHA is accepted.
func TestGitSourceRejectsAnythingButAFullCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	source := &GitSource{Dir: t.TempDir()}
	for _, commit := range []string{
		"", "main", "HEAD", "--upload-pack=touch /tmp/x", "refs/tags/../../etc",
		"cve_2026-08-25", "v1.0.0",
		"045fd5b", // short ref: ambiguous
		"045fd5bf99366d9315e64edffbd5f70b06897c6",   // 39 chars
		"045fd5bf99366d9315e64edffbd5f70b06897c69z", // 41 chars
		"zzzfd5bf99366d9315e64edffbd5f70b06897c69",  // not hex
	} {
		if got := source.fetchCommit(context.Background(), commit, time.Time{}); got != "" {
			t.Errorf("fetchCommit(%q) = %q, want it refused", commit, got)
		}
	}
}

// The corpus seed stores the commit it snapshotted, and the first sweep must
// resume from it. Without that the sweep starts from the current head and drops
// every record published between the seed and the sweep — silently, because a
// sweep that reports nothing looks exactly like a quiet feed.
func TestGitSourceResumesFromTheSeedCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	ctx := context.Background()
	upstream := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = upstream
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(rel, body string) {
		t.Helper()
		full := filepath.Join(upstream, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	run("init", "--quiet", "--initial-branch=main")
	run("config", "user.email", "t@example.invalid")
	run("config", "user.name", "t")
	// Serving a bare SHA to a fetch is what a commit anchor requires.
	run("config", "uploadpack.allowAnySHA1InWant", "true")

	// The commit the corpus was seeded from.
	write("cves/2026/59xxx/CVE-2026-59084.json", `{"cveMetadata":{"cveId":"CVE-2026-59084"}}`)
	run("add", ".")
	run("commit", "--quiet", "-m", "the seeded commit")
	shaOut, err := exec.CommandContext(ctx, "git", "-C", upstream, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.TrimSpace(string(shaOut))

	// Published after the seed: the record that must not be lost.
	write("cves/2026/59xxx/CVE-2026-59083.json", `{"cveMetadata":{"cveId":"CVE-2026-59083"}}`)
	run("add", ".")
	run("commit", "--quiet", "-m", "published after the import")

	source := &GitSource{Dir: t.TempDir(), Remote: "file://" + filepath.ToSlash(upstream), SeedCommit: sha}
	ids, _, err := source.Changed(ctx)
	if err != nil {
		t.Fatalf("Changed: %v", err)
	}
	if len(ids) != 1 || ids[0] != "CVE-2026-59083" {
		t.Fatalf("ids = %v, want only the record published after the seed commit", ids)
	}
}

// An air-gapped instance mirrors the CVE list onto an internal git server and
// sets cve_feed.remote. Both halves of seeding must follow that remote: picking
// the commit, and streaming the corpus at it. A vendor archive endpoint would
// work for exactly one deployment and fail for theirs.
func TestGitSourceSeedsFromAMirroredRemote(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	ctx := context.Background()
	mirror := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = mirror
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	full := filepath.Join(mirror, "cves", "2026", "59xxx")
	if err := os.MkdirAll(full, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(full, "CVE-2026-59084.json"),
		[]byte(`{"cveMetadata":{"cveId":"CVE-2026-59084"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	run("init", "--quiet", "--initial-branch=main")
	run("config", "user.email", "t@example.invalid")
	run("config", "user.name", "t")
	run("add", ".")
	run("commit", "--quiet", "-m", "mirrored corpus")

	source := &GitSource{Dir: t.TempDir(), Remote: "file://" + filepath.ToSlash(mirror)}

	stream, commit, committedAt, err := source.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if !gitoid.IsFull(commit) {
		t.Fatalf("Snapshot returned commit %q, want a full SHA", commit)
	}
	defer func() { _ = stream.Close() }()

	archive := tar.NewReader(stream)
	var found []string
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read snapshot: %v", err)
		}
		if strings.HasSuffix(header.Name, ".json") {
			found = append(found, header.Name)
		}
	}
	if len(found) != 1 || !strings.HasSuffix(found[0], "CVE-2026-59084.json") {
		t.Fatalf("snapshot contained %v, want the mirrored record", found)
	}
	// The commit's date rides along, so a reader can tell a fresh corpus from a
	// stale mirror without guessing from when the seed happened to run.
	if committedAt.IsZero() {
		t.Error("no commit date returned; the UI cannot say how current the corpus is")
	}
}

// Resuming from a seed re-points FETCH_HEAD at the *old* commit, so reading
// records from FETCH_HEAD returns the corpus as it stood at seed time: records
// added since fail outright, and records modified since come back stale — which
// nothing downstream can detect.
func TestGitSourceReadsRecordsAtHeadNotAtTheSeedCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	ctx := context.Background()
	upstream := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = upstream
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(rel, body string) {
		t.Helper()
		full := filepath.Join(upstream, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	run("init", "--quiet", "--initial-branch=main")
	run("config", "user.email", "t@example.invalid")
	run("config", "user.name", "t")
	run("config", "uploadpack.allowAnySHA1InWant", "true")

	// The corpus as the seed captured it.
	write("cves/2026/59xxx/CVE-2026-59084.json", `{"cveMetadata":{"cveId":"CVE-2026-59084","dateUpdated":"2026-08-01T00:00:00Z"}}`)
	run("add", ".")
	run("commit", "--quiet", "-m", "seeded state")
	shaOut, err := exec.CommandContext(ctx, "git", "-C", upstream, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	seedCommit := strings.TrimSpace(string(shaOut))

	// Afterwards: one record revised, one added.
	write("cves/2026/59xxx/CVE-2026-59084.json", `{"cveMetadata":{"cveId":"CVE-2026-59084","dateUpdated":"2026-08-25T00:00:00Z"}}`)
	write("cves/2026/59xxx/CVE-2026-59083.json", `{"cveMetadata":{"cveId":"CVE-2026-59083"}}`)
	run("add", ".")
	run("commit", "--quiet", "-m", "published after the seed")

	source := &GitSource{Dir: t.TempDir(), Remote: "file://" + filepath.ToSlash(upstream), SeedCommit: seedCommit}
	ids, _, err := source.Changed(ctx)
	if err != nil {
		t.Fatalf("Changed: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("ids = %v, want both the revised and the added record", ids)
	}

	// Added after the seed: unreadable from the seed commit.
	if _, err := source.Record(ctx, "CVE-2026-59083"); err != nil {
		t.Errorf("reading a record added after the seed: %v", err)
	}
	// Revised after the seed: readable either way, but stale from the seed
	// commit — the failure that reports success.
	revised, err := source.Record(ctx, "CVE-2026-59084")
	if err != nil {
		t.Fatalf("reading a revised record: %v", err)
	}
	if !strings.Contains(string(revised), "2026-08-25") {
		t.Errorf("got the seed-time copy of a revised record: %s", revised)
	}
}

// The remote reaches git as an argument: only https and file:// are
// accepted, and nothing that reads as an option or picks a transport like
// ext:: (which runs a command).
func TestValidateRemote(t *testing.T) {
	for remote, ok := range map[string]bool{
		"https://github.com/CVEProject/cvelistV5.git":       true,
		"https://user:tok@git.internal/mirrors/cvelist.git": true,
		"file:///srv/mirror/cvelist.git":                    true,
		"/srv/mirror/cvelist.git":                           false,
		"--upload-pack=touch /tmp/x":                        false,
		"-u":                                                false,
		"ext::sh -c touch% /tmp/pwned":                      false,
		"ssh://git@example.com/x.git":                       false,
		"http://git.internal/x.git":                         false,
		"https:///nohost":                                   false,
	} {
		if err := validateRemote(remote); (err == nil) != ok {
			t.Errorf("validateRemote(%q) = %v, want ok=%v", remote, err, ok)
		}
	}
	source := &GitSource{Dir: t.TempDir(), Remote: "ext::sh -c id", run: func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("git must not run with a refused remote")
		return nil, nil
	}}
	if err := source.Ensure(context.Background()); err == nil {
		t.Fatal("Ensure must refuse an ext:: remote")
	}
	if _, err := source.RemoteHead(context.Background()); err == nil {
		t.Fatal("RemoteHead must refuse an ext:: remote")
	}
}

// git runs without the server's environment: secrets and GIT_* overrides
// stay out, a throwaway HOME replaces the user's config, prompts are off.
func TestGitEnvIsMinimal(t *testing.T) {
	t.Setenv("HIBOU_DATABASE_URL", "postgres://secret")
	t.Setenv("GIT_SSH_COMMAND", "touch /tmp/pwned")
	t.Setenv("HTTPS_PROXY", "http://proxy.internal:3128")
	env := strings.Join(gitexec.Environment("/tmp/home", false), "\n")
	for _, absent := range []string{"HIBOU_DATABASE_URL", "GIT_SSH_COMMAND"} {
		if strings.Contains(env, absent) {
			t.Errorf("%s leaked into git's environment", absent)
		}
	}
	for _, present := range []string{"HOME=/tmp/home", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "HTTPS_PROXY=http://proxy.internal:3128"} {
		if !strings.Contains(env, present) {
			t.Errorf("git's environment lacks %s", present)
		}
	}
}

// Every git invocation that names the remote ends options first.
func TestGitArgumentsEndOptionsBeforeTheRemote(t *testing.T) {
	var calls [][]string
	source := &GitSource{Dir: t.TempDir(), Remote: "https://git.internal/cvelist.git", run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		calls = append(calls, args)
		if args[0] == "ls-remote" {
			return []byte(strings.Repeat("a", 40) + "\trefs/heads/main\n"), nil
		}
		return nil, nil
	}}
	_ = source.Ensure(context.Background())
	_, _ = source.RemoteHead(context.Background())
	_ = source.fetchCommit(context.Background(), strings.Repeat("b", 40), time.Time{})
	for _, args := range calls {
		switch args[0] {
		case "clone", "ls-remote", "fetch":
			dash := -1
			for i, arg := range args {
				if arg == "--" {
					dash = i
					break
				}
			}
			if dash < 0 {
				t.Errorf("git %v has no -- before the remote", args)
				continue
			}
			for _, arg := range args[dash+1:] {
				if strings.HasPrefix(arg, "-") {
					t.Errorf("git %v: %q after --", args, arg)
				}
			}
		}
	}
	if len(calls) < 3 {
		t.Fatalf("calls = %v", calls)
	}
}

func TestGitSourceReadRecordsBatchesBlobsInOnePack(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	ctx := context.Background()
	upstream := t.TempDir()
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(rel string, body []byte) {
		t.Helper()
		full := filepath.Join(upstream, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	runGit(upstream, "init", "--quiet", "--initial-branch=main")
	runGit(upstream, "config", "user.email", "t@example.invalid")
	runGit(upstream, "config", "user.name", "t")
	runGit(upstream, "config", "uploadpack.allowFilter", "true")

	var validIDs []string
	for i := 1; i <= 12; i++ {
		id := "CVE-2026-100" + string(rune('0'+i/10)) + string(rune('0'+i%10))
		rel, err := RecordPath(id)
		if err != nil {
			t.Fatal(err)
		}
		write(rel, []byte(`{"cveMetadata":{"cveId":"`+id+`","state":"PUBLISHED"}}`))
		validIDs = append(validIDs, id)
	}
	oversizedID := "CVE-2026-99999"
	oversizedRel, err := RecordPath(oversizedID)
	if err != nil {
		t.Fatal(err)
	}
	write(oversizedRel, []byte(strings.Repeat("x", MaxRecordBytes+128)))
	runGit(upstream, "add", ".")
	runGit(upstream, "commit", "--quiet", "-m", "batch fixtures")

	cloneDir := t.TempDir()
	source := &GitSource{Dir: cloneDir, Remote: "file://" + filepath.ToSlash(upstream)}
	if _, _, err := source.Changed(ctx); err != nil {
		t.Fatalf("Changed: %v", err)
	}

	countPacks := func() int {
		matches, _ := filepath.Glob(filepath.Join(cloneDir, ".git", "objects", "pack", "*.pack"))
		return len(matches)
	}
	beforePacks := countPacks()

	missingID := "CVE-2026-88888"
	reqIDs := append(append([]string{}, validIDs...), oversizedID, missingID)
	gotData := map[string][]byte{}
	gotErr := map[string]error{}
	if err := source.ReadRecords(ctx, reqIDs, func(cveID string, raw []byte, err error) bool {
		if err != nil {
			gotErr[cveID] = err
		} else {
			gotData[cveID] = raw
		}
		return true
	}); err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}

	for _, id := range validIDs {
		if gotErr[id] != nil {
			t.Errorf("%s failed: %v", id, gotErr[id])
		}
		if proj, err := Decode(gotData[id]); err != nil || proj.ID != id {
			t.Errorf("Decode(%s) = %+v, %v", id, proj, err)
		}
	}
	if !errors.Is(gotErr[oversizedID], ErrTooLarge) {
		t.Errorf("oversized record err = %v, want ErrTooLarge", gotErr[oversizedID])
	}
	if gotErr[missingID] == nil || !strings.Contains(gotErr[missingID].Error(), "not found") {
		t.Errorf("missing record err = %v, want path not found", gotErr[missingID])
	}
	afterPacks := countPacks()
	if afterPacks > beforePacks+1 {
		t.Errorf("packfiles grew from %d to %d for %d blobs; expected at most 1 batch pack", beforePacks, afterPacks, len(validIDs)+1)
	}

	// Re-reading already-fetched blobs must require zero additional packs, and
	// returning false stops streaming cleanly.
	seen := 0
	if err := source.ReadRecords(ctx, validIDs, func(string, []byte, error) bool {
		seen++
		return seen < 3
	}); err != nil {
		t.Fatalf("second ReadRecords: %v", err)
	}
	if seen != 3 {
		t.Errorf("early stop saw %d records, want 3", seen)
	}
	if countPacks() != afterPacks {
		t.Errorf("re-reading local blobs created extra packs: before=%d after=%d", afterPacks, countPacks())
	}
}

func TestGitSourceSupportsSHA256Repository(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	ctx := context.Background()
	upstream := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = upstream
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(rel, body string) {
		t.Helper()
		full := filepath.Join(upstream, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	runGit("init", "--quiet", "--object-format=sha256", "--initial-branch=main")
	runGit("config", "user.email", "t@example.invalid")
	runGit("config", "user.name", "t")
	runGit("config", "uploadpack.allowFilter", "true")
	runGit("config", "uploadpack.allowAnySHA1InWant", "true")

	write("cves/2026/59xxx/CVE-2026-59084.json", `{"cveMetadata":{"cveId":"CVE-2026-59084","state":"PUBLISHED"}}`)
	runGit("add", ".")
	runGit("commit", "--quiet", "-m", "seed sha256")
	seedCommit := runGit("rev-parse", "HEAD")
	if len(seedCommit) != gitoid.SHA256HexLen {
		t.Fatalf("seedCommit len = %d, want %d (%q)", len(seedCommit), gitoid.SHA256HexLen, seedCommit)
	}

	remote := "file://" + filepath.ToSlash(upstream)
	source := &GitSource{Dir: t.TempDir(), Remote: remote}

	remoteHead, err := source.RemoteHead(ctx)
	if err != nil {
		t.Fatalf("RemoteHead: %v", err)
	}
	if remoteHead != seedCommit {
		t.Fatalf("RemoteHead = %q, want %q", remoteHead, seedCommit)
	}

	stream, snapCommit, committedAt, err := source.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snapCommit != seedCommit || committedAt.IsZero() {
		t.Fatalf("Snapshot = (%q, %v), want (%q, non-zero)", snapCommit, committedAt, seedCommit)
	}
	_ = stream.Close()

	write("cves/2026/59xxx/CVE-2026-59085.json", `{"cveMetadata":{"cveId":"CVE-2026-59085","state":"PUBLISHED"}}`)
	runGit("add", ".")
	runGit("commit", "--quiet", "-m", "second sha256")
	headCommit := runGit("rev-parse", "HEAD")

	source.SeedCommit = seedCommit
	source.SeedCommittedAt = committedAt
	ids, rev, err := source.Changed(ctx)
	if err != nil {
		t.Fatalf("Changed: %v", err)
	}
	if rev != headCommit {
		t.Fatalf("Changed rev = %q, want %q", rev, headCommit)
	}
	if len(ids) != 1 || ids[0] != "CVE-2026-59085" {
		t.Fatalf("Changed ids = %v, want [CVE-2026-59085]", ids)
	}

	got := map[string][]byte{}
	if err := source.ReadRecords(ctx, []string{"CVE-2026-59084", "CVE-2026-59085"}, func(cveID string, raw []byte, err error) bool {
		if err != nil {
			t.Errorf("ReadRecords(%s): %v", cveID, err)
			return true
		}
		got[cveID] = raw
		return true
	}); err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ReadRecords returned %d records, want 2", len(got))
	}
}
