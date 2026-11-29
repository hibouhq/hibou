package cvefeed

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Source is where records come from.
//
// Note the fetch/read split: only the sweeper fetches, so an interactive refresh
// re-reads the pinned revision instead of taking git's lock in a handler.
type Source interface {
	// Changed returns the CVE ids whose records moved since the last call,
	// and the revision that result is current as of.
	Changed(ctx context.Context) (ids []string, revision string, err error)
	// Record returns one record's raw JSON.
	Record(ctx context.Context, cveID string) ([]byte, error)
}

// BatchSource is an optional Source capability for draining a backlog without
// paying a subprocess and network round trip per record.
//
// Implementations stream records one by one into fn so memory stays bounded
// regardless of batch size. Returning false from fn stops reading early.
type BatchSource interface {
	ReadRecords(ctx context.Context, cveIDs []string, fn func(cveID string, raw []byte, err error) bool) error
}

// cveIDPattern guards every id that reaches a filesystem path or a URL. Ids
// come from git output and from callers, and both are treated as untrusted.
var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,19}$`)

// ValidCVEID reports whether an id is well-formed.
func ValidCVEID(id string) bool { return cveIDPattern.MatchString(id) }

// RecordPath is the id's location in the cvelistV5 tree:
// CVE-2026-59084 → cves/2026/59xxx/CVE-2026-59084.json.
//
// The bucket is the sequence number with its last three digits replaced by
// "xxx", which is why a five-digit id lands in 59xxx and a four-digit one in
// 1xxx rather than 01xxx.
func RecordPath(cveID string) (string, error) {
	if !ValidCVEID(cveID) {
		return "", fmt.Errorf("malformed CVE id %q", cveID)
	}
	parts := strings.Split(cveID, "-")
	year, sequence := parts[1], parts[2]
	bucket := "0xxx"
	if len(sequence) > 3 {
		bucket = sequence[:len(sequence)-3] + "xxx"
	}
	return path.Join("cves", year, bucket, cveID+".json"), nil
}

// GitSource tracks the CVE list through a blobless shallow clone.
//
// A full clone is 2.6 GB; `--depth 1 --filter=blob:none --no-checkout` is 9.3 MB
// and six seconds, and record bytes are pulled on demand at ~7 KB each.
type GitSource struct {
	Dir    string // working directory for the clone
	Remote string // defaults to the public cvelistV5 repository
	// Revision is the commit the last sweep saw. Empty means "not yet swept":
	// the first Changed reports nothing and records the current head, so a
	// fresh install does not queue the entire corpus.
	Revision string
	// SeedCommit is where a first sweep resumes from instead of the current
	// head. Without it the seed and the first sweep leave a hole between them.
	//
	// A commit, never a timestamp: commit dates are not record dates, and the
	// difference loses or duplicates records at the boundary.
	SeedCommit string
	// SeedCommittedAt is that commit's date, used to deepen by date when a
	// server refuses to serve a bare SHA.
	SeedCommittedAt time.Time
	// RevisionAt is when Revision was last synced, used to bound --shallow-since
	// when recovering a lost Revision on a mirror that refuses bare SHA fetches.
	RevisionAt time.Time
	// OnBatchFallback is called when a batch blob fetch fails and ReadRecords
	// falls back to per-record git reads.
	OnBatchFallback func(err error, missingBlobs int)

	// head is the revision the last Changed resolved, and the revision records
	// are read at.
	//
	// Not FETCH_HEAD: resuming from a seed re-points FETCH_HEAD at the *old*
	// commit, so reading from it returns the corpus as it stood at seed time —
	// records added since fail outright, and records modified since come back
	// stale, which is silent.
	head string

	run runner // nil in production; tests substitute a fake git
}

type runner func(ctx context.Context, dir string, args ...string) ([]byte, error)

const defaultRemote = "https://github.com/CVEProject/cvelistV5.git"

const RevisionSettingKey = "cve_feed_revision"

// defaultBranch is the branch the CVE list publishes on, and the only one a
// mirror needs to carry.
const defaultBranch = "main"

// remoteURL is the operator's mirror when set, the public CVE list otherwise.
func (g *GitSource) remoteURL() string {
	if remote := strings.TrimSpace(g.Remote); remote != "" {
		return remote
	}
	return defaultRemote
}

func (g *GitSource) exec(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if g.run != nil {
		return g.run(ctx, g.Dir, args...)
	}
	// Minimal environment: a clone that stops to ask for credentials would
	// hang the worker, and the server's own variables have no business in git.
	cmd, cleanup, err := gitCommand(ctx, g.Dir, args...)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("git %s: %w", args[0], ctx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

// Ensure creates the clone if it is absent and is safe to call repeatedly.
func (g *GitSource) Ensure(ctx context.Context) error {
	if g.Dir == "" {
		return errors.New("cvefeed: GitSource.Dir is required")
	}
	if _, err := os.Stat(path.Join(g.Dir, ".git")); err == nil {
		return nil
	}
	if err := os.MkdirAll(g.Dir, 0o750); err != nil {
		return fmt.Errorf("create feed dir: %w", err)
	}
	remote := g.remoteURL()
	if err := validateRemote(remote); err != nil {
		return err
	}
	_, err := g.exec(ctx, "clone", "--depth", "1", "--filter=blob:none",
		"--no-checkout", "--quiet", "--", remote, ".")
	return err
}

// Changed fetches and reports which CVE records moved since Revision.
//
// The first sweep (empty Revision) deliberately reports nothing: subscriptions
// are forward-looking, and back-filling a newly watched product is a handful of
// point lookups rather than a corpus-sized queue.
func (g *GitSource) Changed(ctx context.Context) ([]string, string, error) {
	if err := g.Ensure(ctx); err != nil {
		return nil, "", err
	}
	if _, err := g.exec(ctx, "fetch", "--depth", "1", "--quiet", "--", "origin", "HEAD"); err != nil {
		return nil, "", err
	}
	headOut, err := g.exec(ctx, "rev-parse", "FETCH_HEAD")
	if err != nil {
		return nil, "", err
	}
	head := strings.TrimSpace(string(headOut))
	g.head = head
	if g.Revision == "" && strings.TrimSpace(g.SeedCommit) != "" {
		// The corpus was seeded but no sweep has run. Resume from the commit it
		// was seeded at, or the window between the two is lost.
		if resolved := g.fetchCommit(ctx, g.SeedCommit, g.SeedCommittedAt); resolved != "" {
			g.Revision = resolved
		} else {
			return nil, "", fmt.Errorf("cannot recover CVE seed revision %s", g.SeedCommit)
		}
	}
	if g.Revision == "" || g.Revision == head {
		return nil, head, nil
	}

	diff, err := g.exec(ctx, "diff", "--name-only", "--diff-filter=ACMR", g.Revision, head)
	if err != nil {
		since := g.RevisionAt
		if since.IsZero() {
			since = g.SeedCommittedAt
		}
		if resolved := g.fetchCommit(ctx, g.Revision, since); resolved == "" {
			return nil, "", fmt.Errorf("recover CVE feed revision %s: %w", g.Revision, err)
		}
		diff, err = g.exec(ctx, "diff", "--name-only", "--diff-filter=ACMR", g.Revision, head)
		if err != nil {
			return nil, "", fmt.Errorf("diff CVE feed revisions: %w", err)
		}
	}
	return cveIDsFromPaths(string(diff)), head, nil
}

// readRevision is where Record reads from: the revision the last Changed
// resolved, falling back to FETCH_HEAD when a record is read before any sweep.
func (g *GitSource) readRevision() string {
	if g.head != "" {
		return g.head
	}
	return "FETCH_HEAD"
}

// cveIDsFromPaths pulls CVE ids out of `git diff --name-only` output, ignoring
// everything in the tree that is not a record (delta.json, READMEs, schemas).
func cveIDsFromPaths(out string) []string {
	seen := map[string]struct{}{}
	ids := []string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "cves/") || !strings.HasSuffix(line, ".json") {
			continue
		}
		id := strings.TrimSuffix(path.Base(line), ".json")
		if !ValidCVEID(id) {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids
}

// Record reads one record's bytes, fetching the blob on demand.
func (g *GitSource) Record(ctx context.Context, cveID string) ([]byte, error) {
	recordPath, err := RecordPath(cveID)
	if err != nil {
		return nil, err
	}
	out, err := g.exec(ctx, "show", g.readRevision()+":"+recordPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cveID, err)
	}
	if len(out) > MaxRecordBytes {
		return nil, fmt.Errorf("%w: %s", ErrTooLarge, cveID)
	}
	return out, nil
}

const (
	// gitBatchChunkSize bounds each ls-tree + promisor-fetch + cat-file pass:
	// small enough to keep argv short and each network fetch ~1-2 MB, large
	// enough to eliminate per-record HTTPS handshakes and packfile explosion.
	gitBatchChunkSize    = 250
	gitBatchFetchTimeout = 5 * time.Minute
)

// ReadRecords reads a batch of records from the blobless clone in bounded
// chunks: one tree lookup, one promisor fetch for all missing blobs in the
// chunk, and one streaming `git cat-file --batch` pass.
//
// When a mirror refuses batch blob-OID fetches, the chunk falls back cleanly
// to per-record Record calls so non-standard remotes continue to work.
func (g *GitSource) ReadRecords(ctx context.Context, cveIDs []string, fn func(cveID string, raw []byte, err error) bool) error {
	if len(cveIDs) == 0 {
		return nil
	}
	if g.run != nil {
		_, err := g.readRecordsIndividually(ctx, cveIDs, fn)
		return err
	}
	if err := g.Ensure(ctx); err != nil {
		return err
	}
	rev := g.readRevision()
	for start := 0; start < len(cveIDs); start += gitBatchChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := min(start+gitBatchChunkSize, len(cveIDs))
		keepGoing, err := g.readRecordChunk(ctx, rev, cveIDs[start:end], fn)
		if err != nil {
			return err
		}
		if !keepGoing {
			return nil
		}
	}
	return nil
}

func (g *GitSource) readRecordsIndividually(ctx context.Context, cveIDs []string, fn func(cveID string, raw []byte, err error) bool) (bool, error) {
	for _, id := range cveIDs {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		readCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		raw, err := g.Record(readCtx, id)
		cancel()
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if !fn(id, raw, err) {
			return false, nil
		}
	}
	return true, nil
}

type recordBlob struct {
	cveID string
	oid   string
}

func (g *GitSource) readRecordChunk(ctx context.Context, rev string, cveIDs []string, fn func(cveID string, raw []byte, err error) bool) (bool, error) {
	pathsByID := make(map[string]string, len(cveIDs))
	validIDs := make([]string, 0, len(cveIDs))
	paths := make([]string, 0, len(cveIDs))
	seenPath := make(map[string]struct{}, len(cveIDs))
	for _, id := range cveIDs {
		p, err := RecordPath(id)
		if err != nil {
			if !fn(id, nil, err) {
				return false, nil
			}
			continue
		}
		pathsByID[id] = p
		validIDs = append(validIDs, id)
		if _, dup := seenPath[p]; !dup {
			seenPath[p] = struct{}{}
			paths = append(paths, p)
		}
	}
	if len(validIDs) == 0 {
		return true, nil
	}

	// Step 1: resolve path -> blob OID purely from local trees (no network).
	lsArgs := make([]string, 0, len(paths)+4)
	lsArgs = append(lsArgs, "ls-tree", "-r", "-z", rev, "--")
	lsArgs = append(lsArgs, paths...)
	lsOut, err := g.exec(ctx, lsArgs...)
	if err != nil {
		if ctx.Err() != nil {
			return false, fmt.Errorf("resolve CVE record trees: %w", ctx.Err())
		}
		// Fall back if the revision cannot be inspected in batch.
		return g.readRecordsIndividually(ctx, validIDs, fn)
	}
	oidsByPath := parseLsTreeBlobs(lsOut)

	present := make([]recordBlob, 0, len(validIDs))
	uniqueOIDs := make([]string, 0, len(validIDs))
	seenOID := make(map[string]struct{}, len(validIDs))
	for _, id := range validIDs {
		oid, ok := oidsByPath[pathsByID[id]]
		if !ok {
			if !fn(id, nil, fmt.Errorf("read %s: path not found at revision %s", id, rev)) {
				return false, nil
			}
			continue
		}
		present = append(present, recordBlob{cveID: id, oid: oid})
		if _, dup := seenOID[oid]; !dup {
			seenOID[oid] = struct{}{}
			uniqueOIDs = append(uniqueOIDs, oid)
		}
	}
	if len(present) == 0 {
		return true, nil
	}

	// Step 2: identify blobs not yet present locally (zero network).
	missingOIDs, err := g.missingBlobs(ctx, uniqueOIDs)
	if err != nil {
		if ctx.Err() != nil {
			return false, fmt.Errorf("check local CVE blobs: %w", ctx.Err())
		}
		missingOIDs = uniqueOIDs
	}

	// Step 3: fetch all missing blobs for this chunk in one HTTP round trip
	// and one packfile. Mirrors that reject batch OID wants fall back cleanly.
	if len(missingOIDs) > 0 {
		if err := g.fetchMissingBlobs(ctx, missingOIDs); err != nil {
			if ctx.Err() != nil {
				return false, fmt.Errorf("fetch %d CVE blobs: %w", len(missingOIDs), ctx.Err())
			}
			if g.OnBatchFallback != nil {
				g.OnBatchFallback(err, len(missingOIDs))
			}
			fallbackIDs := make([]string, len(present))
			for i, item := range present {
				fallbackIDs[i] = item.cveID
			}
			return g.readRecordsIndividually(ctx, fallbackIDs, fn)
		}
	}

	// Step 4: stream every blob out of local packfiles in one cat-file process.
	return g.streamBlobs(ctx, present, fn)
}

func parseLsTreeBlobs(out []byte) map[string]string {
	blobs := make(map[string]string)
	for _, entry := range bytes.Split(out, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		tab := bytes.IndexByte(entry, '\t')
		if tab <= 0 {
			continue
		}
		fields := strings.Fields(string(entry[:tab]))
		if len(fields) != 3 || fields[1] != "blob" || !commitPattern.MatchString(fields[2]) {
			continue
		}
		blobs[string(entry[tab+1:])] = fields[2]
	}
	return blobs
}

func (g *GitSource) execWithInput(ctx context.Context, timeout time.Duration, input []byte, args ...string) ([]byte, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd, cleanup, err := gitCommand(runCtx, g.Dir, args...)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		if runCtx.Err() != nil {
			return nil, fmt.Errorf("git %s: %w", gitSubcommand(args), runCtx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("git %s: %w: %s", gitSubcommand(args), err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, fmt.Errorf("git %s: %w", gitSubcommand(args), err)
	}
	return out, nil
}

func gitSubcommand(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" && i+1 < len(args) {
			i++
			continue
		}
		if strings.HasPrefix(args[i], "-") {
			continue
		}
		return args[i]
	}
	if len(args) > 0 {
		return args[0]
	}
	return ""
}

func (g *GitSource) missingBlobs(ctx context.Context, oids []string) ([]string, error) {
	var stdin bytes.Buffer
	for _, oid := range oids {
		stdin.WriteString(oid)
		stdin.WriteByte('\n')
	}
	out, err := g.execWithInput(ctx, 2*time.Minute, stdin.Bytes(),
		"rev-list", "--objects", "--no-object-names", "--missing=print", "--stdin")
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "?") {
			oid := strings.TrimSpace(line[1:])
			if commitPattern.MatchString(oid) {
				missing = append(missing, oid)
			}
		}
	}
	return missing, nil
}

func (g *GitSource) fetchMissingBlobs(ctx context.Context, oids []string) error {
	var stdin bytes.Buffer
	for _, oid := range oids {
		stdin.WriteString(oid)
		stdin.WriteByte('\n')
	}
	// Do not pass --no-filter: keeping the remote's partialclonefilter intact
	// preserves blobless incremental fetches while fetching these exact OIDs in
	// one packfile.
	_, err := g.execWithInput(ctx, gitBatchFetchTimeout, stdin.Bytes(),
		"-c", "fetch.negotiationAlgorithm=noop",
		"fetch", "--no-tags", "--no-write-fetch-head", "--stdin", "--quiet", "--", "origin")
	return err
}

func (g *GitSource) streamBlobs(ctx context.Context, items []recordBlob, fn func(cveID string, raw []byte, err error) bool) (bool, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd, cleanup, err := gitCommand(runCtx, g.Dir, "cat-file", "--batch")
	if err != nil {
		return false, err
	}
	defer cleanup()

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return false, fmt.Errorf("git cat-file stdin: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return false, fmt.Errorf("git cat-file stdout: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		return false, fmt.Errorf("start git cat-file: %w", err)
	}

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		defer func() { _ = stdinPipe.Close() }()
		writer := bufio.NewWriter(stdinPipe)
		for _, item := range items {
			if _, wErr := writer.WriteString(item.oid + "\n"); wErr != nil {
				return
			}
		}
		_ = writer.Flush()
	}()

	reader := bufio.NewReaderSize(stdoutPipe, 64*1024)
	keepGoing := true
	var streamErr error
	for _, item := range items {
		header, rErr := reader.ReadString('\n')
		if rErr != nil {
			streamErr = fmt.Errorf("read git cat-file header for %s: %w", item.cveID, rErr)
			break
		}
		header = strings.TrimRight(header, "\r\n")
		parts := strings.Fields(header)
		if len(parts) < 2 {
			streamErr = fmt.Errorf("unexpected git cat-file header %q for %s", header, item.cveID)
			break
		}
		if parts[1] != "blob" || len(parts) < 3 {
			if !fn(item.cveID, nil, fmt.Errorf("read %s: git object %s", item.cveID, strings.Join(parts[1:], " "))) {
				keepGoing = false
				break
			}
			continue
		}
		size, parseErr := strconv.ParseInt(parts[2], 10, 64)
		if parseErr != nil || size < 0 {
			streamErr = fmt.Errorf("invalid git cat-file size %q for %s", parts[2], item.cveID)
			break
		}
		if size > MaxRecordBytes {
			if _, skipErr := io.CopyN(io.Discard, reader, size+1); skipErr != nil {
				streamErr = fmt.Errorf("skip oversized %s: %w", item.cveID, skipErr)
				break
			}
			if !fn(item.cveID, nil, fmt.Errorf("%w: %s", ErrTooLarge, item.cveID)) {
				keepGoing = false
				break
			}
			continue
		}
		buf := make([]byte, size)
		if _, rErr := io.ReadFull(reader, buf); rErr != nil {
			streamErr = fmt.Errorf("read %s payload: %w", item.cveID, rErr)
			break
		}
		nl, rErr := reader.ReadByte()
		if rErr != nil {
			streamErr = fmt.Errorf("read %s trailing newline: %w", item.cveID, rErr)
			break
		}
		if nl != '\n' {
			streamErr = fmt.Errorf("read %s trailing newline: unexpected byte %q", item.cveID, nl)
			break
		}
		if !fn(item.cveID, buf, nil) {
			keepGoing = false
			break
		}
	}

	if !keepGoing || streamErr != nil {
		cancel()
	}
	_ = stdoutPipe.Close()
	<-writeDone
	waitErr := cmd.Wait()
	if streamErr != nil {
		if ctx.Err() != nil {
			return false, fmt.Errorf("read CVE blobs: %w", ctx.Err())
		}
		return false, streamErr
	}
	if !keepGoing {
		return false, nil
	}
	if waitErr != nil {
		if ctx.Err() != nil {
			return false, fmt.Errorf("read CVE blobs: %w", ctx.Err())
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return false, fmt.Errorf("git cat-file: %w: %s", waitErr, msg)
		}
		return false, fmt.Errorf("git cat-file: %w", waitErr)
	}
	return true, nil
}

// RemoteHead returns the commit the remote's default branch points at, without
// a local clone. One round trip, ~1 s.
//
// Chosen before the seed so the snapshot and the resume point are the same
// commit by construction.
func (g *GitSource) RemoteHead(ctx context.Context) (string, error) {
	remote := g.remoteURL()
	if err := validateRemote(remote); err != nil {
		return "", err
	}
	out, err := g.exec(ctx, "ls-remote", "--", remote, defaultBranch)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 || !commitPattern.MatchString(fields[0]) {
		return "", errors.New("cvefeed: unexpected ls-remote output")
	}
	return strings.ToLower(fields[0]), nil
}

// fetchCommit makes a commit available locally and returns it. The clone is
// shallow, so the seed's commit is not present until fetched.
//
// Two ways, because the direct one needs a server capability. Fetching a bare
// SHA requires uploadpack.allowReachableSHA1InWant, which GitHub sets and a
// vanilla git-http-backend mirror does not. So when that is refused and the
// commit's date is known, deepen by date instead: `--shallow-since` is ordinary
// protocol negotiation that every server supports.
//
// Full SHA only: a short ref would mean guessing which commit the corpus was
// seeded from. Returns "" when neither route works — the caller fails closed
// rather than silently advancing past unseen changes.
func (g *GitSource) fetchCommit(ctx context.Context, commit string, committedAt time.Time) string {
	if !commitPattern.MatchString(commit) {
		return ""
	}
	commit = strings.ToLower(commit)

	if _, err := g.exec(ctx, "fetch", "--quiet", "--depth", "1", "--", "origin", commit); err == nil {
		if out, err := g.exec(ctx, "rev-parse", "FETCH_HEAD"); err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	if committedAt.IsZero() {
		return ""
	}
	// An hour of slack: the boundary is exclusive and clock skew is real, and
	// fetching slightly too much history costs trees, not records.
	since := committedAt.Add(-time.Hour).UTC().Format(time.RFC3339)
	if _, err := g.exec(ctx, "fetch", "--quiet", "--shallow-since="+since, "--", "origin", defaultBranch); err != nil {
		return ""
	}
	if _, err := g.exec(ctx, "cat-file", "-e", commit+"^{commit}"); err != nil {
		return ""
	}
	return commit
}

// commitPattern matches a full commit SHA.
var commitPattern = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
