package lsp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/hibouhq/hibou/internal/changes"
)

func (s *Server) pickChangesWorkspace(root string) *workspace {
	all := s.allWorkspaces()
	if len(all) == 0 {
		return nil
	}
	if root != "" {
		clean := filepath.Clean(root)
		for _, ws := range all {
			if filepath.Clean(ws.root) == clean {
				return ws
			}
		}
	}
	for _, ws := range all {
		if ws.isPrimary {
			return ws
		}
	}
	return all[0]
}

// changes computes the pre-commit / branch security delta for Connected Mode
// (ADR-069 §3.B): it delegates local Code/IaC/Secret delta computation to the
// supervised `fouine` child via `fouineBridge`, then layers server snapshot
// triage masking, `snap.Commit..HEAD` alignment, ADR-034 `unverified` markers
// for edited non-Fouine findings, and `history: true` secret warnings.
func (s *Server) changes(ctx context.Context, p changes.ChangesParams) (*changes.ChangesResult, error) {
	ws := s.pickChangesWorkspace(p.Root)
	if ws == nil {
		scope := strings.TrimSpace(p.Scope)
		if scope == "" {
			scope = "uncommitted"
		}
		return &changes.ChangesResult{
			Scope:      scope,
			Domains:    defaultNotEvaluatedDomains("No git repository is open."),
			Added:      []changes.ChangeFinding{},
			Fixed:      []changes.ChangeFinding{},
			Unverified: []changes.ChangeFinding{},
		}, nil
	}

	ws.mu.Lock()
	repo := ws.repo
	defaultBranch := ws.repoInfo.DefaultBranch
	snap := ws.snapshot
	wsFindings := append([]apiFinding(nil), ws.findings...)
	wsState := ws.state
	wsRoot := ws.root
	bridge := ws.fouine
	headCommit := ws.lastHead
	ws.mu.Unlock()

	if p.DefaultBranch == "" && defaultBranch != "" {
		p.DefaultBranch = defaultBranch
	}
	if p.Root == "" {
		p.Root = wsRoot
	}

	var res *changes.ChangesResult
	if bridge != nil {
		r, err := bridge.changes(ctx, p)
		if err == nil && r != nil {
			res = r
		}
	}
	if res == nil {
		scope := strings.TrimSpace(p.Scope)
		if scope == "" {
			scope = "uncommitted"
		}
		res = &changes.ChangesResult{
			Root:       wsRoot,
			Scope:      scope,
			BaseRef:    "HEAD",
			HeadCommit: headCommit,
			Domains:    defaultNotEvaluatedDomains("Local Fouine engine unavailable"),
			Added:      []changes.ChangeFinding{},
			Fixed:      []changes.ChangeFinding{},
			Unverified: []changes.ChangeFinding{},
		}
	}

	if wsState != stateReady || repo == nil || snap == nil || len(wsFindings) == 0 {
		changes.SortFindings(res.Added)
		changes.SortFindings(res.Fixed)
		changes.SortFindings(res.Unverified)
		changes.RecomputeDomains(res)
		return res, nil
	}

	s.mu.Lock()
	serverURL := s.server
	s.mu.Unlock()
	showSuppressed := s.showSuppressed()

	scope := strings.ToLower(strings.TrimSpace(res.Scope))
	if scope == "" {
		scope = "uncommitted"
	}

	changedSet := map[string]bool{}
	for _, f := range res.Added {
		if f.Path != "" {
			changedSet[normalizeRepoPath(f.Path)] = true
		}
	}
	for _, f := range res.Fixed {
		if f.Path != "" {
			changedSet[normalizeRepoPath(f.Path)] = true
		}
	}

	// Build ServerFindings with `snap.Commit..HEAD` alignment (ADR-069 §3.B):
	// in `uncommitted` and `staged`, check edits strictly from HEAD -> target
	// so already-committed edits in `snap.Commit..HEAD` do not repeat as churn.
	headRef := headCommit
	if headRef == "" {
		headRef, _ = ws.git.head(ctx)
	}
	scopeChanged := wsGitChangedPaths(ctx, s, ws, scope, res.BaseCommit, changedSet)
	targetMaps := map[string]*lineMap{}
	var serverFindings []changes.ServerFinding
	for _, f := range wsFindings {
		rel := normalizeRepoPath(f.FilePath)
		safeRel := isSafeRelativeRepoPath(rel) && !isAbsScannerPath(f.FilePath)
		fileURI := ""
		if safeRel {
			fileURI = pathToURI(filepath.Join(wsRoot, filepath.FromSlash(rel)))
		}
		line := max(f.StartLine-1, 0)
		endLine := max(f.EndLine-1, line)
		r := changes.LspRange{
			Start: changes.LspPosition{Line: line},
			End:   changes.LspPosition{Line: endLine},
		}
		historyOnly := false
		editedInScope := false

		needsLineMap := safeRel && !isNonFileFindingType(f.Type) && (scopeChanged[rel] || (f.Type == "secret" && f.CommitSHA != ""))
		if needsLineMap {
			snapRef := findingCommit(f, snap.Commit)
			if lm := lineMapFor(ctx, s, ws, targetMaps, scope, snapRef, rel, fileURI); lm != nil {
				ns, ne, editedSnap := lm.mapRange(line, endLine)
				r = changes.LspRange{
					Start: changes.LspPosition{Line: ns},
					End:   changes.LspPosition{Line: ne},
				}
				historyOnly = f.Type == "secret" && f.CommitSHA != "" && lm.gone(line, endLine)
				if scope == "branch" {
					editedInScope = editedSnap
				}
			}
			if (scope == "uncommitted" || scope == "staged") && headRef != "" {
				// Map from HEAD -> target for uncommitted/staged edited detection.
				if lmHead := lineMapFor(ctx, s, ws, targetMaps, scope, headRef, rel, fileURI); lmHead != nil {
					headStart, headEnd := line, endLine
					if snapRef != headRef {
						if lmSnapToHead := lineMapSnapshotToCommit(ctx, ws, snapRef, headRef, rel); lmSnapToHead != nil {
							headStart, headEnd, _ = lmSnapToHead.mapRange(line, endLine)
						}
					}
					_, _, editedInScope = lmHead.mapRange(headStart, headEnd)
				}
			}
			if editedInScope || historyOnly {
				changedSet[rel] = true
			}
		}

		var cwes []changes.CWE
		for _, c := range f.CWEs {
			cwes = append(cwes, changes.CWE{ID: c.ID, Name: c.Name})
		}
		var cvss, epss, epssPct *float64
		var cvssVer string
		if f.CVSS != nil && f.CVSS.Score != nil {
			cvss = f.CVSS.Score
			cvssVer = f.CVSS.Version
		}
		if f.EPSS != nil {
			v, p := f.EPSS.Score, f.EPSS.Percentile
			epss, epssPct = &v, &p
		}

		serverFindings = append(serverFindings, changes.ServerFinding{
			Fingerprint:    f.Fingerprint,
			Title:          orDefault(f.Title, f.Description),
			Severity:       f.Severity,
			Status:         f.Status,
			Accepted:       f.Acceptance != nil,
			Type:           f.Type,
			RuleID:         f.ruleID(),
			Scanner:        f.ScannerName,
			Path:           rel,
			URI:            fileURI,
			Range:          r,
			EditedInScope:  editedInScope,
			HistoryOnly:    historyOnly,
			Commit:         f.CommitSHA,
			KEV:            f.KEV,
			Presence:       f.Presence,
			CWEs:           cwes,
			CVSS:           cvss,
			CVSSVersion:    cvssVer,
			EPSS:           epss,
			EPSSPercentile: epssPct,
			WebURL:         findingURL(serverURL, *repo, f.Fingerprint),
		})
	}

	changes.EnrichWithServerFindings(res, changes.ServerEnrichOptions{
		Root:           wsRoot,
		ShowSuppressed: showSuppressed,
		ServerFindings: serverFindings,
		ChangedPaths:   changedSet,
	})
	return res, nil
}

func defaultNotEvaluatedDomains(note string) []changes.DomainSummary {
	return []changes.DomainSummary{
		{Domain: "code", State: "not_evaluated", Note: note},
		{Domain: "iac", State: "not_evaluated"},
		{Domain: "secrets", State: "not_evaluated"},
		{Domain: "dependencies", State: "not_evaluated"},
		{Domain: "licenses", State: "not_evaluated"},
	}
}

func lineMapFor(ctx context.Context, s *Server, ws *workspace, cache map[string]*lineMap, scope, commit, rel, uri string) *lineMap {
	key := scope + ":" + commit + ":" + rel
	if lm, ok := cache[key]; ok {
		return lm
	}
	sf := ws.scannedLines(ctx, commit, rel)
	if !sf.known {
		return nil
	}
	var targetLines []string
	if scope == "staged" {
		if text, ok := ws.git.show(ctx, ":0", rel); ok {
			targetLines = splitLines(text)
		}
	} else if live := s.doc(uri); live != nil {
		targetLines = s.snapshotDoc(live).lines
	} else if lines, ok := readContainedWorktreeLines(ws.root, rel); ok {
		targetLines = lines
	}
	lm := newLineMap(sf.lines, targetLines)
	cache[key] = lm
	return lm
}

func isNonFileFindingType(typ string) bool {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "dependency", "container", "malware":
		return true
	default:
		return false
	}
}

func isSafeRelativeRepoPath(rel string) bool {
	if rel == "" || strings.ContainsRune(rel, 0) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") {
		return false
	}
	for _, seg := range strings.Split(strings.ReplaceAll(rel, "\\", "/"), "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func readContainedWorktreeLines(wsRoot, rel string) ([]string, bool) {
	if wsRoot == "" || !isSafeRelativeRepoPath(rel) {
		return nil, false
	}
	cleanRoot := filepath.Clean(wsRoot)
	abs := filepath.Join(cleanRoot, filepath.FromSlash(rel))
	r, err := filepath.Rel(cleanRoot, abs)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return nil, false
	}
	info, err := os.Lstat(abs)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxShowBytes {
		return nil, false
	}
	data, err := os.ReadFile(abs) // #nosec G304 -- bounded regular file verified inside wsRoot
	if err != nil {
		return nil, false
	}
	return splitLines(string(data)), true
}

func wsGitChangedPaths(ctx context.Context, s *Server, ws *workspace, scope, baseCommit string, seed map[string]bool) map[string]bool {
	out := make(map[string]bool, len(seed))
	for k := range seed {
		out[k] = true
	}
	prefix := ""
	if p, err := ws.git.output(ctx, "rev-parse", "--show-prefix"); err == nil {
		prefix = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
		if prefix != "" && !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
	}
	addGitPath := func(gp string) {
		gp = strings.ReplaceAll(gp, "\\", "/")
		if prefix != "" {
			if !strings.HasPrefix(gp, prefix) {
				return
			}
			gp = strings.TrimPrefix(gp, prefix)
		}
		gp = normalizeRepoPath(gp)
		if isSafeRelativeRepoPath(gp) {
			out[gp] = true
		}
	}

	switch scope {
	case "staged":
		if raw, err := ws.git.run(ctx, "diff", "--cached", "--name-only", "-z"); err == nil {
			for _, tok := range bytes.Split(raw, []byte{0}) {
				if len(tok) > 0 {
					addGitPath(string(tok))
				}
			}
		}
	case "branch":
		if baseCommit != "" {
			if raw, err := ws.git.run(ctx, "diff", "--name-only", "-z", baseCommit); err == nil {
				for _, tok := range bytes.Split(raw, []byte{0}) {
					if len(tok) > 0 {
						addGitPath(string(tok))
					}
				}
			}
		}
		fallthrough
	default: // uncommitted (+ untracked in branch)
		if raw, err := ws.git.run(ctx, "status", "--porcelain=v1", "-z", "-unormal"); err == nil {
			tokens := bytes.Split(raw, []byte{0})
			for i := 0; i < len(tokens); i++ {
				rec := string(tokens[i])
				if len(rec) < 4 {
					continue
				}
				x := rec[0]
				if scope == "branch" && x != '?' {
					if x == 'R' || x == 'C' {
						i++
					}
					continue
				}
				addGitPath(rec[3:])
				if (x == 'R' || x == 'C') && i+1 < len(tokens) {
					i++
					addGitPath(string(tokens[i]))
				}
			}
		}
	}
	if scope != "staged" {
		for _, d := range s.docsOf(ws) {
			snapDoc := s.snapshotDoc(d)
			if snapDoc.rel != "" {
				addGitPath(filepath.ToSlash(snapDoc.rel))
			} else if snapDoc.path != "" && ws.root != "" {
				if r, err := filepath.Rel(filepath.Clean(ws.root), snapDoc.path); err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) {
					addGitPath(filepath.ToSlash(r))
				}
			}
		}
	}
	return out
}

func lineMapSnapshotToCommit(ctx context.Context, ws *workspace, fromCommit, toCommit, rel string) *lineMap {
	fromFile := ws.scannedLines(ctx, fromCommit, rel)
	toFile := ws.scannedLines(ctx, toCommit, rel)
	if !fromFile.known || !toFile.known {
		return nil
	}
	return newLineMap(fromFile.lines, toFile.lines)
}
