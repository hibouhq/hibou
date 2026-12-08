package lsp

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Limits of the nested-repository scan at startup: shallow, bounded, and
// never inside dependency or build directories.
const (
	nestedMaxDepth = 3
	nestedMaxRepos = 20
)

var nestedSkipDirs = map[string]bool{
	"node_modules": true, "vendor": true, "dist": true, "build": true, "target": true,
	"tmp": true, ".cache": true, ".venv": true, "venv": true, "__pycache__": true,
	".gradle": true, ".idea": true, ".vscode": true,
}

// isEphemeralWorktreePath reports whether p lives inside an automated agent
// worktree directory that should be hidden unless includeWorktrees is true.
func isEphemeralWorktreePath(p string) bool {
	norm := "/" + strings.Trim(filepath.ToSlash(p), "/") + "/"
	return strings.Contains(norm, "/.claude/worktrees/") ||
		strings.Contains(norm, "/.worktrees/") ||
		strings.Contains(norm, "/.kilo/worktrees/") ||
		strings.Contains(norm, "/.cursor/worktrees/")
}

// nestedRepos returns the git work trees below root (not root itself), at
// most nestedMaxDepth levels down. A ".git" file counts too (worktrees and
// submodules).
func nestedRepos(root string, includeWorktrees bool) []string {
	root = filepath.Clean(root)
	var found []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if path == root {
			return nil
		}
		if !includeWorktrees && isEphemeralWorktreePath(path) {
			return filepath.SkipDir
		}
		name := d.Name()
		if name == ".git" || nestedSkipDirs[name] || (strings.HasPrefix(name, ".") && name != ".github") {
			return filepath.SkipDir
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil || strings.Count(rel, string(filepath.Separator))+1 > nestedMaxDepth {
			return filepath.SkipDir
		}
		if _, statErr := os.Stat(filepath.Join(path, ".git")); statErr == nil {
			if !includeWorktrees && (git{root: path}).isLinkedWorktree(context.Background()) {
				return filepath.SkipDir
			}
			found = append(found, path)
			if len(found) >= nestedMaxRepos {
				return filepath.SkipAll
			}
			return filepath.SkipDir // its own nested repositories belong to it
		}
		return nil
	})
	return found
}

// trackRepositories starts tracking work trees the client reported and
// refreshes the new ones.
func (s *Server) trackRepositories(ctx context.Context, roots []string) {
	s.mu.Lock()
	includeWorktrees := s.opts.IncludeWorktrees
	s.mu.Unlock()
	for _, root := range roots {
		if root == "" {
			continue
		}
		path, ok := uriToPath(root)
		if !ok {
			path = filepath.Clean(root)
		}
		if !includeWorktrees && isEphemeralWorktreePath(path) {
			continue
		}
		if ws := s.workspaceFor(ctx, path); ws != nil && ws.isNew() {
			if !includeWorktrees && ws.isWorktree {
				continue
			}
			s.refreshWorkspace(ctx, ws, true)
		}
	}
}
