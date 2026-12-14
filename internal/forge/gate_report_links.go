package forge

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Construct links from the publisher's configured forge and evaluated commit.
// Uploaded reports supply only a relative file name and line number.
func reportBlobRoot(g *gateContext) string {
	sha := g.snapshot.CommitSha
	if (len(sha) != 40 && len(sha) != 64) || strings.Trim(sha, "0123456789abcdefABCDEF") != "" {
		return ""
	}
	var repo, route string
	switch p := g.provider.(type) {
	case *GitHub:
		repo, route = strings.TrimSuffix(p.CloneURL(g.owner, g.name), ".git"), "/blob/"
	case *Forgejo:
		repo, route = strings.TrimSuffix(p.CloneURL(g.owner, g.name), ".git"), "/src/commit/"
	case *GitLab:
		owner, ok := safeClonePathSegment(g.owner)
		name, valid := safeClonePathSegment(g.name)
		if !ok || !valid {
			return ""
		}
		repo, route = p.apiURL+"/"+owner+"/"+name, "/-/blob/"
	default:
		return ""
	}
	u, err := url.Parse(repo)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || reportLink("file", repo) == "" {
		return ""
	}
	return repo + route + sha + "/"
}

func reportLocation(root, path string, line int) string {
	path = strings.TrimPrefix(path, "./")
	if path == "" || len(path) > 512 || !utf8.ValidString(path) || strings.ContainsAny(path, "\\:") || strings.IndexFunc(path, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029'
	}) >= 0 {
		return ""
	}
	parts := strings.Split(path, "/")
	for i, s := range parts {
		if s == "" || s == "." || s == ".." {
			return ""
		}
		parts[i] = strings.ReplaceAll(url.PathEscape(s), "@", "%40")
	}
	label, anchor := path, ""
	if line > 0 {
		label += fmt.Sprintf(":%d", line)
		anchor = fmt.Sprintf("#L%d", line)
	}
	code := reportCode(label)
	if root != "" {
		if link := reportLink(code, root+strings.Join(parts, "/")+anchor); link != "" {
			return link
		}
	}
	return code
}

// Use the same ordered locations as the native check. Do not copy annotation
// messages or scanner-provided URLs into a public comment.
func reportFileLinks(root string, annotations []CheckRunAnnotation, budget int) string {
	if root == "" || len(annotations) == 0 || budget < 256 {
		return ""
	}
	const open = "<details><summary>Files to review at this commit</summary>\n\n"
	const close = "\n</details>\n\n"
	var b strings.Builder
	seen := make(map[string]bool)
	for _, annotation := range annotations {
		if len(seen) == maxActions {
			break
		}
		loc := reportLocation(root, annotation.Path, annotation.StartLine)
		if !strings.HasPrefix(loc, "[") || seen[loc] {
			continue
		}
		if len(open)+b.Len()+len(loc)+3+len(close) > budget {
			break
		}
		seen[loc] = true
		b.WriteString("- " + loc + "\n")
	}
	if b.Len() == 0 {
		return ""
	}
	return open + b.String() + close
}
