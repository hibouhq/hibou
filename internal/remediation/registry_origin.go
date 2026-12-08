package remediation

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
)

const (
	publicNPMOrigin   = "https://registry.npmjs.org"
	publicMavenOrigin = "https://repo.maven.apache.org/maven2"
	publicPyPIOrigin  = "https://pypi.org/simple"
)

// CanonicalRegistryOrigin normalizes an HTTPS registry origin URL by lowercasing
// scheme and host, stripping default port 443 and trailing slashes, and
// rejecting credentials, queries, fragments, or unclean paths.
func CanonicalRegistryOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\x00\r\n\t ") {
		return "", errors.New("registry URL must be a clean HTTPS URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
		strings.Contains(u.Path, "..") ||
		(path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") && u.Path != "" && u.Path != "/") {
		return "", errors.New("registry URL must be a clean HTTPS URL without credentials, query, or fragment")
	}
	host := canonicalHostPort(u)
	cleanPath := strings.TrimSuffix(u.Path, "/")
	return "https://" + host + cleanPath, nil
}

func canonicalHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "443" {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

func sanitizedURLLabel(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "<invalid URL>"
	}
	return strings.ToLower(u.Scheme) + "://" + canonicalHostPort(u) + u.Path
}

func isLoopbackHostname(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// MatchApprovedOrigin matches a candidate package/registry URL against an
// allowlist of canonical registry origins using exact host matching and
// longest clean path-prefix matching.
func MatchApprovedOrigin(rawURL string, allowedOrigins []string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.Contains(u.Path, "..") {
		return "", false
	}
	uHost := canonicalHostPort(u)
	uPath := strings.TrimSuffix(u.Path, "/")
	bestOrigin := ""
	bestLen := -1
	for _, allowed := range allowedOrigins {
		normAllowed, err := CanonicalRegistryOrigin(allowed)
		if err != nil {
			continue
		}
		base, err := url.Parse(normAllowed)
		if err != nil || canonicalHostPort(base) != uHost {
			continue
		}
		basePath := strings.TrimSuffix(base.Path, "/")
		if basePath == "" || uPath == basePath || strings.HasPrefix(uPath, basePath+"/") {
			if len(basePath) > bestLen {
				bestLen = len(basePath)
				bestOrigin = normAllowed
			}
		}
	}
	return bestOrigin, bestLen >= 0
}

func resolveExactApprovedOrigin(raw string, allowedOrigins []string) (string, bool) {
	norm, err := CanonicalRegistryOrigin(raw)
	if err != nil {
		return "", false
	}
	for _, allowed := range allowedOrigins {
		normAllowed, err := CanonicalRegistryOrigin(allowed)
		if err == nil && norm == normAllowed {
			return normAllowed, true
		}
	}
	return "", false
}

// InspectManagedNPMControls inspects module and ancestor .npmrc/.yarnrc files.
// .yarnrc and .yarnrc.yml are always rejected. .npmrc files are accepted only
// when allowedOrigins is non-empty and every directive in every ancestor .npmrc
// is a plain registry=<approved-origin> setting without credentials, scopes,
// CA/proxy overrides, or variable interpolation. Nearest .npmrc wins.
func InspectManagedNPMControls(manifest string, files map[string][]byte, allowedOrigins []string) (string, string) {
	module := path.Dir(manifest)
	nearestOrigin := ""
	for dir := module; ; dir = path.Dir(dir) {
		for _, yarn := range []string{".yarnrc", ".yarnrc.yml"} {
			candidate := path.Join(dir, yarn)
			if _, exists := files[candidate]; exists {
				return "", "Managed npm profile does not support ancestor registry control " + candidate
			}
		}
		npmrcPath := path.Join(dir, ".npmrc")
		if data, exists := files[npmrcPath]; exists {
			if len(allowedOrigins) == 0 {
				return "", "Managed npm profile does not support ancestor registry control " + npmrcPath
			}
			origin, err := validateSafeNPMRC(data, allowedOrigins)
			if err != nil {
				return "", fmt.Sprintf("Managed npm profile rejected %s: %v", npmrcPath, err)
			}
			if nearestOrigin == "" && origin != "" {
				nearestOrigin = origin
			}
		}
		if dir == "." {
			break
		}
	}
	return nearestOrigin, ""
}

func validateSafeNPMRC(data []byte, allowedOrigins []string) (string, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	declaredOrigin := ""
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.Contains(line, "${") {
			return "", errors.New("environment interpolation is unsupported in .npmrc")
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "registry") {
			return "", errors.New("only plain registry= entries matching an approved mirror are permitted in .npmrc")
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = strings.TrimSpace(val[1 : len(val)-1])
		}
		matched, approved := resolveExactApprovedOrigin(val, allowedOrigins)
		if !approved {
			return "", fmt.Errorf("registry %s is not in the operator-approved npm allowlist", sanitizedURLLabel(val))
		}
		if declaredOrigin != "" && declaredOrigin != matched {
			return "", errors.New("conflicting registry= declarations in .npmrc")
		}
		declaredOrigin = matched
	}
	return declaredOrigin, nil
}

// DetectNPMRegistryOrigin resolves the authoritative npm registry origin for a
// module from its package-lock.json (and safe .npmrc). Fallback only applies to
// empty lockfiles and never overrides a populated lockfile.
func DetectNPMRegistryOrigin(lockData []byte, allowedOrigins []string, npmrcOrigin, fallbackOrigin string) (string, error) {
	if len(allowedOrigins) == 0 {
		return "", errors.New("no approved npm registries are configured")
	}
	var lock npmLock
	if err := json.Unmarshal(lockData, &lock); err != nil {
		return "", fmt.Errorf("parse package-lock.json: %w", err)
	}
	if _, exists := lock.Packages[""]; lock.LockfileVersion != 3 || !exists {
		return "", errors.New("only npm package-lock format 3 is validated by this adapter")
	}
	detected := ""
	for loc, p := range lock.Packages {
		if loc == "" {
			continue
		}
		if strings.TrimSpace(p.Resolved) == "" {
			return "", fmt.Errorf("locked package %s lacks a resolved registry URL", loc)
		}
		matched, ok := MatchApprovedOrigin(p.Resolved, allowedOrigins)
		if !ok {
			return "", fmt.Errorf("locked dependency %s uses unapproved registry %s", loc, sanitizedURLLabel(p.Resolved))
		}
		if detected != "" && detected != matched {
			return "", fmt.Errorf("package-lock.json mixes multiple registries (%s and %s)", detected, matched)
		}
		detected = matched
	}
	if detected != "" {
		if npmrcOrigin != "" && npmrcOrigin != detected {
			return "", fmt.Errorf(".npmrc registry %s conflicts with package-lock.json origin %s", npmrcOrigin, detected)
		}
		return detected, nil
	}
	if npmrcOrigin != "" {
		return npmrcOrigin, nil
	}
	return pickUnpinnedFallbackOrigin("npm", allowedOrigins, fallbackOrigin, publicNPMOrigin)
}

func pickUnpinnedFallbackOrigin(eco string, allowedOrigins []string, fallbackOrigin, canonicalPublic string) (string, error) {
	if strings.TrimSpace(fallbackOrigin) != "" {
		matched, ok := resolveExactApprovedOrigin(fallbackOrigin, allowedOrigins)
		if !ok {
			return "", fmt.Errorf("selected fallback %s registry %s is not in the operator-approved allowlist", eco, sanitizedURLLabel(fallbackOrigin))
		}
		return matched, nil
	}
	if slices.Contains(allowedOrigins, canonicalPublic) && len(allowedOrigins) == 1 {
		return canonicalPublic, nil
	}
	if len(allowedOrigins) == 1 {
		return allowedOrigins[0], nil
	}
	if canonicalPublic != "" && slices.Contains(allowedOrigins, canonicalPublic) {
		return canonicalPublic, nil
	}
	return "", fmt.Errorf("multiple approved %s registries are configured and repository does not declare one; choose a manual fallback registry", eco)
}

func canonicalMavenRepoOrigin(raw string) (string, error) {
	norm, err := CanonicalRegistryOrigin(raw)
	if err != nil {
		return "", err
	}
	if norm == "https://repo1.maven.apache.org/maven2" {
		return publicMavenOrigin, nil
	}
	return norm, nil
}

// DetectMavenRegistryOrigin determines the approved Maven registry origin from
// pom.xml <repositories> or an explicit fallback when none are declared.
func DetectMavenRegistryOrigin(pomData []byte, allowedOrigins []string, fallbackOrigin string) (string, error) {
	if len(allowedOrigins) == 0 {
		return "", errors.New("no approved Maven registries are configured")
	}
	var doc mavenXMLDoc
	if err := xml.Unmarshal(pomData, &doc); err != nil {
		return "", fmt.Errorf("parse pom.xml: %w", err)
	}
	declared := ""
	for _, repo := range append(slices.Clone(doc.Repositories), doc.PluginRepositories...) {
		rawURL := strings.TrimSpace(repo.URL)
		if rawURL == "" {
			continue
		}
		norm, err := canonicalMavenRepoOrigin(rawURL)
		if err != nil {
			return "", fmt.Errorf("custom Maven repository %q is unsupported for remediation", sanitizedURLLabel(rawURL))
		}
		matched, ok := resolveExactApprovedOrigin(norm, allowedOrigins)
		if !ok {
			return "", fmt.Errorf("custom Maven repository %s is not in the operator-approved allowlist", sanitizedURLLabel(rawURL))
		}
		if declared != "" && declared != matched {
			return "", fmt.Errorf("pom.xml mixes multiple Maven repositories (%s and %s)", declared, matched)
		}
		declared = matched
	}
	if declared != "" {
		return declared, nil
	}
	if strings.TrimSpace(fallbackOrigin) != "" {
		normFallback, err := canonicalMavenRepoOrigin(fallbackOrigin)
		if err != nil {
			return "", err
		}
		fallbackOrigin = normFallback
	}
	return pickUnpinnedFallbackOrigin("maven", allowedOrigins, fallbackOrigin, publicMavenOrigin)
}

func parsePythonIndexLine(line string) (rawURL string, isIndex bool, err error) {
	switch {
	case line == "-i" || line == "--index-url":
		return "", true, fmt.Errorf("requirements index flag %q requires a URL", line)
	case strings.HasPrefix(line, "-i ") || strings.HasPrefix(line, "-i\t"):
		return strings.TrimSpace(strings.TrimPrefix(line, "-i")), true, nil
	case strings.HasPrefix(line, "--index-url="):
		return strings.TrimSpace(strings.TrimPrefix(line, "--index-url=")), true, nil
	case strings.HasPrefix(line, "--index-url ") || strings.HasPrefix(line, "--index-url\t"):
		return strings.TrimSpace(strings.TrimPrefix(line, "--index-url")), true, nil
	case strings.HasPrefix(line, "-"):
		return "", false, fmt.Errorf("unsupported pip directive in requirements file: %q", line)
	default:
		return "", false, nil
	}
}

// DetectPythonRegistryOrigin determines the approved PyPI index URL from a
// single -i/--index-url directive or an explicit fallback when none is declared.
func DetectPythonRegistryOrigin(reqData []byte, allowedOrigins []string, fallbackOrigin string) (string, error) {
	if len(allowedOrigins) == 0 {
		return "", errors.New("no approved PyPI registries are configured")
	}
	declared := ""
	lines := strings.Split(strings.ReplaceAll(string(reqData), "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if hashIdx := strings.Index(line, "#"); hashIdx >= 0 {
			line = strings.TrimSpace(line[:hashIdx])
		}
		rawURL, isIndex, err := parsePythonIndexLine(line)
		if err != nil {
			return "", err
		}
		if !isIndex {
			continue
		}
		if strings.TrimSpace(rawURL) == "" {
			return "", errors.New("requirements --index-url directive requires a URL")
		}
		matched, ok := resolveExactApprovedOrigin(rawURL, allowedOrigins)
		if !ok {
			return "", fmt.Errorf("requirements index URL %s is not in the operator-approved allowlist", sanitizedURLLabel(rawURL))
		}
		if declared != "" && declared != matched {
			return "", fmt.Errorf("requirements file mixes multiple index URLs (%s and %s)", declared, matched)
		}
		declared = matched
	}
	if declared != "" {
		return declared, nil
	}
	return pickUnpinnedFallbackOrigin("pypi", allowedOrigins, fallbackOrigin, publicPyPIOrigin)
}

func verifyNPMLockfileOriginsPreserved(beforeLock, afterLock []byte, expectedOrigin string) error {
	origin := strings.TrimSpace(expectedOrigin)
	if origin == "" {
		origin = publicNPMOrigin
	}
	normOrigin, err := CanonicalRegistryOrigin(origin)
	if err != nil {
		return fmt.Errorf("invalid expected npm registry origin: %w", err)
	}
	expectedURL, err := url.Parse(normOrigin)
	if err != nil {
		return fmt.Errorf("invalid expected npm registry origin: %w", err)
	}
	allowLoopbackOrigin := isLoopbackHostname(expectedURL.Hostname())
	var before, after npmLock
	if err := json.Unmarshal(beforeLock, &before); err != nil {
		return fmt.Errorf("parse baseline package-lock.json: %w", err)
	}
	if err := json.Unmarshal(afterLock, &after); err != nil {
		return fmt.Errorf("parse candidate package-lock.json: %w", err)
	}
	if _, ok := before.Packages[""]; before.LockfileVersion != 3 || !ok {
		return errors.New("baseline package-lock.json must use lockfileVersion 3")
	}
	if _, ok := after.Packages[""]; after.LockfileVersion != 3 || !ok {
		return errors.New("candidate package-lock.json must use lockfileVersion 3")
	}
	for loc, p := range before.Packages {
		if loc == "" {
			continue
		}
		parsed, err := url.Parse(strings.TrimSpace(p.Resolved))
		if err != nil || !approvedNPMLocation(parsed, normOrigin) {
			return fmt.Errorf("baseline package %s does not match approved origin %s", loc, normOrigin)
		}
	}
	for loc, p := range after.Packages {
		if loc == "" {
			continue
		}
		parsed, err := url.Parse(strings.TrimSpace(p.Resolved))
		if err != nil || (!allowLoopbackOrigin && isLoopbackHostname(parsed.Hostname())) || !approvedNPMLocation(parsed, normOrigin) || !validIntegrity(p.Integrity) {
			return fmt.Errorf("candidate package %s changed registry host/base or integrity away from %s", loc, normOrigin)
		}
	}
	return nil
}
