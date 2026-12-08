package remediation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"deps.dev/util/resolve"
	"deps.dev/util/semver"
	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/clients/resolution"
	purl "github.com/package-url/packageurl-go"
	"github.com/tidwall/sjson"

	"github.com/hibouhq/hibou/internal/version"
)

var npmPackageName = regexp.MustCompile(`^(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$`)

func validNPMName(name string) bool { return len(name) <= 214 && npmPackageName.MatchString(name) }

var sjsonKeyEscaper = strings.NewReplacer(
	"\\", "\\\\",
	".", "\\.",
	":", "\\:",
	"*", "\\*",
	"?", "\\?",
	"@", "\\@",
	"|", "\\|",
	"#", "\\#",
)

func escapeSJSONKey(key string) string { return sjsonKeyEscaper.Replace(key) }

// checkedNPMMetadata validates tarball origins in npm packument/version JSON
// and rewrites dist.tarball URLs onto the local registry proxy (preserving
// path) so native npm never bypasses the proxy to fetch tarballs directly.
func checkedNPMMetadata(data []byte, proxyBaseURL string) ([]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if versions, ok := document["versions"]; ok {
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(versions, &entries); err != nil {
			return nil, err
		}
		for version, entry := range entries {
			checked, err := checkedNPMVersion(entry, proxyBaseURL)
			if err != nil {
				return nil, err
			}
			entries[version] = checked
		}
		encoded, err := json.Marshal(entries)
		if err != nil {
			return nil, err
		}
		document["versions"] = encoded
		return json.Marshal(document)
	}
	return checkedNPMVersion(data, proxyBaseURL)
}

func checkedNPMVersion(data []byte, proxyBaseURL string) ([]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if raw, ok := document["dist"]; ok {
		var dist map[string]json.RawMessage
		if err := json.Unmarshal(raw, &dist); err != nil {
			return nil, err
		}
		if encoded, ok := dist["tarball"]; ok {
			var location string
			if err := json.Unmarshal(encoded, &location); err != nil {
				return nil, err
			}
			u, err := url.Parse(location)
			if err != nil || u.Host != "registry.npmjs.org" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
				return nil, errors.New("registry tarball redirects outside the approved profile")
			}
			if proxyBaseURL != "" {
				tarPath := strings.TrimPrefix(u.EscapedPath(), "/")
				dist["tarball"], err = json.Marshal(strings.TrimSuffix(proxyBaseURL, "/") + "/" + tarPath)
			} else {
				u.Scheme = "https"
				dist["tarball"], err = json.Marshal(u.String())
			}
			if err != nil {
				return nil, err
			}
		}
		encoded, err := json.Marshal(dist)
		if err != nil {
			return nil, err
		}
		document["dist"] = encoded
	}
	return json.Marshal(document)
}

type namespaceGuardResolver struct {
	resolve.Client
	match   MatchPackages
	mu      sync.Mutex
	checked map[string]bool
}

func (c *namespaceGuardResolver) check(ctx context.Context, key resolve.PackageKey) error {
	if key.System != resolve.NPM || !validNPMName(key.Name) {
		return errors.New("unsupported registry ecosystem")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.checked[key.Name] {
		return nil
	}
	p, err := purl.FromString("pkg:npm/" + key.Name + "@0.0.0")
	if err != nil {
		return err
	}
	if _, err := checkedMatches(ctx, c.match, []string{p.ToString()}); err != nil {
		return fmt.Errorf("registry namespace approval: %w", err)
	}
	c.checked[key.Name] = true
	return nil
}

func (c *namespaceGuardResolver) Version(ctx context.Context, k resolve.VersionKey) (resolve.Version, error) {
	if err := c.check(ctx, k.PackageKey); err != nil {
		return resolve.Version{}, err
	}
	return c.Client.Version(ctx, k)
}
func (c *namespaceGuardResolver) Versions(ctx context.Context, k resolve.PackageKey) ([]resolve.Version, error) {
	if err := c.check(ctx, k); err != nil {
		return nil, err
	}
	return c.Client.Versions(ctx, k)
}
func (c *namespaceGuardResolver) Requirements(ctx context.Context, k resolve.VersionKey) ([]resolve.RequirementVersion, error) {
	if err := c.check(ctx, k.PackageKey); err != nil {
		return nil, err
	}
	return c.Client.Requirements(ctx, k)
}
func (c *namespaceGuardResolver) MatchingVersions(ctx context.Context, k resolve.VersionKey) ([]resolve.Version, error) {
	if err := c.check(ctx, k.PackageKey); err != nil {
		return nil, err
	}
	return c.Client.MatchingVersions(ctx, k)
}

// npmRegistryProxy is job-scoped, not a persistent IDE daemon. It applies the
// same namespace gate to native npm requests as to SCALIBR metadata lookups.
type npmRegistryProxy struct {
	URL     string
	prefix  string
	handler http.Handler
	server  *http.Server
	cleanup func()
	mu      sync.Mutex
	failure error
}

func newNPMProxyHandler(ctx context.Context, prefix, proxyBaseURL string, match MatchPackages, upstream *http.Client) (*npmRegistryProxy, error) {
	p := &npmRegistryProxy{URL: proxyBaseURL, prefix: prefix}
	guard := &namespaceGuardResolver{match: match, checked: map[string]bool{}}
	client := upstream
	var transport *http.Transport
	if client == nil {
		transport = &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			DialContext:       (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout: 10 * time.Second, MaxIdleConnsPerHost: 4,
		}
		client = &http.Client{
			Transport: transport, Timeout: 2 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("registry redirects are not approved") },
		}
	}
	p.cleanup = func() {
		if transport != nil {
			transport.CloseIdleConnections()
		}
	}
	recordFailure := func(err error) {
		if err == nil {
			return
		}
		p.mu.Lock()
		if p.failure == nil {
			p.failure = err
		}
		p.mu.Unlock()
	}
	p.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		requestPath := "/" + strings.TrimPrefix(r.URL.Path, prefix)
		escapedPath := "/" + strings.TrimPrefix(r.URL.EscapedPath(), prefix)
		fail := func(err error, code int, fatal bool) {
			if fatal {
				recordFailure(err)
			}
			http.Error(w, "registry request could not be approved", code)
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			fail(errors.New("unexpected registry method"), http.StatusMethodNotAllowed, true)
			return
		}
		if r.URL.IsAbs() || len(r.URL.Path) > 4096 || len(r.URL.RawQuery) > 4096 {
			fail(errors.New("invalid registry request"), http.StatusBadRequest, true)
			return
		}
		segments := strings.Split(strings.Trim(requestPath, "/"), "/")
		if len(segments) == 0 || segments[0] == "" || strings.HasPrefix(segments[0], "-") {
			fail(errors.New("unsupported registry request"), http.StatusBadRequest, true)
			return
		}
		for _, s := range segments {
			if s == "." || s == ".." || strings.ContainsAny(s, "\\\x00\r\n") {
				fail(errors.New("invalid registry path"), http.StatusBadRequest, true)
				return
			}
		}
		name := segments[0]
		if strings.HasPrefix(name, "@") {
			if len(segments) < 2 {
				fail(errors.New("incomplete scoped package"), http.StatusBadRequest, true)
				return
			}
			name += "/" + segments[1]
		}
		requestCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		stop := context.AfterFunc(r.Context(), cancel)
		defer stop()
		defer cancel()
		if err := guard.check(requestCtx, resolve.PackageKey{System: resolve.NPM, Name: name}); err != nil {
			fail(err, http.StatusForbidden, true)
			return
		}
		target := &url.URL{Scheme: "https", Host: "registry.npmjs.org", Path: requestPath, RawPath: escapedPath, RawQuery: r.URL.RawQuery}
		req, err := http.NewRequestWithContext(requestCtx, r.Method, target.String(), nil)
		if err != nil {
			fail(err, http.StatusBadRequest, true)
			return
		}
		req.Header.Set("User-Agent", "hibou/"+version.Version)
		if !strings.Contains(requestPath, "/-/") {
			req.Header.Set("Accept", "application/vnd.npm.install-v1+json")
		}
		// #nosec G704 -- fixed HTTPS registry origin, no redirects or forwarded credentials; only the approved package path varies.
		resp, err := client.Do(req)
		if err != nil {
			fail(err, http.StatusBadGateway, true)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		if resp.StatusCode != http.StatusOK {
			http.Error(w, "registry metadata or package unavailable", http.StatusBadGateway)
			return
		}
		if r.Method == http.MethodHead {
			if ct := resp.Header.Get("Content-Type"); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if !strings.Contains(requestPath, "/-/") {
			data, err := io.ReadAll(io.LimitReader(resp.Body, MaxInputBytes+1))
			if err != nil || len(data) > MaxInputBytes {
				fail(errors.New("registry metadata exceeds the profile limit"), http.StatusBadGateway, true)
				return
			}
			data, err = checkedNPMMetadata(data, p.URL)
			if err != nil {
				fail(err, http.StatusBadGateway, true)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write(data); err != nil {
				recordFailure(err)
			}
			return
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(http.StatusOK)
		const tarballLimit = int64(128 << 20)
		n, err := io.Copy(w, io.LimitReader(resp.Body, tarballLimit+1))
		if err != nil {
			recordFailure(err)
		} else if n > tarballLimit {
			recordFailure(errors.New("registry response exceeds the profile limit"))
		}
	})
	return p, nil
}

func startNPMProxyWithClient(ctx context.Context, match MatchPackages, upstream *http.Client) (*npmRegistryProxy, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	prefix := "/" + rand.Text() + "/"
	proxyURL := "http://" + listener.Addr().String() + prefix
	p, err := newNPMProxyHandler(ctx, prefix, proxyURL, match, upstream)
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	p.server = &http.Server{
		Handler: p.handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 5 * time.Minute, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	go func() {
		if err := p.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.mu.Lock()
			if p.failure == nil {
				p.failure = err
			}
			p.mu.Unlock()
		}
		p.cleanup()
	}()
	return p, nil
}

func (p *npmRegistryProxy) close() error {
	var err error
	if p.server != nil {
		err = p.server.Close()
	} else if p.cleanup != nil {
		p.cleanup()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return errors.Join(err, p.failure)
}

type UpstreamRegistryConfig struct {
	URL         string
	CAFile      string
	TokenFile   string
	AllowPublic bool
}

// NewUpstreamRegistryClient builds an HTTPS-only client pinned to one
// operator-approved upstream registry (such as a Maven or PyPI mirror, or a
// canonical public registry when AllowPublic is true). It attaches controller-
// local CA roots and bearer tokens, and disables external redirects.
func NewUpstreamRegistryClient(cfg UpstreamRegistryConfig) (*http.Client, error) {
	base, err := url.Parse(strings.TrimSpace(cfg.URL))
	isPublicHost := err == nil && (strings.EqualFold(base.Hostname(), "registry.npmjs.org") ||
		strings.EqualFold(base.Hostname(), "repo.maven.apache.org") ||
		strings.EqualFold(base.Hostname(), "repo1.maven.apache.org") ||
		strings.EqualFold(base.Hostname(), "pypi.org"))
	if err != nil || !strings.EqualFold(base.Scheme, "https") || base.Host == "" || base.User != nil ||
		base.RawQuery != "" || base.Fragment != "" || base.Opaque != "" || strings.Contains(base.Path, "..") ||
		(!cfg.AllowPublic && isPublicHost) ||
		strings.EqualFold(base.Hostname(), "files.pythonhosted.org") ||
		(path.Clean(base.Path) != strings.TrimSuffix(base.Path, "/") && base.Path != "" && base.Path != "/") {
		return nil, errors.New("an approved HTTPS upstream registry origin/path is required")
	}
	roots, err := loadRegistryRoots(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	var proxyFn func(*http.Request) (*url.URL, error)
	if cfg.AllowPublic && isPublicHost {
		proxyFn = http.ProxyFromEnvironment
	}
	transport := &http.Transport{
		Proxy: proxyFn, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 4,
	}
	redirectCheck := refuseJobRedirect
	if cfg.AllowPublic && isPublicHost {
		redirectCheck = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") ||
				req.URL.User != nil || canonicalHostPort(req.URL) != canonicalHostPort(base) {
				return errors.New("upstream registry redirect left approved host")
			}
			return nil
		}
	}
	return &http.Client{
		Transport:     &pinnedUpstreamTransport{base: base, tokenFile: cfg.TokenFile, transport: transport},
		Timeout:       2 * time.Minute,
		CheckRedirect: redirectCheck,
	}, nil
}

func loadRegistryRoots(caFile string) (*x509.CertPool, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if caFile != "" {
		ca, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(ca) {
			return nil, errors.New("registry CA bundle contains no certificates")
		}
	}
	return roots, nil
}

func readRegistryBearerToken(tokenFile string) (string, error) {
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(token))
	if value == "" || len(value) > 4096 || strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("invalid registry bearer credential")
	}
	return value, nil
}

type pinnedUpstreamTransport struct {
	base      *url.URL
	tokenFile string
	transport http.RoundTripper
}

func (t *pinnedUpstreamTransport) CloseIdleConnections() {
	if transport, ok := t.transport.(interface{ CloseIdleConnections() }); ok {
		transport.CloseIdleConnections()
	}
}

func (t *pinnedUpstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") || req.URL.User != nil ||
		canonicalHostPort(req.URL) != canonicalHostPort(t.base) ||
		(req.Method != http.MethodGet && req.Method != http.MethodHead) {
		return nil, errors.New("only canonical read-only requests to the approved registry host are permitted")
	}
	clone := req.Clone(req.Context())
	clone.Header = make(http.Header)
	if accept := req.Header.Get("Accept"); accept != "" && len(accept) <= 256 {
		clone.Header.Set("Accept", accept)
	}
	clone.Header.Set("User-Agent", "hibou/"+version.Version)
	if t.tokenFile != "" {
		token, err := readRegistryBearerToken(t.tokenFile)
		if err != nil {
			return nil, err
		}
		clone.Header.Set("Authorization", "Bearer "+token)
	}
	return t.transport.RoundTrip(clone)
}

type NPMMirrorConfig struct {
	URL         string
	CAFile      string
	TokenFile   string
	AllowPublic bool
}

// NewNPMMirrorClient preserves npm identities while acquiring metadata/archives
// only from one operator-approved HTTPS mirror (or registry.npmjs.org when
// AllowPublic is true). It never follows external redirects.
func NewNPMMirrorClient(cfg NPMMirrorConfig) (*http.Client, error) {
	base, err := url.Parse(cfg.URL)
	isPublicNPMHost := err == nil && strings.EqualFold(base.Hostname(), "registry.npmjs.org")
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil ||
		base.RawQuery != "" || base.Fragment != "" ||
		(!cfg.AllowPublic && isPublicNPMHost) ||
		(isPublicNPMHost && ((base.Path != "" && base.Path != "/") || (base.Port() != "" && base.Port() != "443"))) ||
		path.Clean(base.Path) != strings.TrimSuffix(base.Path, "/") && base.Path != "" && base.Path != "/" {
		return nil, errors.New("an approved HTTPS npm mirror origin/path is required")
	}
	roots, err := loadRegistryRoots(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	var proxyFn func(*http.Request) (*url.URL, error)
	if cfg.AllowPublic && isPublicNPMHost {
		proxyFn = http.ProxyFromEnvironment
	}
	transport := &http.Transport{
		Proxy: proxyFn, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 4,
	}
	return &http.Client{
		Transport: &npmMirrorTransport{base: base, tokenFile: cfg.TokenFile, transport: transport},
		Timeout:   2 * time.Minute, CheckRedirect: refuseJobRedirect,
	}, nil
}

type npmMirrorTransport struct {
	base      *url.URL
	tokenFile string
	transport http.RoundTripper
}

func (t *npmMirrorTransport) CloseIdleConnections() {
	if transport, ok := t.transport.(interface{ CloseIdleConnections() }); ok {
		transport.CloseIdleConnections()
	}
}

func (t *npmMirrorTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "registry.npmjs.org" || req.URL.User != nil ||
		(req.Method != http.MethodGet && req.Method != http.MethodHead) {
		return nil, errors.New("only canonical read-only npm identities may use the mirror")
	}
	clone := req.Clone(req.Context())
	target := *t.base
	target.Path = strings.TrimSuffix(target.Path, "/") + req.URL.Path
	if escaped := req.URL.EscapedPath(); escaped != "" && escaped != req.URL.Path {
		target.RawPath = strings.TrimSuffix(t.base.EscapedPath(), "/") + escaped
	} else {
		target.RawPath = ""
	}
	target.RawQuery = req.URL.RawQuery
	clone.URL, clone.Host = &target, target.Host
	clone.Header = make(http.Header)
	if !strings.Contains(req.URL.Path, "/-/") {
		clone.Header.Set("Accept", "application/vnd.npm.install-v1+json")
	}
	if t.tokenFile != "" {
		token, err := os.ReadFile(t.tokenFile)
		if err != nil {
			return nil, err
		}
		value := strings.TrimSpace(string(token))
		if value == "" || len(value) > 4096 || strings.ContainsAny(value, "\r\n\x00") {
			return nil, errors.New("invalid npm mirror bearer credential")
		}
		clone.Header.Set("Authorization", "Bearer "+value)
	}
	resp, err := t.transport.RoundTrip(clone)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || req.Method == http.MethodHead || strings.Contains(req.URL.Path, "/-/") {
		return resp, nil
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxInputBytes+1))
	closeErr := resp.Body.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	if len(data) > MaxInputBytes {
		return nil, errors.New("npm mirror metadata exceeds the profile limit")
	}
	data, err = normalizeMirrorMetadata(data, t.base)
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	resp.Header.Del("Content-Length")
	resp.Header.Del("Content-Encoding")
	return resp, nil
}

func normalizeMirrorMetadata(data []byte, base *url.URL) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if raw, ok := doc["versions"]; ok {
		var versions map[string]json.RawMessage
		if err := json.Unmarshal(raw, &versions); err != nil {
			return nil, err
		}
		for version, entry := range versions {
			normalized, err := normalizeMirrorMetadata(entry, base)
			if err != nil {
				return nil, err
			}
			versions[version] = normalized
		}
		encoded, err := json.Marshal(versions)
		if err != nil {
			return nil, err
		}
		doc["versions"] = encoded
	}
	if raw, ok := doc["dist"]; ok {
		var dist map[string]json.RawMessage
		if err := json.Unmarshal(raw, &dist); err != nil {
			return nil, err
		}
		if encoded, ok := dist["tarball"]; ok {
			var location string
			if err := json.Unmarshal(encoded, &location); err != nil {
				return nil, err
			}
			u, err := url.Parse(location)
			if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return nil, errors.New("invalid npm mirror archive location")
			}
			prefix := strings.TrimSuffix(base.Path, "/") + "/"
			switch {
			case u.Scheme == "https" && u.Host == base.Host && strings.HasPrefix(u.Path, prefix):
				rawTail := strings.TrimPrefix(u.EscapedPath(), strings.TrimSuffix(base.EscapedPath(), "/")+"/")
				u.Scheme, u.Host = "https", "registry.npmjs.org"
				u.Path = "/" + strings.TrimPrefix(u.Path, prefix)
				if rawTail != "" && "/"+rawTail != u.Path {
					u.RawPath = "/" + rawTail
				} else {
					u.RawPath = ""
				}
			case u.Host == "registry.npmjs.org" && (u.Scheme == "http" || u.Scheme == "https"):
				u.Scheme = "https"
			default:
				return nil, errors.New("npm mirror returned an archive outside the approved origin/path")
			}
			dist["tarball"], err = json.Marshal(u.String())
			if err != nil {
				return nil, err
			}
		}
		encoded, err := json.Marshal(dist)
		if err != nil {
			return nil, err
		}
		doc["dist"] = encoded
	}
	return json.Marshal(doc)
}

func publicNPMConfigAllowed(directory string) error {
	for _, name := range []string{"npm_config_registry", "NPM_CONFIG_REGISTRY"} {
		if os.Getenv(name) != "" {
			return errors.New("registry environment override needs an approved profile")
		}
	}
	config, err := datasource.LoadNPMRegistryConfig(directory)
	if err != nil {
		return err
	}
	if len(config.ScopeURLs) != 1 || strings.TrimRight(config.ScopeURLs[""], "/") != "https://registry.npmjs.org" {
		return errors.New("custom registries require a separately approved profile; no public fallback was attempted")
	}
	return nil
}

var npmEnvMu sync.Mutex

func publicNPMResolver(ctx context.Context, match MatchPackages, registryClient *http.Client) (resolve.Client, func() error, error) {
	dir, err := os.MkdirTemp("", "hibou-npm-registry-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	if registryClient == nil {
		if err := publicNPMConfigAllowed(dir); err != nil {
			cleanup()
			return nil, nil, err
		}
	}
	proxy, err := startNPMProxyWithClient(ctx, match, registryClient)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, ".npmrc"), []byte("registry="+proxy.URL+"\n"), 0o600); err != nil {
		_ = proxy.close()
		cleanup()
		return nil, nil, err
	}
	client, err := loadIsolatedNPMRegistryClient(dir, proxy.URL)
	if err != nil {
		_ = proxy.close()
		cleanup()
		return nil, nil, err
	}
	return client, func() error { err := proxy.close(); cleanup(); return err }, nil
}

func loadIsolatedNPMRegistryClient(dir, registryURL string) (resolve.Client, error) {
	npmEnvMu.Lock()
	defer npmEnvMu.Unlock()
	restore := make(map[string]*string)
	save := func(k string) {
		if v, ok := os.LookupEnv(k); ok {
			copyVal := v
			restore[k] = &copyVal
		} else {
			restore[k] = nil
		}
	}
	for _, k := range []string{"HOME", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG", "NPM_CONFIG_REGISTRY", "npm_config_registry"} {
		save(k)
	}
	defer func() {
		for k, v := range restore {
			if v == nil {
				_ = os.Unsetenv(k)
			} else {
				_ = os.Setenv(k, *v)
			}
		}
	}()
	_ = os.Setenv("HOME", dir)
	_ = os.Setenv("NPM_CONFIG_USERCONFIG", filepath.Join(dir, ".npmrc"))
	_ = os.Setenv("NPM_CONFIG_GLOBALCONFIG", os.DevNull)
	_ = os.Setenv("NPM_CONFIG_REGISTRY", registryURL)
	_ = os.Unsetenv("npm_config_registry")
	return resolution.NewNPMRegistryClient(dir)
}

func approvedNPMLocation(location *url.URL, origin string) bool {
	if location == nil || !strings.EqualFold(location.Scheme, "https") || location.User != nil ||
		location.RawQuery != "" || location.Fragment != "" || location.Opaque != "" || strings.Contains(location.Path, "..") {
		return false
	}
	locHost := canonicalHostPort(location)
	target := strings.TrimSpace(origin)
	if target == "" {
		return locHost == "registry.npmjs.org"
	}
	base, err := url.Parse(target)
	if err != nil || !strings.EqualFold(base.Scheme, "https") || base.Hostname() == "" || base.User != nil {
		return false
	}
	if locHost != canonicalHostPort(base) {
		return false
	}
	basePath := strings.TrimSuffix(base.Path, "/")
	if basePath == "" {
		return true
	}
	locPath := strings.TrimSuffix(location.Path, "/")
	return locPath == basePath || strings.HasPrefix(locPath, basePath+"/")
}

func canonicalizeProxyLocations(root string, u Unit, registry, origin string) error {
	if origin == "" {
		origin = publicNPMOrigin + "/"
	}
	return rewriteNPMLocations(root, u.Lockfile, []string{registry}, origin)
}

func rewriteNPMLocations(root, lockfile string, sources []string, destination string) error {
	fsRoot, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer fsRoot.Close()
	data, err := fsRoot.ReadFile(lockfile)
	if err != nil {
		return err
	}
	var lock npmLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return err
	}
	for location, p := range lock.Packages {
		if location == "" {
			continue
		}
		for _, source := range sources {
			if source == "" {
				continue
			}
			prefix := strings.TrimSuffix(source, "/") + "/"
			if strings.HasPrefix(p.Resolved, prefix) {
				updated, err := sjson.SetBytes(data, "packages."+escapeSJSONKey(location)+".resolved", strings.TrimSuffix(destination, "/")+"/"+strings.TrimPrefix(p.Resolved, prefix))
				if err != nil {
					return err
				}
				data = updated
				break
			}
		}
	}
	return fsRoot.WriteFile(lockfile, data, 0o600)
}

// ManagedBrokerOptions configures which ecosystem proxies are mounted on a broker attempt.
type ManagedBrokerOptions struct {
	Managers              []string
	AllowPublicRegistries bool
	MavenOrigin           string
	MavenClient           *http.Client
	PyPIOrigin            string
	PyPIClient            *http.Client
}

// ManagedBrokerHandler is mounted behind a shared workload broker's per-attempt
// authentication, UID binding, lease fencing and request budgets. It dispatches
// directly to the in-process proxy handler without opening a localhost TCP port.
func ManagedBrokerHandler(ctx context.Context, match MatchPackages, upstream *http.Client) (http.Handler, func() error, error) {
	return ManagedBrokerHandlerWithOptions(ctx, match, upstream, ManagedBrokerOptions{})
}

// ManagedBrokerHandlerWithOptions mounts the attempt's approved ecosystem handlers
// and enforces private-namespace checks across all enabled registries.
func ManagedBrokerHandlerWithOptions(ctx context.Context, match MatchPackages, upstream *http.Client, opts ManagedBrokerOptions) (http.Handler, func() error, error) {
	allowManager := func(name string) bool {
		return len(opts.Managers) == 0 || slices.Contains(opts.Managers, name)
	}
	if match == nil || (allowManager("npm") && upstream == nil) {
		return nil, nil, errors.New("managed matching and approved mirror transport are required")
	}
	const prefix = "/registry/"
	var proxy *npmRegistryProxy
	if allowManager("npm") {
		var err error
		proxy, err = newNPMProxyHandler(ctx, prefix, "", match, upstream)
		if err != nil {
			return nil, nil, err
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/match", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Purls []string `json:"purls"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&req) != nil || len(req.Purls) == 0 || len(req.Purls) > 5000 {
			http.Error(w, "invalid identities", http.StatusBadRequest)
			return
		}
		for _, identity := range req.Purls {
			if len(identity) > 2048 || (!strings.HasPrefix(identity, "pkg:npm/") &&
				!strings.HasPrefix(identity, "pkg:maven/") && !strings.HasPrefix(identity, "pkg:pypi/")) {
				http.Error(w, "supported ecosystem identities required", http.StatusBadRequest)
				return
			}
		}
		result, err := match(r.Context(), req.Purls)
		if err != nil {
			http.Error(w, "authoritative matching unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	})
	if allowManager("npm") {
		mux.Handle(prefix, proxy.handler)
	}
	var publicClient *http.Client
	nsGuard := &publicNamespaceGuard{match: match, checked: make(map[string]bool)}
	needPublicClient := func() *http.Client {
		if publicClient == nil {
			publicClient = newPublicRegistryProxyClient()
		}
		return publicClient
	}
	if allowManager("maven") {
		if opts.MavenOrigin != "" {
			mavenBase, err := url.Parse(strings.TrimSuffix(opts.MavenOrigin, "/") + "/")
			if err != nil || !strings.EqualFold(mavenBase.Scheme, "https") || mavenBase.Hostname() == "" || mavenBase.User != nil {
				return nil, nil, errors.New("invalid approved Maven registry origin")
			}
			isPublicMaven := mavenBase.Hostname() == "repo.maven.apache.org"
			if isPublicMaven && !opts.AllowPublicRegistries {
				return nil, nil, errors.New("public Maven Central requires allowPublicRegistries=true")
			}
			client := opts.MavenClient
			if client == nil {
				if !isPublicMaven {
					return nil, nil, errors.New("approved Maven mirror transport is required")
				}
				client = needPublicClient()
			}
			mux.Handle("/maven/", proxyPublicRegistryHandler(ctx, "/maven/", mavenBase.String(), mavenBase.Hostname(), client, mavenPathNamespaceGuard(nsGuard)))
		} else if opts.AllowPublicRegistries {
			mux.Handle("/maven/", proxyPublicRegistryHandler(ctx, "/maven/", "https://repo.maven.apache.org/maven2/", "repo.maven.apache.org", needPublicClient(), mavenPathNamespaceGuard(nsGuard)))
		}
	}
	if allowManager("python") {
		if opts.PyPIOrigin != "" && opts.PyPIOrigin != publicPyPIOrigin {
			pypiBase, err := url.Parse(strings.TrimSuffix(opts.PyPIOrigin, "/") + "/")
			if err != nil || !strings.EqualFold(pypiBase.Scheme, "https") || pypiBase.Hostname() == "" || pypiBase.User != nil {
				return nil, nil, errors.New("invalid approved PyPI registry origin")
			}
			if opts.PyPIClient == nil {
				return nil, nil, errors.New("approved PyPI mirror transport is required")
			}
			mux.Handle("/pypi/", proxyPyPIMirrorIndexHandler(ctx, "/pypi/", pypiBase, opts.PyPIClient, pypiPathNamespaceGuard(nsGuard)))
			mux.Handle("/pypi-files/", proxyPyPIMirrorFileHandler(ctx, "/pypi-files/", pypiBase, opts.PyPIClient, pypiFileNamespaceGuard(nsGuard)))
		} else if opts.AllowPublicRegistries {
			client := opts.PyPIClient
			if client == nil {
				client = needPublicClient()
			}
			mux.Handle("/pypi/", proxyPublicRegistryHandler(ctx, "/pypi/", "https://pypi.org/simple/", "pypi.org", client, pypiPathNamespaceGuard(nsGuard)))
			mux.Handle("/pypi-files/", proxyPublicRegistryHandler(ctx, "/pypi-files/", "https://files.pythonhosted.org/", "files.pythonhosted.org", needPublicClient(), pypiFileNamespaceGuard(nsGuard)))
		}
	}
	closeFn := func() error {
		var err error
		if proxy != nil {
			err = proxy.close()
		}
		if publicClient != nil {
			publicClient.CloseIdleConnections()
		}
		return err
	}
	return mux, closeFn, nil
}

func proxyPyPIMirrorIndexHandler(ctx context.Context, prefix string, mirrorBase *url.URL, client *http.Client, checkPath func(context.Context, string) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() != nil {
			http.Error(w, "broker closed", http.StatusGone)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" || strings.Contains(r.URL.Path, "..") || strings.ContainsAny(r.URL.Path, "\x00\r\n\\") || !strings.HasPrefix(r.URL.Path, prefix) {
			http.Error(w, "invalid registry request path", http.StatusBadRequest)
			return
		}
		rel := strings.TrimPrefix(r.URL.Path, prefix)
		reqCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		defer cancel()
		if checkPath != nil {
			if err := checkPath(reqCtx, rel); err != nil {
				http.Error(w, "registry request could not be approved", http.StatusForbidden)
				return
			}
		}
		target := *mirrorBase
		target.Path = strings.TrimSuffix(mirrorBase.Path, "/") + "/" + strings.TrimPrefix(rel, "/")
		upReq, err := http.NewRequestWithContext(reqCtx, r.Method, target.String(), nil)
		if err != nil {
			http.Error(w, "invalid registry request", http.StatusBadRequest)
			return
		}
		upReq.Header.Set("User-Agent", "hibou/"+version.Version)
		upReq.Header.Set("Accept", "application/vnd.pypi.simple.v1+json, application/json")
		resp, err := client.Do(upReq) // #nosec G704 -- target scheme/host pinned to operator-approved mirrorBase.
		if err != nil {
			http.Error(w, "upstream registry error", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.ContentLength > MaxInputBytes {
			http.Error(w, "upstream registry response exceeds limit", http.StatusBadGateway)
			return
		}
		if r.Method == http.MethodHead {
			if ct := resp.Header.Get("Content-Type"); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(resp.StatusCode)
			return
		}
		if resp.StatusCode != http.StatusOK {
			w.WriteHeader(resp.StatusCode)
			return
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, MaxInputBytes+1))
		if err != nil || int64(len(body)) > MaxInputBytes {
			http.Error(w, "upstream registry metadata exceeds limit", http.StatusBadGateway)
			return
		}
		rewritten, err := rewritePyPIMirrorIndex(body, &target, mirrorBase)
		if err != nil {
			http.Error(w, "upstream PyPI mirror returned invalid JSON metadata", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rewritten)
	})
}

func rewritePyPIMirrorIndex(data []byte, indexURL, mirrorBase *url.URL) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	rawFiles, hasFiles := doc["files"]
	if !hasFiles || len(rawFiles) == 0 || string(rawFiles) == "null" {
		return data, nil
	}
	var files []map[string]json.RawMessage
	if err := json.Unmarshal(rawFiles, &files); err != nil {
		return nil, err
	}
	expectedHost := canonicalHostPort(mirrorBase)
	for _, entry := range files {
		encodedURL, ok := entry["url"]
		if !ok {
			continue
		}
		var rawFileURL string
		if err := json.Unmarshal(encodedURL, &rawFileURL); err != nil {
			return nil, err
		}
		ref, err := url.Parse(strings.TrimSpace(rawFileURL))
		if err != nil {
			return nil, err
		}
		resolved := indexURL.ResolveReference(ref)
		if !strings.EqualFold(resolved.Scheme, "https") || canonicalHostPort(resolved) != expectedHost ||
			resolved.User != nil || resolved.RawQuery != "" || strings.Contains(resolved.Path, "..") ||
			(path.Clean(resolved.Path) != strings.TrimSuffix(resolved.Path, "/") && resolved.Path != "" && resolved.Path != "/") {
			return nil, errors.New("PyPI mirror archive URL left approved mirror host")
		}
		rewritten := "https://files.pythonhosted.org/packages/mirror" + resolved.EscapedPath()
		if resolved.Fragment != "" {
			rewritten += "#" + resolved.Fragment
		}
		entry["url"], err = json.Marshal(rewritten)
		if err != nil {
			return nil, err
		}
	}
	encodedFiles, err := json.Marshal(files)
	if err != nil {
		return nil, err
	}
	doc["files"] = encodedFiles
	return json.Marshal(doc)
}

func proxyPyPIMirrorFileHandler(ctx context.Context, prefix string, mirrorBase *url.URL, client *http.Client, checkPath func(context.Context, string) error) http.Handler {
	const mirrorFilePrefix = "packages/mirror/"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() != nil {
			http.Error(w, "broker closed", http.StatusGone)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" || strings.Contains(r.URL.Path, "..") || strings.ContainsAny(r.URL.Path, "\x00\r\n\\") || !strings.HasPrefix(r.URL.Path, prefix) {
			http.Error(w, "invalid registry request path", http.StatusBadRequest)
			return
		}
		rel := strings.TrimPrefix(r.URL.Path, prefix)
		if !strings.HasPrefix(rel, mirrorFilePrefix) {
			http.Error(w, "invalid mirror file path", http.StatusBadRequest)
			return
		}
		reqCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		defer cancel()
		if checkPath != nil {
			if err := checkPath(reqCtx, rel); err != nil {
				http.Error(w, "registry request could not be approved", http.StatusForbidden)
				return
			}
		}
		escapedRel := strings.TrimPrefix(r.URL.EscapedPath(), prefix)
		if !strings.HasPrefix(escapedRel, mirrorFilePrefix) {
			http.Error(w, "invalid mirror file path", http.StatusBadRequest)
			return
		}
		target := url.URL{
			Scheme: "https",
			Host:   mirrorBase.Host,
			Path:   "/" + strings.TrimPrefix(rel, mirrorFilePrefix),
		}
		rawMirrorPath := "/" + strings.TrimPrefix(escapedRel, mirrorFilePrefix)
		if rawMirrorPath != target.Path {
			target.RawPath = rawMirrorPath
		}
		upReq, err := http.NewRequestWithContext(reqCtx, r.Method, target.String(), nil)
		if err != nil {
			http.Error(w, "invalid registry request", http.StatusBadRequest)
			return
		}
		upReq.Header.Set("User-Agent", "hibou/"+version.Version)
		resp, err := client.Do(upReq) // #nosec G704 -- target scheme/host pinned to operator-approved mirrorBase.
		if err != nil {
			http.Error(w, "upstream registry error", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.ContentLength > MaxInputBytes {
			http.Error(w, "upstream registry response exceeds limit", http.StatusBadGateway)
			return
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.Copy(w, io.LimitReader(resp.Body, MaxInputBytes))
	})
}

type publicNamespaceGuard struct {
	match   MatchPackages
	mu      sync.Mutex
	checked map[string]bool
}

func (g *publicNamespaceGuard) checkPURL(ctx context.Context, pkgPURL string) error {
	g.mu.Lock()
	if g.checked[pkgPURL] {
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()
	if err := CheckPackageNamespace(ctx, g.match, pkgPURL); err != nil {
		return err
	}
	g.mu.Lock()
	g.checked[pkgPURL] = true
	g.mu.Unlock()
	return nil
}

func mavenPathNamespaceGuard(guard *publicNamespaceGuard) func(context.Context, string) error {
	return func(ctx context.Context, rel string) error {
		segs := strings.Split(strings.Trim(rel, "/"), "/")
		var group, artifact string
		switch {
		case len(segs) >= 3 && segs[len(segs)-1] == "maven-metadata.xml":
			artifact = segs[len(segs)-2]
			group = strings.Join(segs[:len(segs)-2], ".")
		case len(segs) >= 4:
			artifact = segs[len(segs)-3]
			group = strings.Join(segs[:len(segs)-3], ".")
		default:
			return errors.New("invalid maven registry path")
		}
		if !validMavenIdent(group) || !validMavenIdent(artifact) {
			return errors.New("invalid maven artifact coordinate")
		}
		p := purl.NewPackageURL(purl.TypeMaven, group, artifact, "0.0.0", nil, "").ToString()
		return guard.checkPURL(ctx, p)
	}
}

func pypiPathNamespaceGuard(guard *publicNamespaceGuard) func(context.Context, string) error {
	return func(ctx context.Context, rel string) error {
		segs := strings.Split(strings.Trim(rel, "/"), "/")
		if len(segs) == 0 || segs[0] == "" || !pyPkgNameRE.MatchString(segs[0]) {
			return errors.New("invalid python package path")
		}
		norm := normalizePyPIName(segs[0])
		if norm == "" {
			return errors.New("invalid python package name")
		}
		p := purl.NewPackageURL(purl.TypePyPi, "", norm, "0.0.0", nil, "").ToString()
		return guard.checkPURL(ctx, p)
	}
}

func pypiFileNamespaceGuard(guard *publicNamespaceGuard) func(context.Context, string) error {
	return func(ctx context.Context, rel string) error {
		trimmed := strings.TrimPrefix(rel, "/")
		if !strings.HasPrefix(trimmed, "packages/") {
			return errors.New("invalid python package file path")
		}
		base := path.Base(trimmed)
		if base == "" || base == "." || base == ".." {
			return errors.New("invalid python package file name")
		}
		pkgName := pyPackageFromFilename(base)
		if pkgName == "" {
			return errors.New("unable to verify python package file identity")
		}
		p := purl.NewPackageURL(purl.TypePyPi, "", normalizePyPIName(pkgName), "0.0.0", nil, "").ToString()
		return guard.checkPURL(ctx, p)
	}
}

func pyPackageFromFilename(filename string) string {
	lower := strings.ToLower(strings.TrimSpace(filename))
	for _, suffix := range []string{".whl", ".tar.gz", ".zip"} {
		if !strings.HasSuffix(lower, suffix) {
			continue
		}
		stem := filename[:len(filename)-len(suffix)]
		if suffix == ".whl" {
			parts := strings.Split(stem, "-")
			if len(parts) >= 5 && pyPkgNameRE.MatchString(parts[0]) {
				return parts[0]
			}
			return ""
		}
		// Sdist names are <pkg>-<pep440-version>. Match the version suffix from
		// the right so package names containing hyphen-digit segments (e.g.
		// foo-2bar-1.0.0.tar.gz) are not truncated at the first -<digit>.
		for i := len(stem) - 1; i > 0; i-- {
			if stem[i] == '-' && i+1 < len(stem) && stem[i+1] >= '0' && stem[i+1] <= '9' {
				candidate := stem[:i]
				versionPart := stem[i+1:]
				if pyPkgNameRE.MatchString(candidate) {
					if _, err := semver.PyPI.Parse(versionPart); err == nil {
						return candidate
					}
				}
			}
		}
		for i := len(stem) - 1; i > 0; i-- {
			if stem[i] == '-' && i+1 < len(stem) && stem[i+1] >= '0' && stem[i+1] <= '9' {
				candidate := stem[:i]
				if pyPkgNameRE.MatchString(candidate) {
					return candidate
				}
			}
		}
		if idx := strings.LastIndex(stem, "-"); idx > 0 && pyPkgNameRE.MatchString(stem[:idx]) {
			return stem[:idx]
		}
	}
	return ""
}

func newPublicRegistryProxyClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: 30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   45 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Scheme != "https" || req.URL.User != nil {
				return errors.New("disallowed registry redirect")
			}
			switch req.URL.Hostname() {
			case "repo.maven.apache.org", "pypi.org", "files.pythonhosted.org":
				return nil
			default:
				return errors.New("registry redirect left approved host")
			}
		},
	}
}

func proxyPublicRegistryHandler(ctx context.Context, prefix, baseURL, expectedHost string, client *http.Client, checkPath func(context.Context, string) error) http.Handler {
	base, _ := url.Parse(baseURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() != nil {
			http.Error(w, "broker closed", http.StatusGone)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" || strings.Contains(r.URL.Path, "..") || strings.ContainsAny(r.URL.Path, "\x00\r\n\\") || !strings.HasPrefix(r.URL.Path, prefix) {
			http.Error(w, "invalid registry request path", http.StatusBadRequest)
			return
		}
		rel := strings.TrimPrefix(r.URL.Path, prefix)
		reqCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		defer cancel()
		if checkPath != nil {
			if err := checkPath(reqCtx, rel); err != nil {
				http.Error(w, "registry request could not be approved", http.StatusForbidden)
				return
			}
		}
		target := *base
		target.Path = strings.TrimSuffix(base.Path, "/") + "/" + strings.TrimPrefix(rel, "/")
		if target.Hostname() != expectedHost {
			http.Error(w, "invalid registry target", http.StatusBadRequest)
			return
		}
		upReq, err := http.NewRequestWithContext(reqCtx, r.Method, target.String(), nil)
		if err != nil {
			http.Error(w, "invalid registry request", http.StatusBadRequest)
			return
		}
		upReq.Header.Set("User-Agent", "hibou/"+version.Version)
		if accept := r.Header.Get("Accept"); accept != "" && len(accept) <= 256 {
			upReq.Header.Set("Accept", accept)
		}
		resp, err := client.Do(upReq) // #nosec G704 -- target scheme/host pinned to expectedHost above.
		if err != nil {
			http.Error(w, "upstream registry error", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.ContentLength > MaxInputBytes {
			http.Error(w, "upstream registry response exceeds limit", http.StatusBadGateway)
			return
		}
		if r.Method == http.MethodHead {
			if ct := resp.Header.Get("Content-Type"); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(resp.StatusCode)
			return
		}
		// Pre-buffer up to 1 MiB to fail cleanly with 502 on overflow for metadata/small files;
		// for larger files, enforce MaxInputBytes before flushing headers when bounded.
		const prebuffer = 1 << 20
		headBuf, readErr := io.ReadAll(io.LimitReader(resp.Body, prebuffer+1))
		if readErr != nil {
			http.Error(w, "upstream registry read error", http.StatusBadGateway)
			return
		}
		if len(headBuf) <= prebuffer {
			if ct := resp.Header.Get("Content-Type"); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(headBuf)
			return
		}
		if prefix != "/pypi-files/" {
			// Metadata responses (Maven XML / PyPI Simple) must stay bounded and never truncate silently.
			rest, restErr := io.ReadAll(io.LimitReader(resp.Body, MaxInputBytes-int64(len(headBuf))+1))
			if restErr != nil || int64(len(headBuf)+len(rest)) > MaxInputBytes {
				http.Error(w, "upstream registry metadata exceeds limit", http.StatusBadGateway)
				return
			}
			if ct := resp.Header.Get("Content-Type"); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(headBuf)
			_, _ = w.Write(rest)
			return
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(headBuf)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, MaxInputBytes-int64(len(headBuf))))
	})
}

func refuseJobRedirect(*http.Request, []*http.Request) error {
	return errors.New("job broker redirects are forbidden")
}
