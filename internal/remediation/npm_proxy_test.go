package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"deps.dev/util/resolve"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProxyRejectsPrivateNamespaceBeforeUpstream(t *testing.T) {
	var calls atomic.Int32
	match := func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
		calls.Add(1)
		private := true
		return []AdvisoryMatch{{Purl: purls[0], Supported: true, PrivateNamespace: &private}}, nil
	}
	proxy, err := startNPMProxyWithClient(t.Context(), match, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.close() }()
	resp, err := http.Get(proxy.URL + "@private%2fdependency")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || calls.Load() != 1 {
		t.Fatalf("private namespace was not blocked: %d (%d lookups)", resp.StatusCode, calls.Load())
	}
	if err := proxy.close(); err == nil {
		t.Fatal("proxy failure was not retained")
	}
}

func TestProxyPreservesScopedEncodingAndDoesNotPoisonOn404(t *testing.T) {
	var seenEscaped string
	upstream := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenEscaped = r.URL.EscapedPath()
		if strings.Contains(r.URL.Path, "missing") {
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"versions":{"1.0.0":{"dependencies":{"wrap-ansi-cjs":"npm:wrap-ansi@^7.0.0"},"dist":{"tarball":"https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"}}}}`)),
		}, nil
	})}
	proxy, err := startNPMProxyWithClient(t.Context(), npmMatchFixture, upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.close() }()

	resp, err := http.Get(proxy.URL + "@scope%2fmissing")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 pass-through, got %d", resp.StatusCode)
	}
	resp2, err := http.Get(proxy.URL + "@scope%2fpkg")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || seenEscaped != "/@scope%2fpkg" {
		t.Fatalf("scoped path corrupted or 404 broke proxy: status=%d escaped=%q body=%s", resp2.StatusCode, seenEscaped, body)
	}
	if !strings.Contains(string(body), proxy.URL+"@scope/pkg/-/pkg-1.0.0.tgz") {
		t.Fatalf("tarball URL was not rewritten onto proxy: %s", body)
	}
	if err := proxy.close(); err != nil {
		t.Fatalf("404 probe poisoned proxy failure: %v", err)
	}
}

func TestProxyRequiresJobNonce(t *testing.T) {
	var calls atomic.Int32
	proxy, err := startNPMProxyWithClient(t.Context(), func(context.Context, []string) ([]AdvisoryMatch, error) {
		calls.Add(1)
		return nil, errors.New("must not be called")
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.close() }()
	u, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/wrong-nonce/package"
	resp, err := http.Get(u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || calls.Load() != 0 {
		t.Fatal("unauthenticated proxy request was processed")
	}
}

func TestMetadataCannotRedirectNativeFetches(t *testing.T) {
	if _, err := checkedNPMMetadata([]byte(`{"dist":{"tarball":"https://unapproved.example/package.tgz"}}`), "http://127.0.0.1:9999/nonce/"); err == nil {
		t.Fatal("unsafe tarball host accepted")
	}
	data, err := checkedNPMMetadata([]byte(`{"versions":{"1.0.0":{"dependencies":{"alias":"npm:real@^1.0.0"},"dist":{"tarball":"http://registry.npmjs.org/public/-/public-1.tgz"}}}}`), "http://127.0.0.1:9999/nonce/")
	if err != nil || !strings.Contains(string(data), "http://127.0.0.1:9999/nonce/public/-/public-1.tgz") {
		t.Fatalf("metadata rewrite or npm: alias handling failed: %s %v", data, err)
	}
}

func TestEphemeralRegistryLocationsNeverEnterArtifact(t *testing.T) {
	root := t.TempDir()
	prefix := "http://127.0.0.1:1234/private-job-nonce/"
	_, lock := npmFixture(t, "1.0.1", "~1.0.1")
	lock = strings.ReplaceAll(lock, "https://registry.npmjs.org/", prefix)
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := canonicalizeProxyLocations(root, testUnit(), prefix, ""); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "package-lock.json"))
	if err != nil || strings.Contains(string(data), "private-job-nonce") || strings.Contains(string(data), "127.0.0.1") {
		t.Fatalf("ephemeral registry leaked into output: %s %v", data, err)
	}
}

type namespaceCountingClient struct {
	resolve.Client
	calls *atomic.Int32
}

func (c namespaceCountingClient) Versions(context.Context, resolve.PackageKey) ([]resolve.Version, error) {
	c.calls.Add(1)
	return nil, nil
}

func TestMetadataResolverChecksNamespaceBeforeRegistry(t *testing.T) {
	var calls atomic.Int32
	private := true
	client := &namespaceGuardResolver{
		Client: namespaceCountingClient{calls: &calls},
		match: func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
			return []AdvisoryMatch{{Purl: purls[0], Supported: true, PrivateNamespace: &private}}, nil
		}, checked: map[string]bool{},
	}
	if _, err := client.Versions(t.Context(), resolve.PackageKey{System: resolve.NPM, Name: "@private/dependency"}); err == nil || calls.Load() != 0 {
		t.Fatal("private package reached the registry")
	}
}

func TestProxyRejectsUnexpectedMethods(t *testing.T) {
	proxy, err := startNPMProxyWithClient(t.Context(), npmMatchFixture, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.close() }()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxy.URL+"package", strings.NewReader("no"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal("unexpected method accepted")
	}
}

func TestPublicNPMResolverWorksWithRegistryClientEvenIfEnvSet(t *testing.T) {
	t.Setenv("NPM_CONFIG_REGISTRY", "https://custom.invalid/")
	upstream := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
	})}
	client, finish, err := publicNPMResolver(t.Context(), npmMatchFixture, upstream)
	if err != nil || client == nil {
		t.Fatalf("RegistryClient should bypass local npmrc env checks: %v", err)
	}
	if err := finish(); err != nil {
		t.Fatal(err)
	}
}

func TestManagedBrokerHandlerDispatchesInProcess(t *testing.T) {
	var gotEscaped string
	upstream := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotEscaped = r.URL.EscapedPath()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"}}}}`)),
		}, nil
	})}
	handler, closeFn, err := ManagedBrokerHandler(t.Context(), func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
		var out []AdvisoryMatch
		for _, id := range purls {
			priv := strings.Contains(id, "private")
			out = append(out, AdvisoryMatch{Purl: id, Supported: true, PrivateNamespace: &priv, Decision: "allow"})
		}
		return out, nil
	}, upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn() }()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/match", bytes.NewReader([]byte(`{"purls":["pkg:npm/test@1.0.0"]}`)))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/match failed: %d", rec.Code)
	}

	recPriv := httptest.NewRecorder()
	handler.ServeHTTP(recPriv, httptest.NewRequest(http.MethodGet, "/registry/@private%2fpkg", nil))
	if recPriv.Code != http.StatusForbidden {
		t.Fatalf("private namespace not blocked: %d", recPriv.Code)
	}

	recScoped := httptest.NewRecorder()
	handler.ServeHTTP(recScoped, httptest.NewRequest(http.MethodGet, "/registry/@scope%2fpkg", nil))
	if recScoped.Code != http.StatusOK || gotEscaped != "/@scope%2fpkg" {
		t.Fatalf("in-process broker dropped %%2f or failed: %d %q", recScoped.Code, gotEscaped)
	}
	var doc map[string]any
	if err := json.Unmarshal(recScoped.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
}

func mirrorFixture(t *testing.T, handler http.Handler) (*httptest.Server, NPMMirrorConfig) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return server, NPMMirrorConfig{URL: server.URL + "/artifactory/api/npm/packages", CAFile: ca}
}

func TestNPMMirrorMetadataAndArchivesStayOnApprovedOrigin(t *testing.T) {
	var calls atomic.Int32
	var origin string
	server, cfg := mirrorFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if !strings.HasPrefix(r.URL.Path, "/artifactory/api/npm/packages/") || r.Header.Get("Authorization") != "Bearer scoped-token" {
			t.Errorf("unscoped mirror request: %s %s", r.URL.Path, r.Header.Get("Authorization"))
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if strings.Contains(r.URL.Path, "/-/") {
			_, _ = w.Write([]byte("fixture archive"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"versions":{"1.0.0":{"dist":{"tarball":"`+origin+`/fixture/-/fixture.tgz"}}}}`)
	}))
	origin = cfg.URL
	cfg.TokenFile = filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(cfg.TokenFile, []byte("scoped-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewNPMMirrorClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for _, p := range []string{"/fixture", "/fixture/-/fixture.tgz"} {
		response, err := client.Get("https://registry.npmjs.org" + p)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("mirror response: %s %v", data, err)
		}
		if p == "/fixture" && (!strings.Contains(string(data), "https://registry.npmjs.org/fixture/-/fixture.tgz") || strings.Contains(string(data), server.URL)) {
			t.Fatalf("mirror transport was not canonicalized: %s", data)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("unexpected mirror requests: %d", calls.Load())
	}
}

func TestNPMMirrorRejectsExternalArchivesRedirectsAndUntrustedTLS(t *testing.T) {
	var external atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		external.Add(1)
	}))
	defer other.Close()
	_, cfg := mirrorFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/redirect"):
			http.Redirect(w, r, other.URL, http.StatusFound)
		case strings.HasSuffix(r.URL.Path, "/missing"):
			http.NotFound(w, r)
		default:
			_, _ = io.WriteString(w, `{"dist":{"tarball":"`+other.URL+`/external.tgz"}}`)
		}
	}))
	client, err := NewNPMMirrorClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for _, p := range []string{"/external", "/redirect"} {
		resp, err := client.Get("https://registry.npmjs.org" + p)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("unsafe mirror response accepted: %s", p)
		}
	}
	response, err := client.Get("https://registry.npmjs.org/missing")
	if err != nil || response.StatusCode != http.StatusNotFound {
		t.Fatalf("cache miss was hidden: %v %v", response, err)
	}
	response.Body.Close()
	if external.Load() != 0 {
		t.Fatal("mirror response triggered an external request")
	}
	cfg.CAFile = ""
	untrusted, err := NewNPMMirrorClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	response, err = untrusted.Get("https://registry.npmjs.org/missing")
	if response != nil {
		response.Body.Close()
	}
	if err == nil {
		t.Fatal("untrusted mirror TLS certificate accepted")
	}
}

func TestNPMMirrorLockTransportPreservesApprovedIdentity(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	origin := "https://artifactory.internal/artifactory/api/npm/packages"
	lock = strings.ReplaceAll(lock, "https://registry.npmjs.org/", origin+"/")
	if _, err := parseNPMProject([]byte(manifest), []byte(lock), Tool{}); err == nil {
		t.Fatal("unconfigured custom origin accepted")
	}
	if _, err := parseNPMProject([]byte(manifest), []byte(lock), Tool{RegistryOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := "http://127.0.0.1:1234/private-job/"
	if err := rewriteNPMLocations(root, "package-lock.json", []string{origin}, proxy); err != nil {
		t.Fatal(err)
	}
	if err := canonicalizeProxyLocations(root, testUnit(), proxy, origin); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "package-lock.json"))
	if err != nil || strings.Contains(string(data), "private-job") || !strings.Contains(string(data), origin+"/fixture-dependency/") {
		t.Fatalf("mirror identity transport round trip failed: %s %v", data, err)
	}
}

func TestProxyPublicRegistryHandlerSetsHibouUserAgent(t *testing.T) {
	var gotUA string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotUA = r.Header.Get("User-Agent")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/xml"}},
			Body:       io.NopCloser(strings.NewReader("<project/>")),
		}, nil
	})}
	handler := proxyPublicRegistryHandler(t.Context(), "/maven/", "https://repo.maven.apache.org/maven2/", "repo.maven.apache.org", client, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/maven/com/example/demo/1.0.0/demo-1.0.0.pom", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d", rec.Code)
	}
	if !strings.HasPrefix(gotUA, "hibou/") || strings.Contains(gotUA, "Go-http-client") {
		t.Fatalf("expected hibou/<version> User-Agent, got %q", gotUA)
	}
}

func TestManagedBrokerHandlerGatesPublicRegistriesAndPrivateNamespaces(t *testing.T) {
	upstream := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"versions":{}}`)),
		}, nil
	})}
	match := func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
		out := make([]AdvisoryMatch, 0, len(purls))
		for _, id := range purls {
			priv := strings.Contains(id, "internal")
			out = append(out, AdvisoryMatch{Purl: id, Supported: true, PrivateNamespace: &priv, Decision: "allow"})
		}
		return out, nil
	}

	// Default ManagedBrokerHandler disables public Maven/PyPI routes.
	defaultHandler, closeDefault, err := ManagedBrokerHandler(t.Context(), match, upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeDefault() }()
	rec := httptest.NewRecorder()
	defaultHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/maven/com/example/demo/maven-metadata.xml", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected /maven/ disabled by default, got %d", rec.Code)
	}

	// Manager-scoped public registries enforce private-namespace checks.
	scopedHandler, closeScoped, err := ManagedBrokerHandlerWithOptions(t.Context(), match, upstream, ManagedBrokerOptions{
		Managers:              []string{"maven"},
		AllowPublicRegistries: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeScoped() }()

	recPriv := httptest.NewRecorder()
	scopedHandler.ServeHTTP(recPriv, httptest.NewRequest(http.MethodGet, "/maven/com/internal/secret/maven-metadata.xml", nil))
	if recPriv.Code != http.StatusForbidden {
		t.Fatalf("expected private maven coordinate blocked (403), got %d", recPriv.Code)
	}

	recPy := httptest.NewRecorder()
	scopedHandler.ServeHTTP(recPy, httptest.NewRequest(http.MethodGet, "/pypi/requests/", nil))
	if recPy.Code != http.StatusNotFound {
		t.Fatalf("expected /pypi/ not mounted on maven-only attempt, got %d", recPy.Code)
	}

	// Non-npm broker works without an npm upstream client when AllowPublicRegistries is true.
	mavenOnly, closeMavenOnly, err := ManagedBrokerHandlerWithOptions(t.Context(), match, nil, ManagedBrokerOptions{
		Managers:              []string{"maven"},
		AllowPublicRegistries: true,
	})
	if err != nil {
		t.Fatalf("maven-only broker without npm client failed: %v", err)
	}
	defer func() { _ = closeMavenOnly() }()
	recReg := httptest.NewRecorder()
	mavenOnly.ServeHTTP(recReg, httptest.NewRequest(http.MethodGet, "/registry/express", nil))
	if recReg.Code != http.StatusNotFound {
		t.Fatalf("expected /registry/ disabled on maven-only attempt, got %d", recReg.Code)
	}

	// NewNPMMirrorClient permits registry.npmjs.org only when AllowPublic is true, without custom paths.
	if _, err := NewNPMMirrorClient(NPMMirrorConfig{URL: "https://registry.npmjs.org"}); err == nil {
		t.Fatal("expected NewNPMMirrorClient to reject registry.npmjs.org when AllowPublic=false")
	}
	if _, err := NewNPMMirrorClient(NPMMirrorConfig{URL: "https://registry.npmjs.org/subpath", AllowPublic: true}); err == nil {
		t.Fatal("expected NewNPMMirrorClient to reject registry.npmjs.org subpath even when AllowPublic=true")
	}
	pubClient, err := NewNPMMirrorClient(NPMMirrorConfig{URL: "https://registry.npmjs.org", AllowPublic: true})
	if err != nil {
		t.Fatalf("expected NewNPMMirrorClient to accept registry.npmjs.org when AllowPublic=true: %v", err)
	}
	pubClient.CloseIdleConnections()
}
