package cmd

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/remediation"
	"github.com/hibouhq/hibou/internal/workload"
)

func writeSelfSignedCertPair(t *testing.T, certPath, keyPath, cn string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestControllerBrokerHandlerServesReadyzAndDelegatesWorkloads(t *testing.T) {
	called := false
	broker := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})
	h := newControllerBrokerHandler(broker)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != `{"status":"ok"}` {
		t.Fatalf("/readyz failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/readyz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /readyz status=%d want 405", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/workloads/attempt/input", nil))
	if !called || rec.Code != http.StatusNoContent {
		t.Fatalf("workload delegate failed: called=%v status=%d", called, rec.Code)
	}
}

func TestTLSCertReloaderReloadsUpdatedCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	writeSelfSignedCertPair(t, certPath, keyPath, "initial")
	reloader, err := newTLSCertReloader(certPath, keyPath, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	c1, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf1, _ := x509.ParseCertificate(c1.Certificate[0])
	if leaf1.Subject.CommonName != "initial" {
		t.Fatalf("unexpected initial CN %q", leaf1.Subject.CommonName)
	}

	writeSelfSignedCertPair(t, certPath, keyPath, "rotated")
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	c2, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf2, _ := x509.ParseCertificate(c2.Certificate[0])
	if leaf2.Subject.CommonName != "rotated" {
		t.Fatalf("certificate not reloaded on mtime update: CN=%q", leaf2.Subject.CommonName)
	}

	if err := os.WriteFile(certPath, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(certPath, future.Add(time.Second), future.Add(time.Second))
	c3, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf3, _ := x509.ParseCertificate(c3.Certificate[0])
	if leaf3.Subject.CommonName != "rotated" {
		t.Fatal("failed reload did not keep prior valid certificate")
	}
}

func TestWorkloadScratchConstantAndRegistryTransportAcceptHeader(t *testing.T) {
	if workloadScratchDir != "/scratch" {
		t.Fatalf("workloadScratchDir=%q want /scratch", workloadScratchDir)
	}
	_ = io.Discard
}

type stubTimeoutNetError struct{}

func (stubTimeoutNetError) Error() string   { return "dial tcp: i/o timeout" }
func (stubTimeoutNetError) Timeout() bool   { return true }
func (stubTimeoutNetError) Temporary() bool { return true }

func TestWorkloadRegistryTransportRoutingAndErrorSanitization(t *testing.T) {
	var seenURLs []string
	var seenAccepts []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenURLs = append(seenURLs, r.URL.RequestURI())
		seenAccepts = append(seenAccepts, r.Header.Get("Accept"))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	wt, err := workload.NewWorkerTransport(srv.URL+"/v1/workloads/0123456789abcdef0123456789abcdef", "tok", caPEM, "pod1")
	if err != nil {
		t.Fatal(err)
	}
	rt := &workloadRegistryTransport{worker: wt}

	for _, rawURL := range []string{
		"https://registry.npmjs.org/@scope%2fpkg",
		"https://repo.maven.apache.org/maven2/com/example/demo/maven-metadata.xml",
		"https://pypi.org/simple/requests/",
		"https://files.pythonhosted.org/packages/a/b/c.whl",
	} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip(%s) failed: %v", rawURL, err)
		}
		_ = resp.Body.Close()
	}
	if len(seenURLs) != 4 ||
		!strings.HasSuffix(seenURLs[0], "/proxy/registry/@scope%2fpkg") ||
		!strings.HasSuffix(seenURLs[1], "/proxy/maven/com/example/demo/maven-metadata.xml") ||
		!strings.HasSuffix(seenURLs[2], "/proxy/pypi/requests/") ||
		!strings.HasSuffix(seenURLs[3], "/proxy/pypi-files/packages/a/b/c.whl") {
		t.Fatalf("unexpected routed URLs: %v", seenURLs)
	}
	if seenAccepts[0] != "application/vnd.npm.install-v1+json" {
		t.Fatalf("expected default npm Accept header, got %q", seenAccepts[0])
	}

	for _, bad := range []string{
		"http://registry.npmjs.org/axios",
		"https://evil.example/axios",
		"https://user:pass@registry.npmjs.org/axios",
	} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, bad, nil)
		resp, err := rt.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("expected unapproved request %s to be rejected", bad)
		}
	}

	// Transient HTTP 503 error triggers retry classification, and UTF-8 truncation stays valid.
	if !isTransientWorkloadError(t.Context(), errors.New("upstream returned HTTP 503")) {
		t.Fatal("expected HTTP 503 to be classified as transient")
	}
	t.Setenv("HIBOU_WORKLOAD_URL", "https://127.0.0.1:9999/v1/workloads/secret-attempt")
	sanitized := sanitizeWorkloadError(errors.New("failed at https://127.0.0.1:9999/v1/workloads/secret-attempt "+strings.Repeat("é", 410)), "")
	if strings.Contains(sanitized, "secret-attempt") || len([]rune(sanitized)) != 400 {
		t.Fatalf("unexpected sanitized error: %q", sanitized)
	}
}

func TestIsTransientWorkloadError(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if !isTransientWorkloadError(canceledCtx, errors.New("aborted")) {
		t.Fatal("expected canceled context error to be transient")
	}
	if !isTransientWorkloadError(t.Context(), context.DeadlineExceeded) {
		t.Fatal("expected deadline exceeded error to be transient")
	}
	if !isTransientWorkloadError(t.Context(), remediation.ErrAdvisoryEvidence) {
		t.Fatal("expected advisory evidence error to be transient")
	}
	if !isTransientWorkloadError(t.Context(), stubTimeoutNetError{}) {
		t.Fatal("expected net.Error to be transient")
	}
	if isTransientWorkloadError(t.Context(), errors.New("generate unit api/pom.xml: target com.fasterxml.jackson.core:jackson-databind@2.23.0 violates patch upgrade ceiling from 2.15.2")) {
		t.Fatal("expected deterministic ceiling violation not to be transient")
	}
}

func TestSanitizeWorkloadError(t *testing.T) {
	raw := errors.New("failed reading /tmp/hibou-local-workload-123/api/pom.xml:\n\tbad constraint " + strings.Repeat("x", 500))
	got := sanitizeWorkloadError(raw, "/tmp/hibou-local-workload-123")
	if strings.Contains(got, "/tmp/hibou-local-workload-123") {
		t.Fatalf("scratchDir leaked in sanitized error: %q", got)
	}
	if !strings.Contains(got, "<workspace>/api/pom.xml:") {
		t.Fatalf("expected <workspace> placeholder in sanitized error: %q", got)
	}
	if strings.ContainsAny(got, "\r\n\t") {
		t.Fatalf("expected control whitespace stripped: %q", got)
	}
	if len(got) != 400 || !strings.HasSuffix(got, "...") {
		t.Fatalf("expected capped 400-char error with ellipsis, got len=%d: %q", len(got), got)
	}
}
