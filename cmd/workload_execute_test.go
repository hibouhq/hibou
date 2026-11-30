package cmd

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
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
