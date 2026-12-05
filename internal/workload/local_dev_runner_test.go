package workload

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testLoopbackTLS(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, string(certPEM)
}

func TestLocalDevRunnerRoundTripOverTLS(t *testing.T) {
	pair, caPEM := testLoopbackTLS(t)
	broker := NewBroker()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler:           broker,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13},
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()

	// Point a tiny shell wrapper (since `go test` binary isn't `hibou workload-execute`)
	// at a script that exercises WorkerTransport -> broker GET /input + POST /output via curl?
	// Instead, test LocalDevRunner validation and direct WorkerTransport interaction against the broker.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runner, err := NewLocalDevRunner(broker, "https://"+ln.Addr().String(), caPEM, exe, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}

	attemptID := randomID()
	token := randomToken()
	podUID := "local-pod-test"
	a := &attempt{
		token: token, fence: "fence-1", podUID: podUID,
		input: []byte(`{"hello":"world"}`), maxInput: MaxBodyBytes, maxOutput: MaxBodyBytes,
		sem: make(chan struct{}, 2),
	}
	a.ctx, a.cancel = t.Context(), func() {}
	a.validate = func(_ context.Context, got string, _ bool) error {
		if got != podUID {
			return os.ErrPermission
		}
		return nil
	}
	broker.add(attemptID, a)
	defer broker.revoke(attemptID)

	wt, err := NewWorkerTransport("https://"+ln.Addr().String()+"/v1/workloads/"+attemptID, token, caPEM, podUID)
	if err != nil {
		t.Fatal(err)
	}
	in, err := wt.Input(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(in, []byte(`{"hello":"world"}`)) {
		t.Fatalf("unexpected broker input: %s", in)
	}
	if err := wt.Output(t.Context(), []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	if !a.submitted || !strings.Contains(string(a.output), `"ok":true`) {
		t.Fatalf("expected submitted broker output, got submitted=%v output=%s", a.submitted, a.output)
	}
}

func TestBrokerQueuesConcurrentProxyBurst(t *testing.T) {
	pair, caPEM := testLoopbackTLS(t)
	broker := NewBroker()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler:           broker,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13},
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()

	attemptID := randomID()
	token := randomToken()
	podUID := "local-pod-burst"
	a := &attempt{
		token: token, fence: "fence-burst", podUID: podUID,
		input: []byte(`{}`), maxInput: MaxBodyBytes, maxOutput: MaxBodyBytes,
		sem: make(chan struct{}, 2),
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(30 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}),
	}
	a.ctx, a.cancel = t.Context(), func() {}
	a.validate = func(_ context.Context, got string, _ bool) error {
		if got != podUID {
			return os.ErrPermission
		}
		return nil
	}
	broker.add(attemptID, a)
	defer broker.revoke(attemptID)

	wt, err := NewWorkerTransport("https://"+ln.Addr().String()+"/v1/workloads/"+attemptID, token, caPEM, podUID)
	if err != nil {
		t.Fatal(err)
	}
	client := wt.HTTPClient()

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, wt.ProxyURL()+"/maven/test.pom", nil)
			if err != nil {
				errs <- err
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				errs <- err
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- os.ErrInvalid
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("expected queued concurrent broker request to succeed, got %v", err)
	}
}

func TestBrokerCapsProxyRequestBodySizes(t *testing.T) {
	pair, caPEM := testLoopbackTLS(t)
	broker := NewBroker()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{
		Handler:           broker,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13},
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()

	attemptID := randomID()
	token := randomToken()
	podUID := "local-pod-cap"
	a := &attempt{
		token: token, fence: "fence-cap", podUID: podUID,
		input: []byte(`{}`), maxInput: MaxBodyBytes, maxOutput: MaxBodyBytes,
		sem:     make(chan struct{}, 2),
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
	}
	a.ctx, a.cancel = t.Context(), func() {}
	a.validate = func(_ context.Context, got string, _ bool) error { return nil }
	broker.add(attemptID, a)
	defer broker.revoke(attemptID)

	wt, err := NewWorkerTransport("https://"+ln.Addr().String()+"/v1/workloads/"+attemptID, token, caPEM, podUID)
	if err != nil {
		t.Fatal(err)
	}
	oversized := bytes.Repeat([]byte("a"), 8<<10) // > 4 KiB GET cap
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, wt.ProxyURL()+"/registry/axios", bytes.NewReader(oversized))
	resp, err := wt.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized GET proxy body, got %d", resp.StatusCode)
	}
}

func TestLocalDevRunnerExecutesSubprocessOverTLS(t *testing.T) {
	pair, caPEM := testLoopbackTLS(t)
	broker := NewBroker()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{
		Handler:           broker,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13},
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()

	dir := t.TempDir()
	srcPath := filepath.Join(dir, "main.go")
	binPath := filepath.Join(dir, "fake-hibou")
	const helperSrc = `package main
import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
)
func main() {
	if len(os.Args) < 2 || os.Args[1] != "workload-execute" {
		os.Exit(2)
	}
	caPEM := os.Getenv("HIBOU_WORKLOAD_CA")
	if caPEM == "" {
		os.Exit(3)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		os.Exit(3)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	base := os.Getenv("HIBOU_WORKLOAD_URL")
	req, _ := http.NewRequest(http.MethodGet, base+"/input", nil)
	req.Header.Set("Authorization", "Bearer "+os.Getenv("HIBOU_WORKLOAD_TOKEN"))
	req.Header.Set("X-Hibou-Pod-UID", os.Getenv("HIBOU_WORKLOAD_POD_UID"))
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		os.Exit(4)
	}
	in, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	post, _ := http.NewRequest(http.MethodPost, base+"/output", bytes.NewReader(append([]byte("echo:"), in...)))
	post.Header.Set("Authorization", "Bearer "+os.Getenv("HIBOU_WORKLOAD_TOKEN"))
	post.Header.Set("X-Hibou-Pod-UID", os.Getenv("HIBOU_WORKLOAD_POD_UID"))
	outResp, err := client.Do(post)
	if err != nil || outResp.StatusCode != 204 {
		os.Exit(5)
	}
	outResp.Body.Close()
}
`
	if err := os.WriteFile(srcPath, []byte(helperSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, srcPath)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v (%s)", err, string(out))
	}

	runner, err := NewLocalDevRunner(broker, "https://"+ln.Addr().String(), caPEM, binPath, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var gotAttempt string
	res, err := runner.Run(t.Context(), Request{
		ID:    "att-1",
		Fence: "fence-1",
		Class: ClassRemediation,
		Input: []byte("hello"),
		OnIdentity: func(_ context.Context, id Identity) error {
			gotAttempt = id.Attempt
			return nil
		},
	})
	if err != nil {
		t.Fatalf("LocalDevRunner.Run failed: %v", err)
	}
	if gotAttempt == "" || res.Attempt != gotAttempt {
		t.Fatalf("expected matching recorded attempt identity, got onIdentity=%q res=%q", gotAttempt, res.Attempt)
	}
	if string(res.Output) != "echo:hello" {
		t.Fatalf("expected output echo:hello, got %q", string(res.Output))
	}
}

func TestBrokerTransportRequiresTLS13WithHybridMLKEM(t *testing.T) {
	pair, caPEM := testLoopbackTLS(t)

	// 1. TLS 1.3 server: client negotiates TLS 1.3 with hybrid X25519MLKEM768.
	ln13, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln13.Close()

	var negotiated tls.ConnectionState
	srv13 := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil {
				negotiated = *r.TLS
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13},
	}
	go func() { _ = srv13.ServeTLS(ln13, "", "") }()
	defer srv13.Close()

	wt, err := NewWorkerTransport("https://"+ln13.Addr().String()+"/v1/workloads/"+randomID(), randomToken(), caPEM, "pod-tls13")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wt.Input(t.Context()); err != nil {
		t.Fatalf("TLS 1.3 broker request failed: %v", err)
	}
	if negotiated.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", negotiated.Version)
	}
	if negotiated.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected hybrid X25519MLKEM768 key exchange, got %v", negotiated.CurveID)
	}

	// 2. TLS 1.2-only server: broker client must reject downgrade.
	ln12, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln12.Close()

	srv12 := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pair},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		},
	}
	go func() { _ = srv12.ServeTLS(ln12, "", "") }()
	defer srv12.Close()

	wt12, err := NewWorkerTransport("https://"+ln12.Addr().String()+"/v1/workloads/"+randomID(), randomToken(), caPEM, "pod-tls12")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wt12.Input(t.Context()); err == nil {
		t.Fatal("expected broker transport to reject TLS 1.2-only server")
	}
}
