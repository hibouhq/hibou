package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"

	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/server"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/version"
	"github.com/hibouhq/hibou/internal/workload"
)

type tlsCertReloader struct {
	certFile, keyFile string
	log               zerolog.Logger
	mu                sync.RWMutex
	cert              *tls.Certificate
	certMod, keyMod   time.Time
}

func newTLSCertReloader(certFile, keyFile string, log zerolog.Logger) (*tlsCertReloader, error) {
	r := &tlsCertReloader{certFile: certFile, keyFile: keyFile, log: log}
	if _, err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *tlsCertReloader) reload() (*tls.Certificate, error) {
	cStat, err := os.Stat(r.certFile)
	if err != nil {
		return nil, err
	}
	kStat, err := os.Stat(r.keyFile)
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.cert = &pair
	r.certMod = cStat.ModTime()
	r.keyMod = kStat.ModTime()
	r.mu.Unlock()
	return &pair, nil
}

func (r *tlsCertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cStat, cErr := os.Stat(r.certFile)
	kStat, kErr := os.Stat(r.keyFile)
	r.mu.RLock()
	current, cMod, kMod := r.cert, r.certMod, r.keyMod
	r.mu.RUnlock()
	if cErr == nil && kErr == nil && current != nil && cStat.ModTime().Equal(cMod) && kStat.ModTime().Equal(kMod) {
		return current, nil
	}
	if reloaded, err := r.reload(); err == nil {
		return reloaded, nil
	} else if current != nil {
		r.log.Warn().Err(err).Msg("reload workload broker TLS certificate failed; retaining current certificate")
		return current, nil
	} else {
		return nil, err
	}
}

func newControllerBrokerHandler(broker http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.Handle("/v1/workloads/", broker)
	return mux
}

var workloadControllerCmd = &cobra.Command{
	Use: "workload-controller", Short: "Run the installation-managed Kubernetes workload controller", Hidden: true,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		log := newLogger(cfg)
		if err := cfg.ValidateController(log); err != nil {
			return err
		}
		managed, err := config.ManagedExecutionFromEnv()
		if err != nil || !managed.Enabled {
			return errors.New("kubernetes remediation must be explicitly configured and enabled")
		}
		broker := workload.NewBroker()
		var runner server.ManagedWorkloadRunner
		var tlsConfig *tls.Config
		var brokerListener net.Listener
		var devMirrorSrv *http.Server
		var jobTimeout time.Duration

		runnerMode := strings.TrimSpace(os.Getenv("HIBOU_WORKLOAD_RUNNER"))
		switch runnerMode {
		case "", "kubernetes", "local":
		default:
			return fmt.Errorf("unsupported HIBOU_WORKLOAD_RUNNER %q (expected \"\", \"kubernetes\", or \"local\")", runnerMode)
		}
		localMode := runnerMode == "local"
		if localMode {
			if !cfg.Development {
				return errors.New("local workload runner is restricted to HIBOU_DEVELOPMENT=true")
			}
			pair, caPEM, tlsErr := generateLoopbackCertPEM("127.0.0.1", "localhost")
			if tlsErr != nil {
				return fmt.Errorf("generate local broker TLS cert: %w", tlsErr)
			}
			ln, lnErr := net.Listen("tcp", "127.0.0.1:0")
			if lnErr != nil {
				return fmt.Errorf("listen local workload broker: %w", lnErr)
			}
			brokerListener = ln
			tlsConfig = &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{pair},
			}
			exePath, exeErr := os.Executable()
			if exeErr != nil {
				_ = ln.Close()
				return fmt.Errorf("resolve workload executable: %w", exeErr)
			}
			localRunner, runnerErr := workload.NewLocalDevRunner(broker, "https://"+ln.Addr().String(), caPEM, exePath, 10*time.Minute)
			if runnerErr != nil {
				_ = ln.Close()
				return runnerErr
			}
			runner = localRunner
			jobTimeout = 25 * time.Minute

			if os.Getenv("HIBOU_REMEDIATION_DEV_MIRROR") == "true" {
				mirrorSrv, mirrorErr := startDevNPMMirror(managed)
				if mirrorErr != nil {
					_ = ln.Close()
					return fmt.Errorf("start dev npm mirror: %w", mirrorErr)
				}
				devMirrorSrv = mirrorSrv
			}
		} else {
			client, err := workload.InClusterClient()
			if err != nil {
				return err
			}
			workloadConfig, err := workload.ConfigFromEnv()
			if err != nil {
				return err
			}
			switch workloadConfig.Isolation {
			case workload.IsolationUnsandboxed:
				log.Warn().Str("isolation", workloadConfig.Isolation).Msg("UNSANDBOXED: " + workload.UnsandboxedRiskWarning)
			case workload.IsolationGVisor:
				log.Info().Str("isolation", workloadConfig.Isolation).Str("runtimeClass", workloadConfig.RuntimeClass).Msg("workload jobs run on gVisor with hostUsers:true; runsc does not yet support pod user namespaces")
			}
			k8sRunner, err := workload.NewRunner(workloadConfig, client, broker)
			if err != nil {
				return err
			}
			certFile, keyFile := os.Getenv("HIBOU_WORKLOAD_TLS_CERT_FILE"), os.Getenv("HIBOU_WORKLOAD_TLS_KEY_FILE")
			if certFile == "" || keyFile == "" {
				return errors.New("workload broker requires TLS certificate and private key files")
			}
			reloader, err := newTLSCertReloader(certFile, keyFile, log)
			if err != nil {
				return fmt.Errorf("load workload broker TLS keypair: %w", err)
			}
			tlsConfig = &tls.Config{
				MinVersion:     tls.VersionTLS13,
				GetCertificate: reloader.GetCertificate,
			}
			runner = k8sRunner
			jobTimeout = 2*workloadConfig.Deadline + 5*time.Minute
		}

		db, err := store.New(cfg.DatabaseURL)
		if err != nil {
			if brokerListener != nil {
				_ = brokerListener.Close()
			}
			if devMirrorSrv != nil {
				_ = devMirrorSrv.Close()
			}
			return fmt.Errorf("connect workload controller database: %w", err)
		}
		defer db.Close()
		forges, err := configuredForges(cfg, log)
		if err != nil {
			if brokerListener != nil {
				_ = brokerListener.Close()
			}
			if devMirrorSrv != nil {
				_ = devMirrorSrv.Close()
			}
			return err
		}
		srv, err := server.NewManagedControllerServer(cfg, log, db, forges)
		if err != nil {
			if brokerListener != nil {
				_ = brokerListener.Close()
			}
			if devMirrorSrv != nil {
				_ = devMirrorSrv.Close()
			}
			return err
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				log.Error().Err(err).Msg("shut down workload controller services")
			}
		}()

		brokerHTTP := &http.Server{
			Addr:              ":8443",
			Handler:           newControllerBrokerHandler(broker),
			TLSConfig:         tlsConfig,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       2 * time.Minute,
			WriteTimeout:      2 * time.Minute,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		group, runCtx := errgroup.WithContext(ctx)
		group.Go(func() error {
			var err error
			if brokerListener != nil {
				err = brokerHTTP.ServeTLS(brokerListener, "", "")
			} else {
				err = brokerHTTP.ListenAndServeTLS("", "")
			}
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		})
		group.Go(func() error {
			return srv.RunManagedController(runCtx, runner, managed, jobTimeout)
		})
		group.Go(func() error {
			<-runCtx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if devMirrorSrv != nil {
				_ = devMirrorSrv.Shutdown(shutdownCtx)
			}
			return brokerHTTP.Shutdown(shutdownCtx)
		})
		return group.Wait()
	},
}

func generateLoopbackCertPEM(hosts ...string) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return pair, string(certPEM), nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func startDevNPMMirror(managed config.ManagedExecutionConfig) (*http.Server, error) {
	var mirrorURL, caFile string
	for _, reg := range managed.RegistriesFor(config.RegistryTypeNPM) {
		parsed, err := url.Parse(reg.URL)
		if err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.Port() != "" && isLoopbackHostname(parsed.Hostname()) {
			mirrorURL, caFile = reg.URL, reg.CAFile
			break
		}
	}
	u, err := url.Parse(mirrorURL)
	if mirrorURL == "" || err != nil {
		return nil, errors.New("HIBOU_REMEDIATION_REGISTRIES must include a loopback npm entry with an https://127.0.0.1:<port> or https://localhost:<port> URL")
	}
	pair, caPEM, err := generateLoopbackCertPEM(u.Hostname(), "127.0.0.1", "localhost")
	if err != nil {
		return nil, err
	}
	if caFile != "" {
		if err := writeFileAtomic(caFile, []byte(caPEM), 0o600); err != nil {
			return nil, err
		}
	}
	upstream := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Hostname() != "registry.npmjs.org" {
				return errors.New("dev npm mirror redirect left registry.npmjs.org")
			}
			return nil
		},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		basePath := strings.TrimSuffix(u.Path, "/")
		relPath := strings.TrimPrefix(r.URL.EscapedPath(), basePath)
		if !strings.HasPrefix(relPath, "/") {
			relPath = "/" + relPath
		}
		target := "https://registry.npmjs.org" + relPath
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		req, reqErr := http.NewRequestWithContext(r.Context(), r.Method, target, nil) // #nosec G704 -- fixed host registry.npmjs.org dev loopback mirror
		if reqErr != nil {
			http.Error(w, "bad upstream request", http.StatusBadRequest)
			return
		}
		req.Header.Set("User-Agent", "hibou/"+version.Version)
		if accept := r.Header.Get("Accept"); accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, doErr := upstream.Do(req) // #nosec G704 -- dev-only loopback mirror forwarding read-only npmjs requests
		if doErr != nil {
			http.Error(w, "upstream mirror error", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, io.LimitReader(resp.Body, workload.MaxBodyBytes))
		}
	})
	ln, err := net.Listen("tcp", u.Host)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Addr:              u.Host,
		Handler:           handler,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
	}
	go func() {
		if serveErr := srv.ServeTLS(ln, "", ""); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			_, _ = io.WriteString(os.Stderr, "dev npm mirror stopped: "+serveErr.Error()+"\n")
		}
	}()
	return srv, nil
}
