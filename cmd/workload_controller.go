package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"

	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/server"
	"github.com/hibouhq/hibou/internal/store"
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
		client, err := workload.InClusterClient()
		if err != nil {
			return err
		}
		broker := workload.NewBroker()
		workloadConfig, err := workload.ConfigFromEnv()
		if err != nil {
			return err
		}
		runner, err := workload.NewRunner(workloadConfig, client, broker)
		if err != nil {
			return err
		}
		db, err := store.New(cfg.DatabaseURL)
		if err != nil {
			return fmt.Errorf("connect workload controller database: %w", err)
		}
		defer db.Close()
		forges, err := configuredForges(cfg, log)
		if err != nil {
			return err
		}
		srv, err := server.NewManagedControllerServer(cfg, log, db, forges)
		if err != nil {
			return err
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				log.Error().Err(err).Msg("shut down workload controller services")
			}
		}()
		certFile, keyFile := os.Getenv("HIBOU_WORKLOAD_TLS_CERT_FILE"), os.Getenv("HIBOU_WORKLOAD_TLS_KEY_FILE")
		if certFile == "" || keyFile == "" {
			return errors.New("workload broker requires TLS certificate and private key files")
		}
		reloader, err := newTLSCertReloader(certFile, keyFile, log)
		if err != nil {
			return fmt.Errorf("load workload broker TLS keypair: %w", err)
		}
		brokerHTTP := &http.Server{
			Addr:    ":8443",
			Handler: newControllerBrokerHandler(broker),
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: reloader.GetCertificate,
			},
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
			err := brokerHTTP.ListenAndServeTLS("", "")
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		})
		group.Go(func() error {
			return srv.RunManagedController(runCtx, runner, managed, 2*workloadConfig.Deadline+5*time.Minute)
		})
		group.Go(func() error {
			<-runCtx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return brokerHTTP.Shutdown(shutdownCtx)
		})
		return group.Wait()
	},
}
