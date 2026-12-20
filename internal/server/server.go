// Package server provides the HTTP server that hosts the API and embedded SPA.
package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/rs/zerolog"
	"golang.org/x/oauth2"

	"github.com/hibouhq/hibou/internal/advisory"
	"github.com/hibouhq/hibou/internal/api"
	_ "github.com/hibouhq/hibou/internal/apidoc"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/cache"
	"github.com/hibouhq/hibou/internal/compliance"
	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/cvefeed"
	"github.com/hibouhq/hibou/internal/cvetriage"
	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/events"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/fouinerelease"
	"github.com/hibouhq/hibou/internal/fpackcas"
	"github.com/hibouhq/hibou/internal/gitmirror"
	"github.com/hibouhq/hibou/internal/kev"
	"github.com/hibouhq/hibou/internal/notify"
	"github.com/hibouhq/hibou/internal/objstore"
	"github.com/hibouhq/hibou/internal/orgprovision"
	"github.com/hibouhq/hibou/internal/packagepolicy"
	"github.com/hibouhq/hibou/internal/permissionsync"
	"github.com/hibouhq/hibou/internal/presence"
	"github.com/hibouhq/hibou/internal/provider"
	"github.com/hibouhq/hibou/internal/provider/cvelistv5"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
	"github.com/hibouhq/hibou/internal/provider/osv"
	"github.com/hibouhq/hibou/internal/provider/trivy"
	"github.com/hibouhq/hibou/internal/rbac"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/repoinventory"
	"github.com/hibouhq/hibou/internal/retention"
	"github.com/hibouhq/hibou/internal/scancatalog"
	"github.com/hibouhq/hibou/internal/scanner"
	"github.com/hibouhq/hibou/internal/secretscan"
	"github.com/hibouhq/hibou/internal/shipped"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
	"github.com/hibouhq/hibou/internal/toolcatalog"
	"github.com/hibouhq/hibou/internal/updatecheck"
	"github.com/hibouhq/hibou/internal/version"
	"github.com/hibouhq/hibou/internal/workerbudget"
	"github.com/hibouhq/hibou/internal/ws"
)

type Server struct {
	cfg               config.Config
	db                *sql.DB
	enforcer          *rbac.Enforcer
	authMgr           *auth.Manager
	forges            map[string]forge.Provider
	log               zerolog.Logger
	queries           *store.Queries
	bus               *events.Bus
	incidentSweeps    incidentSweepQueue
	objStore          objstore.Store
	wsHub             *ws.Hub
	wsFanout          ws.LiveDelivery
	wsListener        closeableListener
	notifySvc         *notify.Service
	deltaSvc          *delta.Service
	repoConfigLoader  *repoconfig.Loader
	onboardingSvc     *repoconfig.OnboardingService
	inventorySvc      *repoinventory.Service
	orgProvisionSvc   *orgprovision.Service
	permissionSyncSvc *permissionsync.Service
	complianceSvc     *compliance.Service
	toolCatalogSvc    *toolcatalog.Service
	scanCatalog       *scancatalog.Catalog
	bundleManifest    bundleManifestCache
	// compareGate bounds forge compare traffic for finding presence.
	compareGate       compareGate
	advisoryScanner   advisoryScanner
	advisoryIngester  *advisory.Ingester
	advisoryProviders []string
	// advisoryScanSlots bounds all advisory scans running at once on this
	// replica (ADR-049 §4); nil means unbounded, as in tests.
	advisoryScanSlots          chan struct{}
	secretScanner              *secretscan.Scanner
	secretScanSlots            chan struct{}
	secretScanInteractiveSlots chan struct{}
	secretScanBulkSlots        chan struct{}
	depExtractionSlots         chan struct{}
	fouineScanSlots            chan struct{}
	fouineRelease              *fouinerelease.Release
	// gitMirror is the shared per-pod mirror cache (ADR-066); nil keeps
	// consumers on their disposable clone paths.
	gitMirror    *gitmirror.Cache
	workerBudget *workerbudget.Budget
	fpackStore   *fpackcas.Store
	// confinement holds this replica's latest forge confinement check
	// (ADR-052).
	confinement confinementState
	// eagerPatterns caches each repository's eager branch patterns
	// (ADR-045 §4.1.1) so pushes do not read .hibou.yaml every time.
	eagerPatterns sync.Map
	// packagePolicy answers the policy endpoint, the MCP tool and the
	// cooldown gate (ADR-048); nil without a database.
	packagePolicy      *packagepolicy.Evaluator
	secretCheckSlots   chan struct{}
	retentionWorker    *retention.Worker
	dispatcher         *notify.Dispatcher
	staleScanChecker   backgroundStarter
	tokenExpiryChecker backgroundStarter
	updateChecker      *updatecheck.Checker
	gatePublisher      *forge.GatePublisher
	// categoryFacetDisabled enables instant ADR-072 live rollback by hiding the
	// category UI/API facet while preserving classifications and gate decisions.
	categoryFacetDisabled atomic.Bool
	instanceAdmins        instanceAdminState
	forgeIPAllowlists     map[string]*forgeIPAllowlist
	forgeLimiters         map[string]*ipRateLimiter
	webhookHandlers       map[string][]forgeEventHandler
	artifactWorkerID      string
	enabledLoops          []string
	lifecycleCtx          context.Context
	shutdownCancel        context.CancelFunc
	advisoryScanCtx       context.Context
	advisoryScanCancel    context.CancelFunc
	startedAt             time.Time
	router                chi.Router
	http                  *http.Server
	draining              atomic.Bool
	artifactStateMu       sync.Mutex
	artifactIdleCh        chan struct{}
	artifactInFlight      map[uuid.UUID]struct{}
	activeArtifacts       int
	advisoryScanActive    atomic.Bool
	advisoryScanTasks     sync.WaitGroup
	// limits is cfg.Limits with defaults filled in (http_hardening.go).
	limits       config.LimitsConfig
	rateLimiters rateLimiters
	// uploadSlots bounds uploads in flight; uploadWorkSlots bounds the
	// background coverage/test parsers they hand off to.
	uploadSlots     chan struct{}
	uploadWorkSlots chan struct{}
	// uploadInFlight caps uploads per principal and per org.
	uploadInFlight keyedInFlight
	// orgComponentScanGate: one org-wide rescan at a time, then a cooldown.
	orgComponentScanGate cooldownGate
	// coverageRefreshRunner coalesces org scan-coverage refreshes.
	coverageRefreshRunner   coalescingRunner
	remediationVersionCache remediationVersionCache
	scorecardDetailsCache   scorecardDetailsCache
}

type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

type readyResponse struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type metricsResponse struct {
	UptimeSeconds float64 `json:"uptime_seconds"`
	GoVersion     string  `json:"go_version"`
	// SecretScanQueueDepth counts pending + in-flight jobs — the worker
	// autoscaling signal. Omitted when secret scanning is disabled.
	SecretScanQueueDepth *int64 `json:"secret_scan_queue_depth,omitempty"`
}

type backgroundStarter interface {
	Start(context.Context)
}

type advisoryScanner interface {
	RunScan(ctx context.Context, snapshotID uuid.UUID, providerNames []string, triggeredBy string) (uuid.UUID, error)
	RunQueuedScan(ctx context.Context, queued dbgen.Scan) (uuid.UUID, error)
	QueueRescan(ctx context.Context, snapshotID uuid.UUID, providerNames []string, actor audit.Entry) (dbgen.Scan, error)
	RunRescan(ctx context.Context, queued dbgen.Scan, actor audit.Entry) (uuid.UUID, error)
	// MatchPurls is the stateless match behind the CLI's local scans
	// (ADR-046 §2).
	MatchPurls(ctx context.Context, purls []string) ([]scanner.PurlMatch, error)
}

type closeableListener interface {
	Close() error
}

var newBridgeListener = func(databaseURL, channel string, handler func(ws.Envelope), log zerolog.Logger) (closeableListener, error) {
	return ws.NewPostgresListener(databaseURL, channel, handler, log)
}

const retentionInterval = 24 * time.Hour
const stalePendingInterval = 1 * time.Minute

func New(cfg config.Config, log zerolog.Logger, db *sql.DB, enforcer *rbac.Enforcer, authMgr *auth.Manager, forges map[string]forge.Provider, siteFS fs.FS) (*Server, error) {
	r := chi.NewRouter()
	lifecycleCtx, shutdownCancel := context.WithCancel(context.Background())
	advisoryScanCtx, advisoryScanCancel := context.WithCancel(lifecycleCtx)
	limits := effectiveLimits(cfg.Limits)
	configureRouterWithHops(r, log, limits.HTTP.ForwardedHops, trustedProxyClientIP(limits.HTTP.TrustedProxyHeader, limits.HTTP.TrustedProxyCIDRs))
	if db != nil {
		store.ConfigurePool(db, store.PoolConfig{
			MaxOpenConns:    limits.DB.MaxOpenConns,
			MaxIdleConns:    limits.DB.MaxIdleConns,
			ConnMaxLifetime: limits.DB.ConnMaxLifetime,
			ConnMaxIdleTime: limits.DB.ConnMaxIdleTime,
		})
	}

	s := &Server{
		cfg:                cfg,
		db:                 db,
		enforcer:           enforcer,
		authMgr:            authMgr,
		forges:             forges,
		log:                log,
		lifecycleCtx:       lifecycleCtx,
		shutdownCancel:     shutdownCancel,
		advisoryScanCtx:    advisoryScanCtx,
		advisoryScanCancel: advisoryScanCancel,
		queries:            store.NewQueries(db),
		bus:                events.New(log),
		startedAt:          time.Now(),
		router:             r,
		artifactWorkerID:   newArtifactWorkerID(),
		webhookHandlers:    make(map[string][]forgeEventHandler),
		updateChecker:      updatecheck.New(version.Version, log),
		http: &http.Server{
			Handler:           r,
			ReadHeaderTimeout: 10 * time.Second,
			// Websockets, uploads and downloads adjust these per request
			// (connectionDeadlineMiddleware).
			ReadTimeout:    limits.HTTP.ReadTimeout,
			WriteTimeout:   limits.HTTP.WriteTimeout,
			IdleTimeout:    120 * time.Second,
			MaxHeaderBytes: limits.HTTP.MaxHeaderBytes,
		},
		limits:          limits,
		rateLimiters:    newRateLimiters(lifecycleCtx, limits.RateLimit),
		uploadSlots:     make(chan struct{}, limits.Upload.MaxConcurrent),
		uploadWorkSlots: make(chan struct{}, limits.Upload.ProcessingConcurrency),
	}
	r.Use(s.shutdownMiddleware)
	r.Use(s.securityHeadersMiddleware)
	r.Use(s.connectionDeadlineMiddleware)
	r.Use(s.bodyLimitMiddleware)
	if err := initializeServerServices(s, cfg, log, forges); err != nil {
		shutdownCancel()
		return nil, err
	}
	configureForgeProtection(s, cfg, log)

	s.routes(siteFS)
	return s, nil
}

// NewManagedControllerServer constructs a slim Server holding only the
// dependencies required by the out-of-band Kubernetes remediation controller.
func NewManagedControllerServer(cfg config.Config, log zerolog.Logger, db *sql.DB, forges map[string]forge.Provider) (*Server, error) {
	lifecycleCtx, shutdownCancel := context.WithCancel(context.Background())
	limits := effectiveLimits(cfg.Limits)
	if db != nil {
		store.ConfigurePool(db, store.PoolConfig{
			MaxOpenConns:    limits.DB.MaxOpenConns,
			MaxIdleConns:    limits.DB.MaxIdleConns,
			ConnMaxLifetime: limits.DB.ConnMaxLifetime,
			ConnMaxIdleTime: limits.DB.ConnMaxIdleTime,
		})
	}
	s := &Server{
		cfg:            cfg,
		db:             db,
		forges:         forges,
		log:            log,
		lifecycleCtx:   lifecycleCtx,
		shutdownCancel: shutdownCancel,
		queries:        store.NewQueries(db),
		bus:            events.New(log),
		limits:         limits,
	}
	if err := initializeControllerServices(s, cfg, log, forges); err != nil {
		shutdownCancel()
		return nil, err
	}
	return s, nil
}

// configureRouter installs the base middleware for one trusted proxy hop.
func configureRouter(r chi.Router, log zerolog.Logger, clientIP ...func(http.Handler) http.Handler) {
	configureRouterWithHops(r, log, 1, clientIP...)
}

// configureRouterWithHops installs the base middleware. The client IP is the
// X-Forwarded-For entry forwardedHops from the right (http.forwarded_hops),
// or the TCP peer when forwardedHops is 0. clientIP, when non-nil, refines it
// right after (http.trusted_proxy_*).
func configureRouterWithHops(r chi.Router, log zerolog.Logger, forwardedHops int, clientIP ...func(http.Handler) http.Handler) {
	if forwardedHops > 0 {
		r.Use(middleware.ClientIPFromXFFTrustedProxies(forwardedHops))
	} else {
		r.Use(middleware.ClientIPFromRemoteAddr)
	}
	for _, mw := range clientIP {
		if mw != nil {
			r.Use(mw)
		}
	}
	r.Use(middleware.RequestID)
	r.Use(requestLogger(log))
	r.Use(middleware.Recoverer)
}

func initializeControllerServices(s *Server, cfg config.Config, log zerolog.Logger, forges map[string]forge.Provider) error {
	backend := normalizeArtifactBackend(cfg.ArtifactBackend)
	artifactStore, err := newArtifactStore(cfg, backend)
	if err != nil {
		return fmt.Errorf("initialize artifact backend %q: %w", backend, err)
	}
	secretscan.SetDevelopment(cfg.IsDevelopment())
	s.objStore = artifactStore
	s.fpackStore = fpackcas.NewStore(artifactStore)
	s.repoConfigLoader = repoconfig.NewLoader(forges, log)
	s.packagePolicy = packagepolicy.New(s.queries, packagepolicy.Options{
		FreshFor:           cfg.DepsDev.Interval,
		InstanceNamespaces: cfg.DepsDev.PrivateNamespaces,
	})
	providers := buildAdvisoryProviders(cfg, log, s.queries)
	advisoryCache := cache.New(s.queries, cache.Config{DefaultTTL: cfg.CacheTTL}, log)
	advisoryIngester := advisory.NewIngester(s.queries, log)
	// Triage authors advisory data through the same ingester every provider
	// uses, which is what makes an authored mapping indistinguishable
	// downstream from one that arrived from OSV.
	s.advisoryIngester = advisoryIngester
	s.advisoryScanner = scanner.New(s.queries, advisoryCache, advisoryIngester, s.bus, providers, log)
	s.advisoryProviders = configuredAdvisoryProviderNames(cfg.AdvisoryScan.Providers, providers)
	return nil
}

func initializeServerServices(s *Server, cfg config.Config, log zerolog.Logger, forges map[string]forge.Provider) error {
	success := false
	defer func() {
		if success || s.wsListener == nil {
			return
		}
		if err := s.wsListener.Close(); err != nil {
			log.Warn().Err(err).Msg("close postgres websocket listener after startup failure")
		}
		s.wsListener = nil
	}()

	initializeWebsocketFanout(s, cfg, log)
	if err := initializeControllerServices(s, cfg, log, forges); err != nil {
		return err
	}
	s.notifySvc = notify.NewService(s.queries, s.wsFanout, s.bus, log)
	deltaStore := delta.NewStoreAdapter(s.queries)
	s.deltaSvc = delta.NewService(deltaStore, log, deltaStore)
	// PR deltas apply the same presence rules as a branch's next snapshot:
	// the forge's change check and the org's producer policies (ADR-034 §6).
	s.deltaSvc.SetPresenceOptions(func(ctx context.Context, headSnapshotID uuid.UUID) (presence.Options, error) {
		snapshot, err := s.queries.GetSnapshotByID(ctx, headSnapshotID)
		if err != nil || snapshot == nil {
			return presence.Options{}, err
		}
		return s.presenceOptions(ctx, s.queries, snapshot)
	})
	s.onboardingSvc = repoconfig.NewOnboardingService(s.forges, log)
	s.inventorySvc = repoinventory.NewService(s.queries, s.forges, log)
	s.orgProvisionSvc = orgprovision.NewService(orgprovision.NewStoreAdapter(s.queries), s.enforcer, s.forges, cfg.AutoProvisionOrgs, log)
	s.permissionSyncSvc = permissionsync.NewService(permissionsync.NewStoreAdapter(s.queries), s.enforcer, s.forges, log).
		// A suspended grant is inert: somebody who could triage yesterday
		// cannot today, and without a notification the first symptom is a
		// queue quietly going unworked.
		WithPublisher(s.bus)
	s.complianceSvc = compliance.NewService(compliance.NewStoreAdapter(s.queries), log)
	s.toolCatalogSvc = toolcatalog.NewService(toolcatalog.NewStoreAdapter(s.queries))
	// ADR-035: the scanner catalog is embedded data; a distribution policy
	// that could fetch from an unapproved place fails startup, not a CI run.
	scanCatalog, err := scancatalog.Load()
	if err != nil {
		return fmt.Errorf("load scanner catalog: %w", err)
	}
	if err := cfg.ScannerDistribution.Validate(scanCatalog); err != nil {
		return err
	}
	s.scanCatalog = scanCatalog
	if err := s.prepareFouineRelease(); err != nil {
		return err
	}
	s.advisoryScanSlots = make(chan struct{}, max(1, cfg.AdvisoryScan.MaxConcurrency))
	if len(s.advisoryProviders) == 0 {
		log.Info().Strs("configured_providers", append([]string(nil), cfg.AdvisoryScan.Providers...)).Msg("advisory scanning disabled: no supported providers are configured")
	}
	if s.authMgr != nil && s.permissionSyncSvc != nil {
		s.authMgr.AddLoginHook(func(ctx context.Context, user *store.User, providerID string, token *oauth2.Token) {
			if err := s.permissionSyncSvc.SyncUser(ctx, user, providerID, token); err != nil {
				s.log.Error().Err(err).Str("user_id", user.ID.String()).Str("provider", providerID).Msg("failed to sync forge permissions after login")
			}
		})
	}
	if cfg.SecretScan.Enabled {
		secretProviders := buildSecretScanProviders(cfg, log)
		if len(secretProviders) > 0 {
			s.secretScanner = secretscan.NewScanner(secretProviders, s.queries, s.bus, log, cfg.SecretScan.TempDir)
			s.secretScanInteractiveSlots = make(chan struct{}, max(cfg.SecretScan.InteractiveMaxConcurrency, 1))
			s.secretScanBulkSlots = make(chan struct{}, max(cfg.SecretScan.BulkMaxConcurrency, 1))
			s.secretScanSlots = make(chan struct{}, max(cfg.SecretScan.MaxConcurrency, max(cfg.SecretScan.BulkMaxConcurrency, cfg.SecretScan.InteractiveMaxConcurrency)))
			// The synchronous push-check path blocks a caller's push, so it gets
			// its own small limiter rather than competing for worker slots.
			s.secretCheckSlots = make(chan struct{}, 2)
		} else {
			log.Info().Strs("configured_providers", append([]string(nil), cfg.SecretScan.Providers...)).Msg("secret scanning enabled but no providers are usable on this pod")
		}
	}
	s.retentionWorker = retention.NewWorker(retention.NewStoreAdapter(s.queries), s.objStore, s.queries, s.bus, log, cfg.RetentionPolicy, cfg.UploadWindow)
	// Integration secrets are sealed at rest when HIBOU_ENCRYPTION_KEY is
	// set; a malformed key refuses startup rather than storing plaintext.
	encryptionKey, err := notify.ParseEncryptionKey(cfg.EncryptionKey)
	if err != nil {
		return fmt.Errorf("encryption key: %w", err)
	}
	if err := notify.SetEncryptionKey(encryptionKey); err != nil {
		return fmt.Errorf("encryption key: %w", err)
	}
	// Secret-finding hashes are keyed, so they cannot be brute-forced from
	// the API or linked across instances.
	secretscan.SetHashPepperSource(cfg.SessionSecret)
	// A dedicated key (HIBOU_SECRET_HASH_KEY) takes precedence, so rotating
	// the session secret does not re-key finding hashes.
	secretscan.SetHashKey(cfg.SecretHashKey)
	// Forge tokens only go to http:// clone URLs in development.
	secretscan.SetDevelopment(cfg.IsDevelopment())
	if s.db != nil && cfg.DepInventory.Enabled {
		s.depExtractionSlots = make(chan struct{}, cfg.DepInventory.MaxConcurrency)
	}
	if s.db != nil && cfg.FouineScan.Enabled && cfg.Background.FouineScanEnabled {
		s.fouineScanSlots = make(chan struct{}, cfg.FouineScan.MaxConcurrency)
	}
	if cfg.GitMirror.Dir != "" {
		mirror, err := gitmirror.New(cfg.GitMirror.Dir)
		if err != nil {
			return fmt.Errorf("git mirror cache: %w", err)
		}
		s.gitMirror = mirror
	}
	if cfg.Worker.MaxMilliCPU > 0 || cfg.Worker.MaxMemBytes > 0 || cfg.Worker.ScratchBytes > 0 {
		s.workerBudget = workerbudget.New(workerbudget.Limits{
			MilliCPU:  cfg.Worker.MaxMilliCPU,
			MemBytes:  cfg.Worker.MaxMemBytes,
			DiskBytes: cfg.Worker.ScratchBytes,
		}, s.gitMirror.UsageBytes)
	}
	if s.db != nil && s.queries != nil {
		options := packagepolicy.Options{
			FreshFor:           cfg.DepsDev.Interval,
			InstanceNamespaces: cfg.DepsDev.PrivateNamespaces,
		}
		if cfg.DepsDev.Enabled {
			// On-demand lookups for versions the daily pass has not seen;
			// nil when the provider is off, so decisions say "not evaluated".
			options.Lookup = depsdev.New(cfg.DepsDev.URL, nil)
		}
		s.packagePolicy = packagepolicy.New(s.queries, options)
		if s.deltaSvc != nil {
			s.deltaSvc.SetPackagePolicy(s.packagePolicy.Evaluate, s.packagePolicy.DefaultPolicy())
		}
	}
	if s.deltaSvc != nil && s.queries != nil {
		// The shipped attribute (ADR-045 §6) for the gate: findings on
		// not-shipped components stay informational unless the not-shipped
		// gate says otherwise.
		s.deltaSvc.SetShippingLookup(func(ctx context.Context, orgID, repoID, snapshotID uuid.UUID) (map[uuid.UUID]shipped.Decision, error) {
			org, err := s.queries.GetOrganizationByID(ctx, orgID)
			if err != nil {
				return nil, err
			}
			repo, err := s.queries.GetRepositoryByID(ctx, repoID)
			if err != nil {
				return nil, err
			}
			decisions, _, err := s.shippedDecisions(ctx, org, repo, snapshotID)
			return decisions, err
		})
	}
	s.dispatcher = notify.NewDispatcher(s.queries, s.bus, cfg.BaseURL, log,
		&notify.SlackSender{},
		&notify.TeamsSender{},
		&notify.DiscordSender{},
		&notify.WebhookSender{},
		&notify.EmailSender{},
	)
	s.staleScanChecker = notify.NewStaleScanChecker(s.queries, s.bus, log)
	s.tokenExpiryChecker = notify.NewTokenExpiryChecker(s.queries, s.bus, log)
	s.gatePublisher = forge.NewGatePublisher(forges, s.deltaSvc, s.bus, forge.NewGatePublisherStoreAdapter(s.queries), repoConfigGateLoader{loader: s.repoConfigLoader}, wsGateNotifier{live: s.wsFanout, audience: s.queries}, cfg.BaseURL, log)
	s.gatePublisher.SetAdvisoryScanEnabled(s.advisoryScanner != nil && len(s.advisoryProviders) > 0)
	s.gatePublisher.SetCoverageCheck(s.prCoverageCheck)
	if s.objStore != nil && s.cfg.Background.ArtifactProcessingEnabled {
		s.gatePublisher.SetLicensePending(s.licensePending)
	}
	s.notifySvc.Subscribe()
	s.dispatcher.Subscribe()
	s.gatePublisher.Subscribe()
	s.registerDefaultWebhookHandlers()
	success = true
	return nil
}

func buildAdvisoryProviders(cfg config.Config, log zerolog.Logger, queries *store.Queries) map[string]provider.AdvisoryProvider {
	providers := map[string]provider.AdvisoryProvider{}
	for _, name := range cfg.AdvisoryScan.Providers {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "osv":
			providers["osv"] = osv.New(cfg.OSVURL, log).WithGitRanges(cfg.OSVGitRanges)
		case "trivy":
			providers["trivy"] = trivy.New(cfg.TriviURL, log)
		case "cvelistv5":
			providers["cvelistv5"] = cvelistv5.New(queries).WithMaxAge(4 * cfg.CVEFeed.Interval)
		}
	}
	return providers
}

func configuredAdvisoryProviderNames(configured []string, built map[string]provider.AdvisoryProvider) []string {
	providerNames := make([]string, 0, len(built))
	seen := make(map[string]struct{}, len(built))
	for _, name := range configured {
		normalized := strings.ToLower(strings.TrimSpace(name))
		if normalized == "" {
			continue
		}
		if _, ok := built[normalized]; !ok {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		providerNames = append(providerNames, normalized)
		seen[normalized] = struct{}{}
	}
	return providerNames
}

func initializeWebsocketFanout(s *Server, cfg config.Config, log zerolog.Logger) {
	s.wsHub = ws.NewHub(log)
	if s.authMgr != nil {
		// Logout and revocation close the user's live sockets on this replica;
		// others notice on their next session re-check.
		s.authMgr.AddRevokeHook(s.wsHub.CloseUser)
	}
	dispatcher := ws.NewDispatcher(s.wsHub, log)
	publisher, listener, bridgeActive := configureWebsocketBridge(s.db, cfg.DatabaseURL, dispatcher, log)
	s.wsListener = listener
	s.wsFanout = ws.NewFanout(publisher, dispatcher, bridgeActive, log)
}

func configureWebsocketBridge(db *sql.DB, databaseURL string, dispatcher *ws.Dispatcher, log zerolog.Logger) (ws.Publisher, closeableListener, bool) {
	if databaseURL == "" || db == nil {
		return nil, nil, false
	}

	listener, err := newBridgeListener(databaseURL, ws.DefaultChannel, dispatcher.Dispatch, log)
	if err != nil {
		log.Warn().Err(err).Msg("postgres websocket listener failed to start; using local-only live delivery on this replica")
		return nil, nil, false
	}

	return ws.NewPostgresPublisher(db, ws.DefaultChannel), listener, true
}

func normalizeArtifactBackend(backend string) string {
	trimmed := strings.TrimSpace(strings.ToLower(backend))
	if trimmed == "" {
		return "filesystem"
	}
	return trimmed
}

func newArtifactStore(cfg config.Config, backend string) (objstore.Store, error) {
	switch backend {
	case "filesystem":
		return objstore.NewFilesystemStore(cfg.ArtifactPath)
	case "s3":
		return objstore.NewS3Store(objstore.S3Config{
			Endpoint:        cfg.ArtifactS3.Endpoint,
			Region:          cfg.ArtifactS3.Region,
			Bucket:          cfg.ArtifactS3.Bucket,
			AccessKeyID:     cfg.ArtifactS3.AccessKeyID,
			SecretAccessKey: cfg.ArtifactS3.SecretAccessKey,
			UsePathStyle:    cfg.ArtifactS3.UsePathStyle,
			UseSSL:          cfg.ArtifactS3.UseSSL,
		})
	default:
		return nil, fmt.Errorf("unknown artifact backend %q", backend)
	}
}

func configureForgeProtection(s *Server, cfg config.Config, log zerolog.Logger) {
	s.forgeIPAllowlists = make(map[string]*forgeIPAllowlist)
	s.forgeLimiters = make(map[string]*ipRateLimiter)
	for _, fc := range cfg.Forges {
		if fc.DeliveryMode() == "poll" {
			continue
		}
		configureForgeAllowlist(s, fc, log)
		configureForgeRateLimiter(s, fc)
	}
}

func configureForgeAllowlist(s *Server, fc config.ForgeConfig, log zerolog.Logger) {
	if !fc.IPAllowlist && fc.AllowedCIDRs == "" {
		return
	}
	var source forgeIPSource
	if fc.Type == "github" {
		source = newGitHubIPSource(fc.URL)
	}
	cidrs := forgeDefaultCIDRs(fc, log)
	if source != nil || len(cidrs) > 0 {
		allowlist := newForgeIPAllowlist(s.lifecycleCtx, log, source, cidrs)
		allowlist.SetChangeHook(s.auditIPAllowlistChange(fc.ID))
		s.forgeIPAllowlists[fc.ID] = allowlist
	}
}

func configureForgeRateLimiter(s *Server, fc config.ForgeConfig) {
	if fc.RateLimitRPS > 0 {
		s.forgeLimiters[fc.ID] = newIPRateLimiter(s.lifecycleCtx, fc.RateLimitRPS, int(fc.RateLimitRPS)*5)
	}
}

// forgeDefaultCIDRs returns the static CIDR list for a forge. User-provided
// AllowedCIDRs always take precedence. For GitLab SaaS (no custom URL),
// built-in defaults are used when none are specified.
func forgeDefaultCIDRs(fc config.ForgeConfig, log zerolog.Logger) []string {
	if fc.AllowedCIDRs != "" {
		return strings.Split(fc.AllowedCIDRs, ",")
	}

	if fc.Type == "gitlab" {
		if fc.URL == "" {
			log.Info().Str("forge", fc.ID).Msg("using built-in GitLab SaaS IP ranges")
			return gitlabSaaSCIDRs
		}
		log.Warn().Str("forge", fc.ID).Msg("self-hosted GitLab with IP allowlist but no AllowedCIDRs configured")
	}

	return nil
}

func (s *Server) routes(siteFS fs.FS) {
	// With metrics.port set, /metrics lives on its own listener only
	// (cmd/serve.go) and must not leak through the application port.
	if s.cfg.Metrics.Enabled && s.cfg.Metrics.Port == 0 {
		s.router.Handle("/metrics", s.MetricsHandler())
	}
	// Idempotent; covers a Server assembled without New (tests).
	s.limits = effectiveLimits(s.limits)
	if s.uploadSlots == nil {
		s.uploadSlots = make(chan struct{}, s.limits.Upload.MaxConcurrent)
	}
	limitScans := rateLimitMiddleware(s.rateLimiters.scan, principalRateKey)
	s.router.Route("/api/v1", func(r chi.Router) {
		// Probes: kubelet polls these, never rate limited.
		r.Get("/health", s.handleHealth)
		r.Get("/ready", s.handleReady)
		r.Get("/metrics", s.handleMetrics)
		r.Group(func(r chi.Router) {
			r.Use(rateLimitMiddleware(s.rateLimiters.anonymous, ipRateKey))
			r.Get("/bin/version", s.handleBinVersion)
			r.Get("/bin/{os}/{arch}", s.handleBinDownload)
			r.Get("/bin/fouine/{os}/{arch}", s.handleFouineBinDownload)
			r.Get("/version", s.handleVersion)
			r.Get("/schemas/hibou-config.schema.json", s.handleGetConfigSchema)
			r.Get("/ws", s.wsHub.HTTPHandler(s.authMgr, s.queries))
			// Swagger UI is opt-in (default: development).
			if s.cfg.APIDocsEnabled {
				r.Get("/docs/*", swaggerDocsHandler())
			}
			// Public: the login page shows announcement banners too.
			r.Get("/instance/banners", s.handleListActiveBanners)
			// Incidents (ADR-053): a signed acknowledgement link, the client
			// portal (its own client-bound token) and tracker webhooks (a
			// shared secret). Each authorises itself; none reaches a session.
			r.Get("/incident-ack/{deliveryID}", s.handleIncidentAck)
			r.Get("/portal/notices", s.handlePortalList)
			r.Get("/portal/notices/{deliveryID}/documents/{sha256}", s.handlePortalDocument)
			r.Post("/hooks/incident-tracker/{integrationID}", s.handleIncidentTrackerWebhook)
		})
		r.Group(func(r chi.Router) {
			r.Use(rateLimitMiddleware(s.rateLimiters.auth, ipRateKey))
			// logout and dev-login are cookie-bearing POSTs.
			r.Use(s.csrfProtection)
			r.Get("/auth/providers", auth.ProvidersHandler(s.authMgr))
			r.Get("/auth/login", auth.LoginHandler(s.authMgr))
			r.Get("/auth/callback", s.handleAuthCallback)
			r.Post("/auth/logout", auth.LogoutHandler(s.authMgr))
			r.Post("/auth/dev-login", auth.DevLoginHandler(s.authMgr))
			// ADR-043 device login: unauthenticated RFC 8628 endpoints the CLI
			// and IDE clients call (no cookie, so CSRF passes them through).
			r.With(rateLimitMiddleware(s.rateLimiters.deviceCode, ipRateKey)).Post("/auth/device/code", s.handleDeviceCode)
			r.Post("/auth/device/token", s.handleDeviceToken)
		})
		r.Route("/webhooks/{provider}", func(r chi.Router) {
			r.Use(s.webhookProtection)
			r.Post("/", s.handleWebhook)
		})

		r.Group(func(r chi.Router) {
			// Failed bearer tokens are throttled per client IP before the
			// token lookup (authFailureGate), counted right after it.
			r.Use(s.authFailureGate)
			r.Use(auth.SessionAuth(s.authMgr, s.queries))
			r.Use(s.authFailureCount)
			// Cookie-authenticated writes only: bearer requests and safe
			// methods pass straight through.
			r.Use(s.csrfProtection)
			r.Use(s.tokenScopeGuard)
			// SessionAuth only identifies; without this every handler had to
			// remember to refuse anonymous callers (security audit §4.2).
			r.Use(s.requirePrincipal)
			r.Use(rateLimitMiddleware(s.rateLimiters.api, principalRateKey))
			r.Use(s.requestTimeoutMiddleware)
			r.Get("/users/me", s.handleGetMe)
			r.Post("/repos/{repoID}/push-hints", s.handlePushHints)
			r.Get("/repos/{repoID}/commits/{commitSHA}/completion", s.handleCommitCompletionStatus)
			r.Get("/me/home", s.handleHome)
			// ADR-043 approval page: browser session only, user-code lookups
			// limited per user.
			r.Group(func(r chi.Router) {
				r.Use(rateLimitMiddleware(s.rateLimiters.deviceLookup, principalRateKey))
				r.Get("/auth/device", s.handleDeviceLookup)
				r.Post("/auth/device/approve", s.handleDeviceApprove)
				r.Post("/auth/device/deny", s.handleDeviceDeny)
			})
			// ADR-037: embedded MITRE catalog (reference data, no tenant data).
			r.Get("/cwe", s.handleSearchCWECatalog)
			r.Get("/scanner-catalog", s.handleGetScannerCatalog)
			r.Get("/cwe/sets", s.handleListCWESets)
			// Tools: compare two SBOM files no repository holds.
			r.Post("/tools/sbom/compare", s.handleCompareLocalSBOMs)
			r.Get("/instance/settings/banners", s.handleGetBannerSettings)
			r.Put("/instance/settings/banners", s.handleUpdateBannerSettings)
			r.Get("/instance/settings/admins", s.handleListInstanceAdmins)
			r.Get("/instance/jobs/overview", s.handleInstanceJobsOverview)
			r.Get("/instance/jobs/timeline", s.handleInstanceJobsTimeline)
			r.Get("/instance/jobs/stats", s.handleInstanceJobsStats)
			r.Get("/instance/storage", s.handleInstanceStorage)
			r.Get("/instance/forges/confinement", s.handleInstanceForgeConfinement)
			r.Get("/instance/forges/events", s.handleForgeDeliveryStatus)
			r.Get("/instance/audit-logs", s.handleListInstanceAuditLogs)
			// ADR-028. `advisories` not `cves`: the namespace has to hold
			// `HSA-*` once an advisory exists that no CVE covers (§10).
			r.Route("/instance/advisories", func(r chi.Router) {
				// Filtered by product only. An unfiltered list is refused:
				// §13 keeps the mirror as infrastructure, not a browser.
				r.Get("/", s.handleListAdvisories)
				r.Get("/events", s.handleAdvisoryEvents)
				// Instance-scoped: "Apache Tomcat means these artifacts" is a
				// fact about the world, not about one organization.
				r.Route("/watches", func(r chi.Router) {
					r.Get("/", s.handleListWatches)
					r.Post("/", s.handleCreateWatch)
					r.Get("/candidates", s.handleListWatchCandidates)
					r.Delete("/{watchID}", s.handleDeleteWatch)
				})
				r.Get("/{advisoryID}/events", s.handleAdvisoryTimeline)
			})
			// The cross-org answer to "what can this person do everywhere",
			// and the only home for roles no forge has an opinion about.
			r.Get("/instance/members", s.handleListInstanceMembers)
			r.Post("/instance/members/grants", s.handleGrantLocalRole)
			r.Post("/instance/members/revocations", s.handleRevokeLocalRole)
			r.Post("/instance/users/{userID}/anonymize", s.handleAnonymizeUser)
			r.Get("/notifications", s.notifySvc.HandleListNotifications)
			r.Get("/notifications/unread-count", s.notifySvc.HandleUnreadCount)
			r.Post("/notifications/{id}/read", s.notifySvc.HandleMarkRead)
			r.Post("/notifications/read-all", s.notifySvc.HandleMarkAllRead)
			r.Route("/users/me/api-keys", func(r chi.Router) {
				r.Post("/", s.handleCreateAPIKey)
				r.Get("/", s.handleListAPIKeys)
				r.Delete("/current", s.handleRevokeCurrentAPIKey)
				r.Patch("/{keyID}", s.handleUpdateAPIKey)
				r.Delete("/{keyID}", s.handleDeleteAPIKey)
				r.Post("/{keyID}/rotate", s.handleRotateAPIKey)
			})
			r.Route("/users/me/search-presets", func(r chi.Router) {
				r.Get("/", s.handleListSearchPresets)
				r.Post("/", s.handleCreateSearchPreset)
				r.Put("/{presetID}", s.handleUpdateSearchPreset)
				r.Delete("/{presetID}", s.handleDeleteSearchPreset)
			})
			r.Route("/orgs", func(r chi.Router) {
				r.Get("/onboardable", s.handleListOnboardableOrgs)
				r.Post("/", s.handleCreateOrg)
				r.Get("/", s.handleListOrgs)
				r.Route("/{provider}/{slug}", func(r chi.Router) {
					r.Get("/", s.handleGetOrg)
					r.Put("/", s.handleUpdateOrg)
					r.Delete("/", s.handleDeleteOrg)
					r.Get("/dashboard", s.handleGetOrgDashboard)
					r.Get("/vulnerabilities", s.handleListOrgVulnerabilities)
					r.Get("/cwes", s.handleListOrgCWEs)
					r.Get("/components", s.handleListOrgComponents)
					r.Get("/scorecards", s.handleGetOrgScorecard)
					// Package policy (ADR-048): registry proxies, CI steps and agents
					// ask before a version is used; admins record acceptances.
					r.Get("/policy/packages", s.handlePackagePolicy)
					r.Post("/policy/packages", s.handlePackagePolicy)
					r.Get("/policy/packages/acceptances", s.handleListPackagePolicyAcceptances)
					r.Post("/policy/packages/acceptances", s.handleAcceptPackagePolicy)
					r.Delete("/policy/packages/acceptances", s.handleRevokePackagePolicyAcceptance)
					// Organization not-shipped list (ADR-045 §6).
					// Stateless matching for the CLI's local scans (ADR-046 §2).
					r.Post("/advisories/match", s.handleMatchAdvisories)
					// Offline advisory database for air-gapped scans (ADR-046 step 6).
					r.Get("/advisories/export", s.handleExportAdvisories)
					r.Get("/dependencies/not-shipped", s.handleListOrgNotShipped)
					r.Post("/dependencies/not-shipped", s.handleAddOrgNotShipped)
					r.Delete("/dependencies/not-shipped/{entryID}", s.handleDeleteOrgNotShipped)
					r.With(limitScans).Post("/components/scan", s.handleTriggerOrgComponentScan)
					r.Get("/licenses", s.handleGetOrgLicenses)
					r.Get("/licenses/components", s.handleListOrgLicenseComponents)
					r.Get("/licenses/lookups", s.handleLicenseLookups)
					r.Put("/licenses/lookups", s.handleLicenseLookups)
					r.Get("/licenses/policy", s.handleGetOrgLicensePolicy)
					r.Put("/licenses/policy", s.handleUpdateOrgLicensePolicy)
					r.Post("/licenses/simulate", s.handleSimulateOrgLicensePolicy)
					r.Get("/products/posture", s.handleGetOrgProductPosture)
					r.Get("/compliance/export", s.handleComplianceExport)
					r.Get("/compliance/iso27001", s.handleISO27001Export)
					r.Get("/compliance/soa", s.handleSoAExport)
					r.Get("/settings", s.handleGetOrgSettings)
					r.Put("/settings", s.handleUpdateOrgSettings)
					r.Get("/sast-policy", s.handleOrgSASTPolicy)
					r.Put("/sast-policy", s.handleOrgSASTPolicy)
					r.Get("/audit-logs", s.handleListAuditLogs)
					r.Route("/api-keys", func(r chi.Router) {
						r.Get("/", s.handleListOrgAPIKeys)
						r.Get("/exposure", s.handleListOrgTokenExposure)
						r.Post("/", s.handleCreateOrgAPIKey)
						r.Patch("/{keyID}", s.handleUpdateOrgAPIKey)
						r.Delete("/{keyID}", s.handleDeleteOrgAPIKey)
						r.Post("/{keyID}/rotate", s.handleRotateOrgAPIKey)
						r.Post("/{keyID}/approve", s.handleApproveOrgAPIKey)
						r.Post("/{keyID}/reject", s.handleRejectOrgAPIKey)
					})
					r.Get("/tool-catalog", s.handleGetToolCatalog)
					r.Route("/rulepacks", func(r chi.Router) {
						r.Get("/releases", s.handleListRulepackReleases)
						r.Post("/releases", s.handlePublishRulepackRelease)
						r.Get("/blobs/{digest}", s.handleGetRulepackBlob)
						r.Get("/trust-policy", s.handleGetRulepackTrustPolicy)
						r.Put("/trust-policy", s.handlePutRulepackTrustPolicy)
						r.Post("/verifications/run", s.handleRunRulepackVerification)
						r.Get("/stacks", s.handleListRulepackStacks)
						r.Post("/stacks/{stackID}/activate", s.handleActivateRulepackStack)
						r.Post("/stacks/{stackID}/rollback", s.handleRollbackRulepackStack)
						r.Post("/cutover/evaluate", s.handleEvaluateRulepackCutover)
					})
					r.Route("/categories", func(r chi.Router) {
						r.Post("/backfill", s.handleBackfillFindingCategories)
						r.Get("/facets", s.handleGetCategoryFacets)
						r.Get("/rollout", s.handleGetCategoryRollout)
						r.Put("/rollout", s.handlePutCategoryRollout)
					})
					r.Get("/producer-policies", s.handleListProducerPolicies)
					r.Get("/scanner-requirements", s.handleGetScannerRequirements)
					r.Get("/scan-coverage", s.handleGetOrgScanCoverage)
					r.Post("/scanner-settings/bulk", s.handleBulkScannerSetting)
					r.With(limitScans).Post("/scan-coverage/refresh", s.handleRefreshOrgScanCoverage)
					r.Put("/scanner-requirements", s.handleSetScannerRequirement)
					r.Delete("/scanner-requirements", s.handleDeleteScannerRequirement)
					r.Post("/coverage-exceptions/{exceptionID}/decision", s.handleDecideCoverageException)
					r.Put("/producer-policies", s.handleSetProducerPolicy)
					r.Delete("/producer-policies", s.handleDeleteProducerPolicy)
					r.Get("/search", s.handleGlobalSearch)
					r.Route("/members", func(r chi.Router) {
						r.Get("/", s.handleListOrgMembers)
						r.Post("/", s.handleAddOrgMember)
						r.Put("/{userID}/role", s.handleUpdateOrgMemberRole)
						r.Delete("/{userID}", s.handleRemoveOrgMember)
					})
					// Watched software (ADR-028): products tracked by the name
					// their vendor publishes advisories under, because no
					// upstream record maps them to package coordinates.
					// Triage: the queue where a person supplies the package
					// identity no upstream record carries.
					r.Route("/triage", func(r chi.Router) {
						r.Get("/", s.handleListTriageQueue)
						r.Get("/{itemID}", s.handleGetTriageItem)
						r.Post("/{itemID}/decision", s.handleDecideTriageItem)
					})
					r.Route("/integrations", func(r chi.Router) {
						r.Post("/", s.handleCreateIntegration)
						r.Get("/", s.handleListIntegrations)
						r.Route("/{integrationID}", func(r chi.Router) {
							r.Get("/", s.handleGetIntegration)
							r.Get("/health", s.handleGetIntegrationHealth)
							r.Post("/replay", s.handleReplayIntegration)
							r.Put("/", s.handleUpdateIntegration)
							r.Delete("/", s.handleDeleteIntegration)
						})
					})
					r.Route("/notification-rules", func(r chi.Router) {
						r.Post("/", s.handleCreateNotificationRule)
						r.Post("/dry-run", s.handleDryRunNotificationRule)
						r.Get("/", s.handleListNotificationRules)
						r.Route("/{ruleID}", func(r chi.Router) {
							r.Get("/", s.handleGetNotificationRule)
							r.Put("/", s.handleUpdateNotificationRule)
							r.Delete("/", s.handleDeleteNotificationRule)
						})
					})
					r.Route("/quality-gates", func(r chi.Router) {
						r.Post("/", s.handleCreateQualityGate)
						r.Get("/", s.handleListQualityGates)
						r.Route("/{gateID}", func(r chi.Router) {
							r.Get("/", s.handleGetQualityGate)
							r.Put("/", s.handleUpdateQualityGate)
							r.Delete("/", s.handleDeleteQualityGate)
						})
					})
					r.Route("/clients", func(r chi.Router) {
						r.Post("/", s.handleCreateClient)
						r.Get("/", s.handleListClients)
						r.Get("/label-keys", s.handleListClientLabelKeys)
						r.Route("/{clientSlug}", func(r chi.Router) {
							r.Get("/", s.handleGetClient)
							r.Put("/", s.handleUpdateClient)
							r.Delete("/", s.handleDeleteClient)
							r.Get("/deployments", s.handleListClientDeployments)
							r.Post("/deployments", s.handleCreateDeployment)
							r.Get("/impact", s.handleGetClientImpact)
							r.Get("/delivery", s.handleGetClientDelivery)
							r.Put("/delivery", s.handlePutClientDelivery)
							r.Get("/incident-deliveries", s.handleListClientIncidentDeliveries)
							r.Get("/portal-tokens", s.handleListPortalTokens)
							r.Post("/portal-tokens", s.handleCreatePortalToken)
							r.Delete("/portal-tokens/{tokenID}", s.handleRevokePortalToken)
						})
					})
					r.Get("/incident-settings", s.handleGetIncidentSettings)
					r.Put("/incident-settings", s.handlePutIncidentSettings)
					r.Get("/autolinks", s.handleListAutolinks)
					r.Post("/autolinks", s.handleCreateAutolink)
					r.Delete("/autolinks/{autolinkID}", s.handleDeleteAutolink)
					r.Route("/incidents", func(r chi.Router) {
						r.Get("/", s.handleListIncidents)
						r.Post("/", s.handleOpenIncident)
						r.Route("/{number}", func(r chi.Router) {
							r.Get("/", s.handleGetIncident)
							r.Patch("/", s.handleUpdateIncident)
							r.Post("/decide", s.handleDecideIncident)
							r.Post("/decision/approve", s.handleApproveIncidentDecision)
							r.Post("/withdraw", s.handleWithdrawIncident)
							r.Post("/merge", s.handleMergeIncident)
							r.Get("/merge-candidates", s.handleIncidentMergeCandidates)
							r.Post("/merge/approve", s.handleApproveIncidentMerge)
							r.Post("/merge/cancel", s.handleCancelIncidentMerge)
							r.Post("/fix-available", s.handleIncidentFixAvailable)
							r.Post("/reconcile", s.handleReconcileIncident)
							r.Post("/notes", s.handleIncidentNote)
							r.Post("/scope", s.handleIncidentScope)
							r.Post("/statements", s.handleIncidentStatement)
							r.Post("/actions/{actionID}/{op}", s.handleIncidentActionOp)
							r.Get("/filing-draft", s.handleIncidentFilingDraft)
							r.Post("/deliveries", s.handleIncidentDeliver)
							r.Post("/deliveries/{deliveryID}/approve", s.handleApproveIncidentDelivery)
							r.Post("/deliveries/{deliveryID}/verify", s.handleVerifyIncidentDelivery)
							r.Get("/documents/{sha256}", s.handleGetIncidentDocument)
							r.Get("/dossier", s.handleIncidentDossier)
						})
					})
					r.Route("/teams", func(r chi.Router) {
						r.Post("/", s.handleCreateTeam)
						r.Get("/", s.handleListTeams)
						r.Route("/{teamSlug}", func(r chi.Router) {
							r.Get("/", s.handleGetTeam)
							r.Put("/", s.handleUpdateTeam)
							r.Delete("/", s.handleDeleteTeam)
							r.Route("/members", func(r chi.Router) {
								r.Get("/", s.handleListTeamMembers)
								r.Post("/", s.handleAddTeamMember)
								r.Put("/{userID}/role", s.handleUpdateTeamMemberRole)
								r.Delete("/{userID}", s.handleRemoveTeamMember)
							})
						})
					})
					r.With(limitScans).Post("/sca/enable", s.handleEnableSCA)
					r.Put("/remediation/consent", s.handleRemediationConsent)
					r.Get("/remediation/maintenance-settings", s.handleManagedMaintenanceSettings)
					r.Put("/remediation/maintenance-settings", s.handleManagedMaintenanceSettingsUpdate)
					r.Route("/repos", func(r chi.Router) {
						r.Post("/", s.handleEnrollRepo)
						r.With(limitScans).Post("/sync", s.handleSyncRepos)
						r.Get("/", s.handleListRepos)
						r.Put("/{repoSlug}", s.handleUpdateRepo)
						r.Delete("/{repoSlug}", s.handleRemoveRepo)
						r.Get("/{repoSlug}/removal-preview", s.handleGetRepositoryRemovalPreview)
						r.Get("/{repoSlug}", s.handleGetRepo)
						s.managedRoutes(r)
						r.Get("/{repoSlug}/releases", s.handleListReleases)
						r.Post("/{repoSlug}/releases/{releaseID}/divergence", s.handleResolveReleaseDivergence)
						r.Post("/{repoSlug}/releases/{releaseID}/clients", s.handleAddReleaseClient)
						r.Delete("/{repoSlug}/releases/{releaseID}/clients/{deploymentID}", s.handleRemoveReleaseClient)
						r.Get("/{repoSlug}/refs", s.handleListRefs)
						r.Get("/{repoSlug}/refs/enhanced", s.handleListRefsEnhanced)
						r.Get("/{repoSlug}/snapshots", s.handleListSnapshots)
						r.Get("/{repoSlug}/snapshots/{snapshotID}/files", s.handleListSnapshotFiles)
						r.Get("/{repoSlug}/snapshots/{snapshotID}/files.zip", s.handleDownloadSnapshotArchive)
						r.Get("/{repoSlug}/snapshots/{snapshotID}/files/{artifactID}", s.handleDownloadSnapshotFile)
						r.Get("/{repoSlug}/snapshots/{snapshotID}/coverage-source", s.handleGetCoverageSource)
						r.Get("/{repoSlug}/snapshots/{snapshotID}/producer-runs", s.handleGetSnapshotProducerRuns)
						r.Get("/{repoSlug}/applicability", s.handleGetRepoApplicability)
						r.With(limitScans).Post("/{repoSlug}/applicability/refresh", s.handleRefreshRepoApplicability)
						r.Post("/{repoSlug}/scan-plans", s.handleCreateScanPlan)
						r.Get("/{repoSlug}/pr-checks", s.handlePRChecks)
						r.Put("/{repoSlug}/pr-checks", s.handlePRChecks)
						r.With(limitScans).Post("/{repoSlug}/pr-checks/backfill", s.handlePRChecks)
						r.Get("/{repoSlug}/sast-policy", s.handleRepoSASTPolicy)
						r.Put("/{repoSlug}/sast-policy", s.handleRepoSASTPolicy)
						r.Post("/{repoSlug}/sast-policy/resume", s.handleResumeRepoSASTWorker)
						r.Get("/{repoSlug}/scanner-settings", s.handleGetRepoScannerSettings)
						r.Get("/{repoSlug}/scan-coverage", s.handleGetRepoScanCoverage)
						r.Put("/{repoSlug}/scanner-settings", s.handleSetRepoScannerSetting)
						r.Post("/{repoSlug}/coverage-exceptions", s.handleRequestCoverageException)
						r.Get("/{repoSlug}/scope-overrides", s.handleListScopeOverrides)
						r.Post("/{repoSlug}/scope-overrides", s.handleCreateScopeOverride)
						r.Delete("/{repoSlug}/scope-overrides", s.handleDeleteScopeOverride)
						r.Get("/{repoSlug}/scan-plans/{planID}", s.handleGetScanPlan)
						r.Post("/{repoSlug}/sbom/compare", s.handleCompareSBOMs)
						r.Get("/{repoSlug}/compare", s.handleCompareRefs)
						r.Get("/{repoSlug}/trends", s.handleGetTrends)
						r.Get("/{repoSlug}/findings", s.handleGetRefFindings)
						r.Post("/{repoSlug}/findings", s.handleCreateFinding)
						r.Get("/{repoSlug}/findings/facets", s.handleGetRefFindingFacets)
						r.Get("/{repoSlug}/vulnerabilities", s.handleGetRefFindings)
						r.Get("/{repoSlug}/vulnerabilities/facets", s.handleGetRefFindingFacets)
						r.Get("/{repoSlug}/vulnerabilities/rules", s.handleGetRefRules)
						r.Get("/{repoSlug}/cwes", s.handleGetRefCWEs)
						r.Get("/{repoSlug}/vulnerabilities/fingerprints", s.handleGetRefFindingFingerprints)
						r.Get("/{repoSlug}/findings/{fingerprint}", s.handleGetFindingDetail)
						r.Get("/{repoSlug}/findings/{fingerprint}/history", s.handleGetFindingHistory)
						r.Put("/{repoSlug}/findings/{fingerprint}/cwes", s.handleSetFindingCWEs)
						r.Post("/{repoSlug}/findings/{fingerprint}/reassert", s.handleReassertFinding)
						r.Post("/{repoSlug}/findings/{fingerprint}/retract", s.handleRetractFinding)
						r.Post("/{repoSlug}/findings/{fingerprint}/resolve", s.handleResolveFinding)
						r.Post("/{repoSlug}/reachability", s.handleSubmitReachability)
						r.Put("/{repoSlug}/vulnerabilities/acceptance", s.handleBatchFindingAcceptance)
						r.Put("/{repoSlug}/vulnerabilities/{vulnID}/acceptance", s.handleSetFindingAcceptance)
						r.Put("/{repoSlug}/vulnerabilities/{vulnID}/dispute", s.handleSetFindingDispute)
						r.Delete("/{repoSlug}/vulnerabilities/{vulnID}/dispute", s.handleDeleteFindingDispute)
						r.Post("/{repoSlug}/vulnerabilities/{vulnID}/revocation", s.handleAttestSecretRevocation)
						r.Get("/{repoSlug}/vulnerabilities/{vulnID}/revocation", s.handleListSecretAttestations)
						r.Post("/{repoSlug}/vulnerabilities/{vulnID}/recheck", s.handleRecheckSecret)
						r.Get("/{repoSlug}/vulnerabilities/{vulnID}/incidents", s.handleFindingIncident)
						r.Get("/{repoSlug}/incidents", s.handleListRepoIncidents)
						r.Get("/{repoSlug}/incident-rules", s.handleGetRepoIncidentRules)
						r.Get("/{repoSlug}/first-party-advisories", s.handleListFirstPartyAdvisories)
						r.Post("/{repoSlug}/first-party-advisories", s.handleCreateFirstPartyAdvisory)
						r.Get("/{repoSlug}/finding-acceptances", s.handleListFindingAcceptances)
						r.Get("/{repoSlug}/components", s.handleGetRefComponents)
						r.With(limitScans).Post("/{repoSlug}/components/scan", s.handleTriggerComponentScan)
						r.With(limitScans).Post("/{repoSlug}/secrets/scan", s.handleTriggerSecretScan)
						r.Get("/{repoSlug}/secrets/jobs", s.handleListSecretScanJobs)
						r.Post("/{repoSlug}/secrets/{vulnID}/validate", s.handleSecretValidate)
						r.Post("/{repoSlug}/secrets/{vulnID}/blast-radius", s.handleSecretBlastRadius)
						r.Post("/{repoSlug}/secrets/{vulnID}/revoke", s.handleSecretRevoke)
						r.With(limitScans).Post("/{repoSlug}/dependencies/extract", s.handleTriggerDepExtraction)
						r.With(limitScans).Post("/{repoSlug}/fouine-scan", s.handleTriggerFouineScan)
						r.Get("/{repoSlug}/fouine-cache/packs/{digest}", s.handleGetFouineCachePack)
						r.Put("/{repoSlug}/fouine-cache/packs/{digest}", s.handlePutFouineCachePack)
						r.Get("/{repoSlug}/dependencies/extraction", s.handleGetDepExtractionStatus)
						// Shipped attribute and the repository not-shipped list (ADR-045 §6).
						r.Get("/{repoSlug}/dependencies/shipping", s.handleGetDependencyShipping)
						r.Get("/{repoSlug}/notices", s.handleGetRepoNotices)
						r.Post("/{repoSlug}/notices/prefetch", s.handlePrefetchNotices)
						r.Get("/{repoSlug}/products/posture", s.handleGetRepoProductPosture)
						r.Post("/{repoSlug}/dependencies/not-shipped", s.handleAddRepoNotShipped)
						r.Delete("/{repoSlug}/dependencies/not-shipped/{entryID}", s.handleDeleteRepoNotShipped)
						r.With(limitScans).Post("/{repoSlug}/releases/extract-all", s.handleExtractAllReleases)
						r.With(limitScans).Post("/{repoSlug}/releases/{releaseID}/extract", s.handleExtractReleaseDependencies)
						// Release inventory sources (ADR-046 §4): deliverables analysed by the CLI, revocation by admins.
						r.Get("/{repoSlug}/releases/{releaseID}/notice-evaluations", s.handleReleaseNotices)
						r.Get("/{repoSlug}/releases/{releaseID}/sources", s.handleListReleaseSources)
						r.Post("/{repoSlug}/releases/{releaseID}/notice-evaluations", s.handleReleaseNotices)
						r.Post("/{repoSlug}/releases/{releaseID}/sources", s.handleRecordReleaseSource)
						r.Post("/{repoSlug}/releases/{releaseID}/sources/{sourceID}/revoke", s.handleRevokeReleaseSource)
						r.Post("/{repoSlug}/releases/{releaseID}/sources/{sourceID}/restore", s.handleRestoreReleaseSource)
						r.Get("/{repoSlug}/components/graph", s.handleGetRefComponentGraph)
						r.Get("/{repoSlug}/summary", s.handleGetRefSummary)
						r.Get("/{repoSlug}/coverage", s.handleGetCoverage)
						r.Get("/{repoSlug}/tests", s.handleGetTests)
						r.Get("/{repoSlug}/config", s.handleGetRepoConfig)
						r.Get("/{repoSlug}/config/effective", s.handleGetEffectiveRepoConfig)
						r.Get("/{repoSlug}/onboard", s.handleGetOnboardingStatus)
						r.Post("/{repoSlug}/onboard", s.handleOnboardRepo)
						r.Route("/{repoSlug}/vex", func(r chi.Router) {
							r.Post("/", s.handleCreateVEXStatement)
							r.Get("/", s.handleListVEXStatements)
							r.Get("/export", s.handleExportVEX)
							r.Get("/{statementID}", s.handleGetVEXStatement)
							r.Put("/{statementID}", s.handleUpdateVEXStatement)
							r.Delete("/{statementID}", s.handleDeleteVEXStatement)
							r.Get("/{statementID}/history", s.handleGetVEXStatementHistory)
							r.Post("/{statementID}/approve", s.handleApproveVEXStatement)
						})
						r.Route("/{repoSlug}/delta", func(r chi.Router) {
							r.Get("/", s.handleGetDelta)
						})
						r.Get("/{repoSlug}/pulls/{pr}/gate", s.handleGetPRGate)
					})
				})
			})
			r.Post("/secret-scan/check", s.handleSecretScanCheck)
			r.With(rateLimitMiddleware(s.rateLimiters.upload, principalRateKey), s.uploadConcurrencyMiddleware).Post("/upload", s.handleUploadAuto)
			r.Get("/uploads/{id}/status", s.handleGetUploadStatus)
		})
	})

	if siteFS != nil {
		s.router.Handle("/*", spaHandler(siteFS))
	} else {
		s.router.Handle("/*", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `<!DOCTYPE html><html><head><title>Hibou</title></head><body style="font-family:system-ui;background:#0d1117;color:#c9d1d9;display:flex;align-items:center;justify-content:center;height:100vh;margin:0"><div style="text-align:center"><h1>🦉 Hibou</h1><p>Frontend not built. Run <code style="background:#161b22;padding:2px 8px;border-radius:4px">make build-frontend</code> then restart,<br>or use the Vite dev server on <a href="http://localhost:8586" style="color:#58a6ff">port 8586</a>.</p></div></body></html>`)
		}))
	}
}

// webhookProtection dynamically applies per-forge IP allowlisting and rate
// limiting based on the {provider} URL parameter.
func (s *Server) webhookProtection(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provider := chi.URLParam(r, "provider")
		handler := next

		if lim, ok := s.forgeLimiters[provider]; ok {
			handler = lim.Middleware(handler)
		}
		if al, ok := s.forgeIPAllowlists[provider]; ok {
			handler = al.Middleware(handler)
		}

		handler.ServeHTTP(w, r)
	})
}

// startBackgroundLoops launches the enabled background workers as goroutines
// bound to runtimeCtx.
func (s *Server) startBackgroundLoops(runtimeCtx context.Context) {
	loops := make([]string, 0, 10)
	if s.permissionSyncSvc != nil {
		// Removed forge members lose access without signing in again.
		loops = append(loops, "membership_revalidation")
		go s.permissionSyncSvc.RunRevalidation(runtimeCtx, permissionsync.DefaultRevalidationInterval)
	}
	if s.orgProvisionSvc != nil {
		// Orgs bound by login only stay open to a forge-rename takeover until
		// their immutable account id is recorded (security audit §3.3).
		go func() {
			if err := s.orgProvisionSvc.BackfillForgeAccountIDs(runtimeCtx); err != nil {
				s.log.Warn().Err(err).Msg("backfill forge account ids")
			}
		}()
	}
	if s.queries != nil {
		loops = append(loops, "device_auth_cleanup")
		go s.runDeviceAuthCleanupLoop(runtimeCtx)
	}
	if s.retentionWorker != nil && s.cfg.Background.RetentionEnabled {
		loops = append(loops, "retention")
		go s.runRetentionLoop(runtimeCtx)
	}
	if s.cfg.Background.StalePendingEnabled {
		loops = append(loops, "stale_pending")
		go s.runStalePendingLoop(runtimeCtx)
	}
	if s.objStore != nil && s.cfg.Background.ArtifactProcessingEnabled {
		loops = append(loops, "artifact_processing")
		go s.runArtifactProcessingLoop(runtimeCtx)
		go s.runLicenseLoop(runtimeCtx)
	}
	if s.advisoryScanner != nil && len(s.advisoryProviders) > 0 && s.cfg.AdvisoryScan.Interval > 0 {
		loops = append(loops, "advisory_scan")
		go s.runAdvisoryScanLoop(s.advisoryScanContext())
	}
	if s.db != nil && len(s.forges) > 0 {
		for _, fc := range s.cfg.Forges {
			if fc.PollingEnabled() {
				loops = append(loops, "forge_reconciliation")
				go s.runForgeReconciliationLoop(runtimeCtx)
				break
			}
		}
		// ADR-052: warn when a forge identity could write outside hibou/*.
		loops = append(loops, "forge_confinement")
		go s.runForgeConfinementLoop(runtimeCtx)
	}
	if s.staleScanChecker != nil && s.cfg.Background.StaleScanEnabled {
		loops = append(loops, "stale_scan")
		go s.staleScanChecker.Start(runtimeCtx)
	}
	// The CVE feed sweep (ADR-028). Always on: a scanner that silently watches
	// nothing because a path was left unset is worse than a 10 MB clone.
	if s.db != nil && s.queries != nil {
		loops = append(loops, "cve_feed")
		sweeper := &cvetriage.Sweeper{
			Source: &cvefeed.GitSource{
				Dir:    cveFeedDir(),
				Remote: s.cfg.CVEFeed.Remote,
				OnBatchFallback: func(err error, missingBlobs int) {
					s.log.Warn().Err(err).Int("blobs", missingBlobs).Msg("batch CVE blob fetch failed; falling back to per-record reads")
				},
			},
			Store: &cveSweepStore{
				queries:  s.queries,
				ingester: s.advisoryIngester,
				// Stable so auto-applied advisories are attributable to the
				// mechanism rather than to an arbitrary person.
				autoApplyActor: autoApplyActorID,
			},
			Log: s.log,
		}
		go s.runCVEFeedLoop(runtimeCtx, sweeper, s.cfg.CVEFeed.Interval)
	}
	// Incidents (ADR-053): rule sweeps, the reconcile worker, the deadline
	// clock.
	if s.db != nil && s.queries != nil {
		loops = append(loops, "incidents")
		go s.runIncidentLoop(runtimeCtx)
	}
	// The exploited-catalog mirrors (ADR-032): CISA KEV and the ENISA EUVD
	// exploited set by default. Per-source switches, unlike the CVE feed: the
	// sync calls external services, and an air-gapped instance without a
	// mirror should silence a source rather than have it fail forever.
	if s.db != nil && s.queries != nil {
		sources := make([]kev.Source, 0, 2)
		if s.cfg.KEV.Enabled && s.cfg.KEV.CISA.Enabled {
			sources = append(sources, kev.NewCISA(s.cfg.KEV.CISA.URL, s.log))
		}
		if s.cfg.KEV.Enabled && s.cfg.KEV.EUVD.Enabled {
			sources = append(sources, kev.NewEUVD(s.cfg.KEV.EUVD.URL, s.log))
		}
		// Risk metrics (ADR-038): ratings backfill and CVE-feed reconcile
		// always; the EPSS mirror unless switched off.
		loops = append(loops, "ratings")
		go s.runRatingsLoop(runtimeCtx)
		if s.cfg.EPSS.Enabled {
			loops = append(loops, "epss_sync")
			go s.runEPSSSyncLoop(runtimeCtx, s.cfg.EPSS.URL, s.cfg.EPSS.Interval)
		}
		// Package signals from deps.dev (ADR-048): a live API, so the same
		// switch-and-purge stance as the KEV catalogs.
		if s.cfg.DepsDev.Enabled {
			loops = append(loops, "package_signals")
			go s.runPackageSignalsLoop(runtimeCtx)
		} else {
			go s.purgePackageSignalsWhenDisabled(runtimeCtx)
		}
		if len(sources) > 0 {
			loops = append(loops, "kev_sync")
			go s.runKEVSyncLoop(runtimeCtx, sources, s.cfg.KEV.Interval)
		} else {
			// Disabled means DISABLED: stored rows would otherwise keep
			// failing gates on a frozen catalog nobody refreshes, forever.
			// One-shot, leader-locked — a no-op on an instance that never
			// synced.
			go s.purgeKEVWhenDisabled(runtimeCtx)
		}
	}
	// Storage usage sampler (ADR-039): every replica exports the persisted
	// sample; the leader-locked tick refreshes it.
	if s.db != nil && s.queries != nil && s.cfg.StorageUsage.Enabled {
		loops = append(loops, "storage_usage")
		go s.runStorageUsageLoop(runtimeCtx)
	}
	if s.tokenExpiryChecker != nil && s.cfg.Background.StaleScanEnabled {
		loops = append(loops, "token_expiry")
		go s.tokenExpiryChecker.Start(runtimeCtx)
	}
	if s.secretScanner != nil && s.cfg.Background.SecretScanEnabled {
		loops = append(loops, "secret_scan")
		go s.runSecretScanLoop(runtimeCtx)
	}
	// Built-in dependency inventory (ADR-045 §4.1): a sparse checkout of a
	// few files per job, so it runs wherever the queue is, unlike secret
	// scanning's full clones.
	if s.depExtractionSlots != nil && s.objStore != nil {
		loops = append(loops, "dep_extraction")
		go s.runDepExtractionLoop(runtimeCtx)
		go s.runDepExtractionUpgradeLoop(runtimeCtx)
		go s.runSCABootstrapLoop(runtimeCtx)
	}
	if s.fouineScanSlots != nil && s.cfg.Background.FouineScanEnabled {
		loops = append(loops, "fouine_scan")
		go s.runFouineScanLoop(runtimeCtx)
	}
	if s.gitMirror != nil {
		loops = append(loops, "git_mirror_maintain")
		go s.runGitMirrorMaintenanceLoop(runtimeCtx)
	}
	if s.gatePublisher != nil {
		loops = append(loops, "gate_reconcile")
		go s.gatePublisher.StartReconcileLoop(runtimeCtx, 5*time.Minute)
	}
	if s.updateChecker != nil {
		loops = append(loops, "update_check")
		go s.updateChecker.Start(runtimeCtx)
	}
	if s.cfg.InstanceAdminsFile != "" || len(s.cfg.InstanceAdmins) > 0 {
		loops = append(loops, "instance_admin_watch")
		go s.runInstanceAdminWatchLoop(runtimeCtx)
	}
	// Set before the heartbeat goroutine starts so it never races the append.
	s.enabledLoops = loops
	if s.queries != nil {
		go s.runWorkerHeartbeatLoop(runtimeCtx)
	}
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr())
	if err != nil {
		return err
	}

	runtimeCtx := s.lifecycleCtx
	if runtimeCtx == nil {
		runtimeCtx = context.Background()
	}

	s.startBackgroundLoops(runtimeCtx)

	s.log.Info().
		Str("addr", ln.Addr().String()).
		Str("version", version.Version).
		Msg("server started")

	errCh := make(chan error, 1)
	go func() {
		if err := s.http.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		s.log.Info().Msg("shutting down server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout())
		defer cancel()
		return s.Shutdown(shutdownCtx)
	case err := <-errCh:
		if s.shutdownCancel != nil {
			s.shutdownCancel()
		}
		return err
	}
}

func newArtifactWorkerID() string {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "unknown-host"
	}
	return fmt.Sprintf("%s:%d:%s", hostname, os.Getpid(), uuid.NewString())
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.beginDrain()

	var httpErr error
	if s.http != nil {
		httpErrCh := make(chan error, 1)
		go func() {
			httpErrCh <- s.http.Shutdown(ctx)
		}()
		artifactErr := s.waitForActiveArtifacts(ctx)
		httpErr = errors.Join(<-httpErrCh, artifactErr)
	} else {
		httpErr = s.waitForActiveArtifacts(ctx)
	}

	releaseCtx, releaseCancel := context.WithTimeout(context.Background(), s.claimReleaseTimeout())
	defer releaseCancel()
	releaseErr := errors.Join(s.releaseArtifactClaims(releaseCtx), s.releaseSecretScanClaims(releaseCtx), s.releaseDepExtractionClaims(releaseCtx), s.releaseFouineScanClaims(releaseCtx))
	if s.queries != nil && s.artifactWorkerID != "" {
		if err := s.queries.MarkWorkerStopped(releaseCtx, s.artifactWorkerID); err != nil {
			s.log.Warn().Err(err).Msg("marking worker stopped failed")
		}
	}
	// Close active WebSocket connections before waiting for them to unregister:
	// persistent browser sessions will not disconnect on their own, so waiting
	// first would burn the entire shutdown timeout and starve scan cleanup.
	s.closeWebsockets()
	wsDrainTimeout := min(2*time.Second, s.claimReleaseTimeout())
	wsDrainCtx, wsDrainCancel := context.WithTimeout(context.Background(), wsDrainTimeout)
	defer wsDrainCancel()
	wsErr := s.wsHubWaitForDrain(wsDrainCtx)
	if errors.Is(wsErr, context.DeadlineExceeded) || errors.Is(wsErr, context.Canceled) {
		wsErr = nil
	}

	listenerErr := s.closeWebsocketListener()
	if s.shutdownCancel != nil {
		s.shutdownCancel()
	}
	scansDone := make(chan struct{})
	go func() {
		s.advisoryScanTasks.Wait()
		close(scansDone)
	}()
	// Give cancelled advisory scans their own bounded window to persist
	// status='cancelled' even when earlier drain steps consumed ctx.
	scanCleanupCtx, scanCleanupCancel := context.WithTimeout(context.Background(), s.claimReleaseTimeout())
	defer scanCleanupCancel()
	var scansErr error
	select {
	case <-scansDone:
	case <-scanCleanupCtx.Done():
		scansErr = fmt.Errorf("wait for advisory scan cleanup: %w", scanCleanupCtx.Err())
	}

	return errors.Join(httpErr, releaseErr, wsErr, listenerErr, scansErr)
}

func (s *Server) shutdownTimeout() time.Duration {
	if s.cfg.ShutdownTimeout > 0 {
		return s.cfg.ShutdownTimeout
	}
	return 20 * time.Second
}

func (s *Server) claimReleaseTimeout() time.Duration {
	timeout := s.shutdownTimeout()
	if timeout > 5*time.Second {
		return 5 * time.Second
	}
	if timeout <= 0 {
		return 5 * time.Second
	}
	return timeout
}

func (s *Server) beginDrain() {
	first := false
	s.artifactStateMu.Lock()
	if !s.draining.Load() {
		s.draining.Store(true)
		first = true
	}
	s.artifactStateMu.Unlock()
	if first {
		s.log.Info().Dur("timeout", s.shutdownTimeout()).Msg("server entering drain mode")
	}
	if s.advisoryScanCancel != nil {
		s.advisoryScanCancel()
	}
	if s.wsHub != nil {
		s.wsHub.BeginDrain()
	}
}

func (s *Server) advisoryScanContext() context.Context {
	if s.advisoryScanCtx != nil {
		return s.advisoryScanCtx
	}
	if s.lifecycleCtx != nil {
		return s.lifecycleCtx
	}
	return context.Background()
}

func (s *Server) isDraining() bool {
	return s.draining.Load()
}

func (s *Server) waitForActiveArtifacts(ctx context.Context) error {
	s.artifactStateMu.Lock()
	if s.activeArtifacts == 0 {
		s.artifactStateMu.Unlock()
		return nil
	}
	idleCh := s.artifactIdleCh
	s.artifactStateMu.Unlock()

	select {
	case <-idleCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) releaseArtifactClaims(ctx context.Context) error {
	if s.queries == nil || strings.TrimSpace(s.artifactWorkerID) == "" {
		return nil
	}
	inFlight := s.inFlightArtifactSnapshotIDs()
	if len(inFlight) > 0 {
		s.log.Warn().Int("in_flight_claims", len(inFlight)).Str("worker_id", s.artifactWorkerID).Msg("leaving in-flight artifact claims for lease recovery during shutdown")
	}
	count, err := s.releaseArtifactClaimsExcluding(ctx, inFlight)
	if err != nil {
		return err
	}
	if count > 0 {
		s.log.Info().Int64("released_claims", count).Str("worker_id", s.artifactWorkerID).Msg("released artifact processing claims during shutdown")
	}
	return nil
}

func (s *Server) releaseArtifactClaimsExcluding(ctx context.Context, excluded []uuid.UUID) (int64, error) {
	if len(excluded) == 0 {
		return s.queries.ReleaseArtifactProcessingClaims(ctx, s.artifactWorkerID)
	}

	excludedIDs := make([]string, 0, len(excluded))
	for _, snapshotID := range excluded {
		excludedIDs = append(excludedIDs, snapshotID.String())
	}

	result, err := s.db.ExecContext(ctx, `
		UPDATE snapshots
		SET artifact_processing_claimed_by = NULL,
			artifact_processing_claim_expires_at = NULL
		WHERE artifact_processing_claimed_by = $1
			AND artifact_processing_finished_at IS NULL
			AND (status = 'processing' OR status = 'complete' OR status = 'failed')
			AND NOT (id = ANY($2::uuid[]))
	`, s.artifactWorkerID, pq.Array(excludedIDs))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Server) tryStartArtifactProcessing(snapshotID uuid.UUID) bool {
	s.artifactStateMu.Lock()
	defer s.artifactStateMu.Unlock()

	if s.draining.Load() {
		return false
	}
	if s.artifactInFlight == nil {
		s.artifactInFlight = make(map[uuid.UUID]struct{})
	}
	if s.activeArtifacts == 0 {
		s.artifactIdleCh = make(chan struct{})
	}
	s.artifactInFlight[snapshotID] = struct{}{}
	s.activeArtifacts++
	return true
}

func (s *Server) finishArtifactProcessing(snapshotID uuid.UUID) {
	s.artifactStateMu.Lock()
	defer s.artifactStateMu.Unlock()

	if _, ok := s.artifactInFlight[snapshotID]; !ok {
		return
	}
	delete(s.artifactInFlight, snapshotID)
	if s.activeArtifacts > 0 {
		s.activeArtifacts--
	}
	if s.activeArtifacts == 0 {
		closeArtifactIdleSignal(s.artifactIdleCh)
	}
}

func (s *Server) inFlightArtifactSnapshotIDs() []uuid.UUID {
	s.artifactStateMu.Lock()
	defer s.artifactStateMu.Unlock()

	if len(s.artifactInFlight) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, 0, len(s.artifactInFlight))
	for snapshotID := range s.artifactInFlight {
		ids = append(ids, snapshotID)
	}
	return ids
}

func (s *Server) wsHubWaitForDrain(ctx context.Context) error {
	if s.wsHub == nil {
		return nil
	}
	return s.wsHub.WaitForZero(ctx)
}

func (s *Server) closeWebsockets() {
	if s.wsHub == nil {
		return
	}
	s.wsHub.CloseAll(websocket.StatusGoingAway, "server shutting down")
}

func (s *Server) closeWebsocketListener() error {
	if s.wsListener == nil {
		return nil
	}
	err := s.wsListener.Close()
	if err != nil {
		s.log.Warn().Err(err).Msg("close postgres websocket listener")
		s.wsListener = nil
		return nil
	}
	s.wsListener = nil
	return err
}

func closeArtifactIdleSignal(ch chan struct{}) {
	if ch == nil {
		return
	}
	select {
	case <-ch:
		return
	default:
		close(ch)
	}
}

func (s *Server) runRetentionLoop(ctx context.Context) {
	s.runRetentionPass(ctx)

	ticker := time.NewTicker(retentionInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runRetentionPass(ctx)
		}
	}
}

func (s *Server) runRetentionPass(ctx context.Context) {
	if s.retentionWorker == nil {
		return
	}
	// Singleton across replicas: the sweep is idempotent, but N replicas each
	// walking every repo is N× the work and N× the object-store delete traffic
	// for one identical outcome.
	ran, err := store.WithLeaderLock(ctx, s.db, store.LockRetentionPass, func(runCtx context.Context) error {
		if s.queries != nil {
			if auditErr := s.queries.MaintainAuditLogPartitions(runCtx, time.Now(), s.cfg.AuditRetentionMonths); auditErr != nil {
				s.log.Warn().Err(auditErr).Msg("audit log partition maintenance")
			}
			// advisory_events shipped with only its first two monthly partitions
			// and no maintainer, so from the third month every insert landed in
			// the default partition and monthly expiry was impossible.
			if eventsErr := s.queries.MaintainAdvisoryEventPartitions(runCtx, time.Now(), s.cfg.AdvisoryEventRetentionMonths); eventsErr != nil {
				s.log.Warn().Err(eventsErr).Msg("advisory event partition maintenance")
			}
		}
		if err := s.retentionWorker.Run(runCtx); err != nil {
			return err
		}
		s.collectInventorySets(runCtx)
		s.collectOrphanFindings(runCtx)
		return nil
	})
	// Shutdown cancellation is not a failure; keep the original filtering.
	if err != nil && !errors.Is(err, context.Canceled) {
		s.log.Error().Err(err).Msg("retention pass failed")
		return
	}
	if !ran {
		s.log.Debug().Msg("another replica is running the retention pass; skipping this tick")
	}
}

// collectInventorySets frees the inventory sets nothing references any
// more (ADR-045, Database section): purged snapshots released theirs,
// re-ingested sources replaced theirs. Bounded per pass so a backlog
// never holds the retention lock for long.
func (s *Server) collectInventorySets(ctx context.Context) {
	if s.queries == nil {
		return
	}
	const page, maxPages = 200, 50
	var total int64
	for range maxPages {
		deleted, err := s.queries.CollectInventorySets(ctx, page)
		if err != nil {
			s.log.Warn().Err(err).Msg("inventory set collection")
			return
		}
		total += deleted
		if deleted < page {
			break
		}
	}
	if total > 0 {
		s.log.Info().Int64("sets", total).Msg("inventory sets collected")
	}
}

// collectOrphanFindings frees the findings no snapshot carries any more
// (ADR-049): retention rolled their snapshots up, or their producers
// stopped reporting them everywhere a month ago. Acceptances key on the
// fingerprint and survive.
func (s *Server) collectOrphanFindings(ctx context.Context) {
	if s.queries == nil {
		return
	}
	const page, maxPages = 500, 20
	var total int64
	for range maxPages {
		deleted, err := s.queries.CollectOrphanFindings(ctx, page)
		if err != nil {
			s.log.Warn().Err(err).Msg("orphan finding collection")
			return
		}
		total += deleted
		if deleted < page {
			break
		}
	}
	if total > 0 {
		s.log.Info().Int64("findings", total).Msg("orphan findings collected")
	}
}

func (s *Server) triggerRetentionPass() {
	if s.retentionWorker == nil {
		return
	}
	ctx := s.lifecycleCtx
	if ctx == nil {
		ctx = context.Background()
	}
	go s.runRetentionPass(ctx)
}

func (s *Server) runStalePendingLoop(ctx context.Context) {
	if s.retentionWorker == nil {
		return
	}

	if err := s.retentionWorker.SweepStalePending(ctx); err != nil && !errors.Is(err, context.Canceled) {
		s.log.Error().Err(err).Msg("stale pending sweep failed")
	}

	ticker := time.NewTicker(stalePendingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.retentionWorker.SweepStalePending(ctx); err != nil && !errors.Is(err, context.Canceled) {
				s.log.Error().Err(err).Msg("stale pending sweep failed")
			}
		}
	}
}

// @Summary      Health check
// @Description  Returns server health status
// @Tags         system
// @Produce      json
// @Success      200  {object}  api.Response{data=server.healthResponse}
// @Router       /health [get]
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	storeHealth := healthResponse{
		Status:  "ok",
		Version: version.Version,
	}

	api.JSON(w, http.StatusOK, storeHealth)
}

// @Summary      Readiness check
// @Description  Returns server readiness status based on database connectivity
// @Tags         system
// @Produce      json
// @Success      200  {object}  api.Response{data=server.readyResponse}
// @Failure      503  {object}  api.Response{data=server.readyResponse}
// @Router       /ready [get]
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.isDraining() {
		api.JSON(w, http.StatusServiceUnavailable, readyResponse{
			Status: "not ready",
			Reason: "server draining",
		})
		return
	}

	if s.db == nil || s.db.PingContext(r.Context()) != nil {
		api.JSON(w, http.StatusServiceUnavailable, readyResponse{
			Status: "not ready",
			Reason: "database unavailable",
		})
		return
	}

	api.JSON(w, http.StatusOK, readyResponse{Status: "ready"})
}

func (s *Server) shutdownMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isDraining() || r.URL.Path == "/api/v1/health" || r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/api/v1/ready" {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, "server draining", http.StatusServiceUnavailable)
	})
}

// @Summary      Metrics
// @Description  Returns basic server metrics
// @Tags         system
// @Produce      json
// @Success      200  {object}  api.Response{data=server.metricsResponse}
// @Router       /metrics [get]
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	response := metricsResponse{
		UptimeSeconds: time.Since(s.startedAt).Seconds(),
		GoVersion:     runtime.Version(),
	}
	if s.cfg.SecretScan.Enabled && s.queries != nil {
		if depth, err := s.queries.CountPendingSecretScanJobs(r.Context()); err == nil {
			response.SecretScanQueueDepth = &depth
		}
	}
	api.JSON(w, http.StatusOK, response)
}

// PackagePolicy exposes the evaluator so the MCP server shares it.
func (s *Server) PackagePolicy() *packagepolicy.Evaluator {
	return s.packagePolicy
}
