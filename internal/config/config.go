// Package config provides environment-based configuration for the hibou server.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/viper"

	"github.com/hibouhq/hibou/internal/retention"
	"github.com/hibouhq/hibou/internal/scancatalog"
)

const DefaultSessionSecret = "change-me-in-production"

type Config struct {
	Host              string
	Port              int
	Development       bool
	MCPEnabled        bool
	MCPPort           int
	BaseURL           string
	DatabaseURL       string
	LogLevel          string
	LogFormat         string
	TriviURL          string
	OSVURL            string
	OSVGitRanges      bool
	CacheTTL          time.Duration
	ArtifactBackend   string
	ArtifactPath      string
	ArtifactS3        ArtifactS3Config
	UploadWindow      time.Duration
	ShutdownTimeout   time.Duration
	MaxUploadSize     int64
	SessionSecret     string
	EncryptionKey     string // HIBOU_ENCRYPTION_KEY: optional base64 32-byte key sealing integration secrets at rest (notify.ParseEncryptionKey)
	SecretHashKey     string // HIBOU_SECRET_HASH_KEY / secret_hash.key: optional key for secret-finding hashes (secretscan.SetHashKey); empty = derived from the session secret
	AutoProvisionOrgs bool
	// InstanceAdmins lists the emails of hibou instance administrators
	// (HIBOU_INSTANCE_ADMINS, comma-separated, case-insensitive). Instance
	// admins manage instance-wide settings such as announcement banners; the
	// role is unrelated to org or repo admin membership.
	InstanceAdmins []string
	// InstanceAdminsFile points at a file holding the same list (comma- or
	// newline-separated), re-read on every authorization check. Mount a
	// Kubernetes Secret as a volume and point this at it: editing the Secret
	// then takes effect within the kubelet sync period, no restart and no
	// email in git or Helm values. Takes precedence over InstanceAdmins.
	InstanceAdminsFile string
	// Auth restricts who may sign in (allowlists). Empty lists keep sign-in
	// open to any account of a configured forge.
	Auth AuthConfig
	// AllowedOrigins (allowed_origins / HIBOU_ALLOWED_ORIGINS, comma-separated)
	// are origins the CSRF origin check accepts besides BaseURL's, each
	// normalized to scheme://host[:port].
	AllowedOrigins []string
	// APIDocsEnabled (api.docs.enabled) serves Swagger UI at /api/v1/docs.
	// Defaults to the value of development.
	APIDocsEnabled bool
	// CoverageStoreLines controls whether per-line coverage hit data is
	// persisted on upload (powers line-level patch coverage). Defaults to
	// true; set HIBOU_COVERAGE_STORE_LINES=false to opt out on very large
	// monorepos where per-line rows would balloon the database.
	CoverageStoreLines bool
	// AuditRetentionMonths is the hot-retention window for audit_logs: monthly
	// partitions fully older than this many months are dropped by the retention
	// pass. 0 (the default) keeps everything forever.
	AuditRetentionMonths int
	// AdvisoryEventRetentionMonths is the same window for the advisory activity
	// timeline (advisory_events). It is a narrative, not a compliance record,
	// so it gets its own knob rather than riding the audit one. 0 keeps
	// everything forever.
	AdvisoryEventRetentionMonths int
	RetentionPolicy              retention.RetentionPolicy
	Background                   BackgroundConfig
	AdvisoryScan                 AdvisoryScanConfig
	CVEFeed                      CVEFeedConfig
	KEV                          KEVConfig
	EPSS                         EPSSConfig
	DepsDev                      DepsDevConfig
	LicenseRecovery              LicenseRecoveryConfig
	OpenSSF                      OpenSSFConfig
	DepInventory                 DepInventoryConfig
	GitMirror                    GitMirrorConfig
	FouineScan                   FouineScanConfig
	Worker                       WorkerConfig
	SecretScan                   SecretScanConfig
	// ScannerDistribution controls where CI fetches bundled scanners from
	// (ADR-035): upstream, an operator mirror, or an offline bundle.
	ScannerDistribution scancatalog.DistributionConfig
	Metrics             MetricsConfig
	StorageUsage        StorageUsageConfig
	// Limits bounds request, connection and upload resource use (limits.go).
	Limits LimitsConfig

	Forges []ForgeConfig
}

// AuthConfig restricts sign-in. A user may sign in when either list is empty
// (open sign-up), when their forge login is in AllowedUsers, or when they are
// a member of an org in AllowedOrgs. Checked in the OAuth callback before the
// user row is created.
type AuthConfig struct {
	// AllowedOrgs (HIBOU_AUTH_ALLOWED_ORGS, comma-separated) are forge org
	// logins whose members may sign in. GitHub only; see docs/DEPLOYMENT.md.
	AllowedOrgs []string
	// AllowedUsers (HIBOU_AUTH_ALLOWED_USERS, comma-separated) are forge
	// logins that may sign in, matched case-insensitively.
	AllowedUsers []string
}

// Restricted reports whether any sign-in allowlist is configured.
func (a AuthConfig) Restricted() bool {
	return len(a.AllowedOrgs) > 0 || len(a.AllowedUsers) > 0
}

// MetricsConfig secures the Prometheus /metrics endpoint (ADR-039 §5).
type MetricsConfig struct {
	// Enabled, default true, serves /metrics at all. False removes it from
	// every listener.
	Enabled bool
	// Port, when non-zero, serves /metrics on its own listener and removes it
	// from the application router, so an ingress forwarding the application
	// port no longer exposes it.
	Port int
	// BearerToken, when set, is required as "Authorization: Bearer <token>".
	// Loaded from metrics.bearer_token_file when that is set.
	BearerToken string
	// RequireToken (metrics.require_token, default true) refuses to start
	// outside development when the dedicated metrics listener is bound to a
	// non-loopback address without BearerToken. false is the explicit
	// opt-out for a port that is network-isolated (Kubernetes pod port not
	// forwarded by the ingress, NetworkPolicy).
	RequireToken bool
}

// StorageUsageConfig drives the leader-locked storage sampler (ADR-039 §2).
type StorageUsageConfig struct {
	// Enabled defaults to true: Postgres and ledger stats cost two catalog
	// queries per interval.
	Enabled  bool
	Interval time.Duration
	// Inventory lists the artifact backend itself. Off by default: on S3
	// every 1,000 keys is a billed LIST request.
	Inventory StorageInventoryConfig
}

type StorageInventoryConfig struct {
	Enabled    bool
	Interval   time.Duration
	MaxObjects int64
}

type BackgroundConfig struct {
	ArtifactProcessingEnabled bool
	RetentionEnabled          bool
	StaleScanEnabled          bool
	StalePendingEnabled       bool
	// SecretScanEnabled defaults to false, unlike its siblings: the loop clones
	// repositories, so a single-replica install must opt in knowingly rather
	// than discover clone load on its API pod after an upgrade.
	SecretScanEnabled bool
	// FouineScanEnabled defaults to false for the same reason: the loop
	// clones into scratch and runs the fouine subprocess. Feature enablement
	// and job enqueueing are gated separately by FouineScan.Enabled.
	FouineScanEnabled bool
}

type AdvisoryScanConfig struct {
	Providers []string
	Interval  time.Duration
	// MaxConcurrency bounds the automatic scans a replica runs at once
	// after uploads (ADR-049 §4); a burst of builds waits its turn and the
	// later ones reuse the first scan of the same inventory.
	MaxConcurrency int
}

// CVEFeedConfig configures the CVE Program feed sweep (ADR-028).
//
// The sweep always runs; there is no switch and no path to set. Its working
// directory is derived, because it holds nothing worth configuring: the resume
// point lives in the database, so the clone is a disposable ~10 MB cache that
// costs six seconds to rebuild.
type CVEFeedConfig struct {
	// Remote defaults to the public cvelistV5 repository.
	Remote string
	// Interval between sweeps. Polling much faster than the upstream commits
	// (~2.8 times an hour) only costs requests.
	Interval time.Duration
}

// KEVConfig configures the exploited-vulnerabilities catalog sync (ADR-032).
// CISA KEV and the ENISA EUVD exploited set are mirrored by default with
// nothing to configure — the Dependency-Track stance. Per-source toggles exist
// because the sync calls external services (cisa.gov, enisa.europa.eu), and an
// air-gapped instance with no mirror should be able to silence a failing
// source rather than carry a permanently red health entry.
type KEVConfig struct {
	// Enabled is the master switch, default true.
	Enabled bool
	// Interval between syncs, shared by all sources. Both catalogs update a
	// few times a week, so polling faster than hours only costs requests.
	Interval time.Duration
	CISA     KEVSourceConfig
	EUVD     KEVSourceConfig
}

// EPSSConfig configures the daily EPSS mirror (ADR-038 §4). On by default,
// like the KEV catalogs; URL points an air-gapped instance at an internal
// copy of FIRST's daily file.
type EPSSConfig struct {
	Enabled  bool
	URL      string
	Interval time.Duration
}

// DepsDevConfig configures the package-signals sync from deps.dev
// (ADR-048 §5–6). On by default like OSV, KEV and EPSS; it sends names and
// versions of public open-source components to the API. URL points at an
// egress proxy: deps.dev has no bulk export, so there is no mirror and an
// offline instance switches it off and shows "not evaluated".
type DepsDevConfig struct {
	HashLookup bool
	Enabled    bool
	URL        string
	// Interval is how often a stored signal is refreshed; cooldown state is
	// computed from stored timestamps, so a day is enough.
	Interval time.Duration
	// PrivateNamespaces lists purl patterns ("pkg:npm/@acme/*",
	// "pkg:maven/com.acme.*") never sent to deps.dev: the API answers
	// NOT_FOUND at critical risk for anything not on a public registry, and
	// the name itself is a disclosure.
	PrivateNamespaces []string
}

// LicenseRecoveryConfig configures opt-in license evidence recovery from
// approved registries and public GitHub repositories (ADR-064 §5). Empty URLs
// disable the corresponding route.
type LicenseRecoveryConfig struct {
	CargoIndexURL       string
	CargoDownloadURL    string
	NpmRegistryURL      string
	GitHubAPIURL        string
	MavenRegistryURL    string
	NuGetRegistryURL    string
	PyPIRegistryURL     string
	RubyGemsRegistryURL string
	GoProxyURL          string
	GoArchiveDir        string
}

// OpenSSFConfig groups configuration for OpenSSF-hosted supply-chain data sources.
type OpenSSFConfig struct {
	Scorecard OpenSSFScorecardConfig
}

// OpenSSFScorecardConfig configures the public OpenSSF Scorecard results provider.
type OpenSSFScorecardConfig struct {
	Enabled     bool
	URL         string
	DailyBudget int
}

// DepInventoryConfig configures the built-in dependency inventory
// (ADR-045 §4.1): a worker loop that checks out a repository's lockfiles
// and manifests at a commit, blobless and sparse, and stores the extracted
// CycloneDX document as a snapshot artifact. On by default: the checkout is
// a few files, not the repository, and nothing from it is executed.
type DepInventoryConfig struct {
	Enabled bool
	// OnPush enqueues an extraction for pushes to the default branch and to
	// release tags; enrolment and the manual trigger work regardless.
	OnPush  bool
	TempDir string
	// MaxConcurrency is per replica; scale by adding workers.
	MaxConcurrency int
	Timeout        time.Duration
	MaxAttempts    int
	PollInterval   time.Duration
}

// GitMirrorConfig enables the shared per-pod mirror cache (ADR-066). An
// empty Dir keeps every consumer on its original disposable clone path.
type GitMirrorConfig struct {
	// Dir must be an absolute, worker-private path on a local filesystem.
	Dir string
	// MaxBytes caps idle mirror bytes; LRU entries above it are evicted
	// after each use. Active checkouts are budgeted separately.
	MaxBytes int64
	// PinMaxAge expires refs/hibou/commits/* pins older than this before
	// running git gc --auto.
	PinMaxAge time.Duration
}

// FouineScanConfig configures server-side Fouine SAST/IaC execution (ADR-066).
type FouineScanConfig struct {
	Enabled          bool
	Version          string
	CacheDir         string
	Offline          bool
	BinaryPath       string
	RulePackPath     string
	TempDir          string
	MaxConcurrency   int
	Timeout          time.Duration
	MaxAttempts      int
	PollInterval     time.Duration
	MaxMemory        string
	Jobs             int
	MaxCheckoutBytes int64
	MaxFiles         int
	MaxFileBytes     int64

	RepositoryExclusions map[string]FouineRepositoryExclusion
}

// KEVSourceConfig is one catalog's switch and mirror override.
type KEVSourceConfig struct {
	// Enabled defaults to true.
	Enabled bool
	// URL defaults to the source's public endpoint; point it at a mirror
	// serving the same document/API for an instance with no outbound internet.
	URL string
}

type WorkerConfig struct {
	LeaseDuration     time.Duration
	HeartbeatInterval time.Duration
	// ScratchBytes, MaxMilliCPU and MaxMemBytes bound pod-wide background
	// job reservations (ADR-066). Zero leaves that dimension unbudgeted.
	ScratchBytes int64
	MaxMilliCPU  int64
	MaxMemBytes  int64
}

type ArtifactS3Config struct {
	Endpoint        string
	Region          string
	Bucket          string
	AccessKeyID     string
	SecretAccessKey string
	UsePathStyle    bool
	UseSSL          bool
}

type SecretScanConfig struct {
	Enabled   bool
	Providers []string
	TempDir   string
	OnPush    bool

	// Guardrails for scanning workers. Concurrency is split between interactive
	// push deltas and bulk baseline scans so a multi-gigabyte baseline cannot
	// starve push feedback (ADR-063).
	MaxConcurrency            int
	BulkMaxConcurrency        int
	InteractiveMaxConcurrency int
	KingfisherJobs            int
	RuleCacheDir              string
	ValidateOnScan            bool
	// Timeout bounds a hung-but-alive kingfisher scan; the lease + heartbeat
	// covers a dead worker.
	Timeout      time.Duration
	MaxRepoMB    int
	MaxAttempts  int
	PollInterval time.Duration
}

// ForgeConfig holds configuration for a single forge instance.
// Populated from indexed env vars: HIBOU_FORGE_0_TYPE, HIBOU_FORGE_0_ID, etc.
type ForgeConfig struct {
	EventMode         string        `mapstructure:"event_mode"`
	PollInterval      time.Duration `mapstructure:"poll_interval"`
	InventoryInterval time.Duration `mapstructure:"inventory_interval"`
	// Type is the forge type: "github", "forgejo", "gitlab".
	Type string
	// ID is the unique identifier used in routes and DB records.
	// Defaults to Type if not set. Use custom IDs for multiple instances
	// of the same type (e.g., "forgejo-staging", "forgejo-prod").
	ID string
	// URL is the base URL for self-hosted instances. Not needed for github.com.
	URL string
	// ClientID is the OAuth2 application client ID.
	ClientID string `mapstructure:"client_id"`
	// ClientSecret is the OAuth2 application client secret.
	ClientSecret string `mapstructure:"client_secret"`
	// WebhookSecret is the secret used to validate webhook payloads.
	WebhookSecret string `mapstructure:"webhook_secret"`
	// Token is a forge API token the server authenticates its own calls with:
	// commit statuses, PR comments, repository reads. It is distinct from the
	// OAuth2 client credentials, which only authenticate a user login — a forge
	// rejects an API write made with them. GitHub App forges mint installation
	// tokens instead and leave this empty.
	Token string
	// AppID is the GitHub App ID. When set with PrivateKey, enables GitHub App mode.
	AppID int64 `mapstructure:"app_id"`
	// PrivateKey is the PEM-encoded private key for the GitHub App.
	PrivateKey string `mapstructure:"private_key"`
	// IPAllowlist enables source IP allowlisting on webhook routes for this forge.
	// For GitHub forges, IPs are auto-refreshed from the /meta endpoint.
	IPAllowlist bool `mapstructure:"ip_allowlist"`
	// RateLimitRPS is the per-IP rate limit in requests/second for this forge's webhook routes (0 = disabled).
	RateLimitRPS float64 `mapstructure:"rate_limit_rps"`
	// AllowedCIDRs is a comma-separated list of CIDR ranges allowed on webhook routes.
	// For static IP allowlisting (GitLab SaaS, self-hosted forges).
	// For GitHub forges, IPs are auto-fetched; this field provides additional static ranges.
	AllowedCIDRs string `mapstructure:"allowed_cidrs"`
	// Tier caps what the forge's installation tokens may ask for (ADR-052
	// §2): read, report or propose. Empty keeps the App installation's own
	// permissions as the cap, with a startup warning.
	Tier string
}

func (c Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

func (c Config) MCPListenAddr() string {
	return fmt.Sprintf("%s:%d", c.Host, c.MCPPort)
}

func (c Config) MetricsListenAddr() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Metrics.Port)
}

// CookieSecure returns whether cookies require HTTPS.
// True when HIBOU_BASE_URL uses https scheme.
func (c Config) CookieSecure() bool {
	if c.BaseURL == "" {
		return false
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return false
	}
	return u.Scheme == "https"
}

// ParseEmailList splits a comma- or newline-separated email list, trimming
// and lowercasing entries so membership checks are case-insensitive. Shared
// with the file-based instance-admin list, which is re-read at check time.
func ParseEmailList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	emails := make([]string, 0, len(parts))
	for _, part := range parts {
		if email := strings.ToLower(strings.TrimSpace(part)); email != "" {
			emails = append(emails, email)
		}
	}
	return emails
}

func Load() (Config, error) {
	v := viper.New()

	v.SetEnvPrefix("HIBOU")
	v.AutomaticEnv()
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

	v.SetDefault("host", "0.0.0.0")
	v.SetDefault("port", 8585)
	v.SetDefault("development", false)
	v.SetDefault("mcp.port", 8081)
	v.SetDefault("audit.retention_months", 0)
	v.SetDefault("base.url", "")
	v.SetDefault("allowed_origins", "")
	v.SetDefault("database.url", "postgres://hibou:hibou@localhost:5432/hibou?sslmode=disable")
	v.SetDefault("log.level", "info")
	v.SetDefault("log.format", "console")
	v.SetDefault("trivy.url", "http://localhost:4954")
	v.SetDefault("osv.url", "https://api.osv.dev")
	v.SetDefault("osv.git_ranges", false)
	v.SetDefault("cache.ttl", "6h")
	v.SetDefault("artifact.backend", "filesystem")
	v.SetDefault("artifact.path", "/data/artifacts")
	v.SetDefault("artifact.s3.endpoint", "")
	v.SetDefault("artifact.s3.region", "")
	v.SetDefault("artifact.s3.bucket", "")
	v.SetDefault("artifact.s3.access_key_id", "")
	v.SetDefault("artifact.s3.secret_access_key", "")
	v.SetDefault("artifact.s3.use_path_style", true)
	v.SetDefault("artifact.s3.use_ssl", true)
	v.SetDefault("upload.window", "10m")
	v.SetDefault("shutdown.timeout", "20s")
	v.SetDefault("max.upload.size", int64(104857600))
	v.SetDefault("session.secret", DefaultSessionSecret)
	v.SetDefault("auto.provision.orgs", false)
	v.SetDefault("instance.admins", "")
	v.SetDefault("instance.admins_file", "")
	v.SetDefault("auth.allowed_orgs", "")
	v.SetDefault("auth.allowed_users", "")
	v.SetDefault("coverage.store_lines", true)
	v.SetDefault("background.artifact_processing.enabled", true)
	v.SetDefault("background.retention.enabled", true)
	v.SetDefault("background.stale_scan.enabled", true)
	v.SetDefault("background.stale_pending.enabled", true)
	v.SetDefault("advisory_scan.providers", []string{"osv", "trivy", "cvelistv5"})
	v.SetDefault("advisory_scan.interval", "6h")
	v.SetDefault("advisory_scan.max_concurrency", 2)
	v.SetDefault("cve_feed.remote", "")
	v.SetDefault("cve_feed.interval", "15m")
	v.SetDefault("kev.enabled", true)
	v.SetDefault("kev.interval", "6h")
	v.SetDefault("kev.cisa.enabled", true)
	v.SetDefault("kev.cisa.url", "")
	v.SetDefault("kev.euvd.enabled", true)
	v.SetDefault("kev.euvd.url", "")
	v.SetDefault("epss.enabled", true)
	v.SetDefault("epss.url", "")
	v.SetDefault("epss.interval", "24h")
	v.SetDefault("depsdev.enabled", true)
	v.SetDefault("depsdev.hash_lookup", true)
	v.SetDefault("depsdev.url", "")
	v.SetDefault("depsdev.interval", "24h")
	v.SetDefault("depsdev.private_namespaces", []string{})
	v.SetDefault("licenses.recovery.cargo_index_url", "")
	v.SetDefault("licenses.recovery.cargo_download_url", "")
	v.SetDefault("licenses.recovery.go_proxy_url", "")
	v.SetDefault("licenses.recovery.go_archive_dir", "")
	v.SetDefault("licenses.recovery.npm_registry_url", "")
	v.SetDefault("licenses.recovery.maven_registry_url", "")
	v.SetDefault("licenses.recovery.nuget_registry_url", "")
	v.SetDefault("licenses.recovery.pypi_registry_url", "")
	v.SetDefault("licenses.recovery.rubygems_registry_url", "")
	v.SetDefault("licenses.recovery.github_api_url", "")
	v.SetDefault("openssf.scorecard.enabled", true)
	v.SetDefault("openssf.scorecard.url", "")
	v.SetDefault("openssf.scorecard.daily_budget", 5000)
	v.SetDefault("dep_inventory.enabled", true)
	v.SetDefault("dep_inventory.on_push", true)
	v.SetDefault("dep_inventory.temp_dir", "")
	v.SetDefault("dep_inventory.max_concurrency", 1)
	v.SetDefault("dep_inventory.timeout", "5m")
	v.SetDefault("dep_inventory.max_attempts", 3)
	v.SetDefault("dep_inventory.poll_interval", "15s")
	v.SetDefault("git_mirror.dir", "")
	v.SetDefault("git_mirror.pin_max_age", "168h")
	v.SetDefault("fouine_scan.enabled", false)
	v.SetDefault("fouine_scan.version", "")
	v.SetDefault("fouine_scan.cache_dir", "")
	v.SetDefault("fouine_scan.offline", false)
	v.SetDefault("fouine_scan.repository_exclusions", "")
	v.SetDefault("fouine_scan.binary_path", "")
	v.SetDefault("fouine_scan.rule_pack_path", "")
	v.SetDefault("fouine_scan.temp_dir", "")
	v.SetDefault("fouine_scan.max_concurrency", 1)
	v.SetDefault("fouine_scan.timeout", "5m")
	v.SetDefault("fouine_scan.max_attempts", 3)
	v.SetDefault("fouine_scan.poll_interval", "15s")
	v.SetDefault("fouine_scan.max_memory", "1GiB")
	v.SetDefault("fouine_scan.jobs", 2)
	v.SetDefault("fouine_scan.max_checkout_bytes", int64(256<<20))
	v.SetDefault("fouine_scan.max_files", 50000)
	v.SetDefault("fouine_scan.max_file_bytes", int64(2<<20))
	v.SetDefault("metrics.enabled", true)
	// A dedicated port keeps /metrics off whatever forwards the application
	// port; 0 serves it there, which needs metrics.bearer_token outside
	// development (ValidateServe).
	v.SetDefault("metrics.port", 9090)
	v.SetDefault("metrics.bearer_token", "")
	v.SetDefault("metrics.bearer_token_file", "")
	v.SetDefault("metrics.require_token", true)
	v.SetDefault("storage_usage.enabled", true)
	v.SetDefault("storage_usage.interval", "15m")
	v.SetDefault("storage_usage.inventory.enabled", false)
	v.SetDefault("storage_usage.inventory.interval", "24h")
	v.SetDefault("storage_usage.inventory.max_objects", int64(1000000))
	v.SetDefault("worker.lease.duration", "5m")
	v.SetDefault("worker.heartbeat.interval", "100s")
	v.SetDefault("worker.scratch_bytes", int64(0))
	v.SetDefault("worker.max_milli_cpu", int64(0))
	v.SetDefault("worker.max_mem_bytes", int64(0))
	v.SetDefault("retention.preset", "envelope")
	v.SetDefault("retention.auto_purge", false)
	v.SetDefault("background.secret_scan.enabled", false)
	v.SetDefault("background.fouine_scan.enabled", false)
	v.SetDefault("scanner_distribution.mode", scancatalog.ModeUpstream)
	v.SetDefault("secret_scan.enabled", false)
	v.SetDefault("secret_scan.providers", []string{})
	v.SetDefault("secret_scan.temp_dir", "")
	v.SetDefault("secret_scan.on_push", false)
	v.SetDefault("secret_scan.max_concurrency", 1)
	v.SetDefault("secret_scan.bulk_max_concurrency", 1)
	v.SetDefault("secret_scan.interactive_max_concurrency", 2)
	v.SetDefault("secret_scan.kingfisher_jobs", 4)
	v.SetDefault("secret_scan.rule_cache_dir", "")
	v.SetDefault("secret_scan.validate_on_scan", false)
	v.SetDefault("secret_scan.timeout", "5m")
	v.SetDefault("secret_scan.max_repo_mb", 2048)
	v.SetDefault("secret_scan.max_attempts", 3)
	v.SetDefault("secret_scan.poll_interval", "15s")

	v.SetConfigName("hibou-server")
	v.SetConfigType("yaml")
	v.AddConfigPath(".")
	v.AddConfigPath("/etc/hibou")
	v.AddConfigPath(os.ExpandEnv("$HOME/.config/hibou"))

	if err := v.ReadInConfig(); err != nil {
		var configFileNotFoundErr viper.ConfigFileNotFoundError
		if !errors.As(err, &configFileNotFoundErr) {
			return Config{}, fmt.Errorf("reading config file: %w", err)
		}
	}
	// Defaults that follow development, so they need it read first. The MCP
	// listener is plain HTTP on every interface; Swagger UI needs an inline
	// script and a relaxed CSP. Both are opt-in outside development.
	v.SetDefault("mcp.enabled", v.GetBool("development"))
	v.SetDefault("api.docs.enabled", v.GetBool("development"))

	cacheTTL, err := time.ParseDuration(v.GetString("cache.ttl"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing cache_ttl: %w", err)
	}
	uploadWindow, err := parseUploadWindow(v.GetString("upload.window"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing upload.window: %w", err)
	}
	shutdownTimeout, err := time.ParseDuration(v.GetString("shutdown.timeout"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing shutdown.timeout: %w", err)
	}
	if shutdownTimeout <= 0 {
		return Config{}, errors.New("parsing shutdown.timeout: duration must be greater than zero")
	}
	workerLeaseDuration, err := time.ParseDuration(v.GetString("worker.lease.duration"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing worker.lease.duration: %w", err)
	}
	if workerLeaseDuration <= 0 {
		return Config{}, errors.New("parsing worker.lease.duration: duration must be greater than zero")
	}
	workerHeartbeatInterval, err := time.ParseDuration(v.GetString("worker.heartbeat.interval"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing worker.heartbeat.interval: %w", err)
	}
	if workerHeartbeatInterval <= 0 {
		return Config{}, errors.New("parsing worker.heartbeat.interval: duration must be greater than zero")
	}
	if workerHeartbeatInterval >= workerLeaseDuration {
		return Config{}, errors.New("parsing worker heartbeat: worker.heartbeat.interval must be shorter than worker.lease.duration")
	}
	cveFeedInterval, err := time.ParseDuration(v.GetString("cve_feed.interval"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing cve_feed.interval: %w", err)
	}
	if cveFeedInterval <= 0 {
		return Config{}, errors.New("parsing cve_feed.interval: duration must be greater than zero")
	}
	epssInterval, err := time.ParseDuration(v.GetString("epss.interval"))
	if err != nil || epssInterval <= 0 {
		return Config{}, errors.New("parsing epss.interval: must be a positive duration")
	}

	depsdevInterval, err := time.ParseDuration(v.GetString("depsdev.interval"))
	if err != nil || depsdevInterval <= 0 {
		return Config{}, errors.New("parsing depsdev.interval: must be a positive duration")
	}
	scorecardDailyBudget := v.GetInt("openssf.scorecard.daily_budget")
	if scorecardDailyBudget <= 0 || scorecardDailyBudget > 100000 {
		return Config{}, errors.New("parsing openssf.scorecard.daily_budget: must be between 1 and 100000")
	}

	kevInterval, err := time.ParseDuration(v.GetString("kev.interval"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing kev.interval: %w", err)
	}
	if kevInterval <= 0 {
		return Config{}, errors.New("parsing kev.interval: duration must be greater than zero")
	}

	advisoryScanMaxConcurrency := v.GetInt("advisory_scan.max_concurrency")
	if advisoryScanMaxConcurrency < 1 {
		return Config{}, errors.New("parsing advisory_scan.max_concurrency: must be at least 1")
	}
	advisoryScanInterval, err := time.ParseDuration(v.GetString("advisory_scan.interval"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing advisory_scan.interval: %w", err)
	}
	if advisoryScanInterval <= 0 {
		return Config{}, errors.New("parsing advisory_scan.interval: duration must be greater than zero")
	}
	secretScanTimeout, err := time.ParseDuration(v.GetString("secret_scan.timeout"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing secret_scan.timeout: %w", err)
	}
	if secretScanTimeout <= 0 {
		return Config{}, errors.New("parsing secret_scan.timeout: duration must be greater than zero")
	}
	secretScanPollInterval, err := time.ParseDuration(v.GetString("secret_scan.poll_interval"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing secret_scan.poll_interval: %w", err)
	}
	if secretScanPollInterval <= 0 {
		return Config{}, errors.New("parsing secret_scan.poll_interval: duration must be greater than zero")
	}
	secretScanMaxConcurrency := v.GetInt("secret_scan.max_concurrency")
	if secretScanMaxConcurrency < 1 {
		return Config{}, errors.New("parsing secret_scan.max_concurrency: must be at least 1")
	}
	secretScanBulkMax := v.GetInt("secret_scan.bulk_max_concurrency")
	if secretScanBulkMax < 1 {
		secretScanBulkMax = 1
	}
	secretScanInteractiveMax := v.GetInt("secret_scan.interactive_max_concurrency")
	if secretScanInteractiveMax < 1 {
		secretScanInteractiveMax = 1
	}
	kingfisherJobs := v.GetInt("secret_scan.kingfisher_jobs")
	if kingfisherJobs < 1 {
		kingfisherJobs = 4
	}
	secretScanMaxAttempts := v.GetInt("secret_scan.max_attempts")
	if secretScanMaxAttempts < 1 || secretScanMaxAttempts > 100 {
		return Config{}, errors.New("parsing secret_scan.max_attempts: must be between 1 and 100")
	}
	depInventoryTimeout, err := time.ParseDuration(v.GetString("dep_inventory.timeout"))
	if err != nil || depInventoryTimeout <= 0 {
		return Config{}, errors.New("parsing dep_inventory.timeout: must be a positive duration")
	}
	depInventoryPollInterval, err := time.ParseDuration(v.GetString("dep_inventory.poll_interval"))
	if err != nil || depInventoryPollInterval <= 0 {
		return Config{}, errors.New("parsing dep_inventory.poll_interval: must be a positive duration")
	}
	depInventoryMaxConcurrency := v.GetInt("dep_inventory.max_concurrency")
	if depInventoryMaxConcurrency < 1 {
		return Config{}, errors.New("parsing dep_inventory.max_concurrency: must be at least 1")
	}
	depInventoryMaxAttempts := v.GetInt("dep_inventory.max_attempts")
	if depInventoryMaxAttempts < 1 || depInventoryMaxAttempts > 100 {
		return Config{}, errors.New("parsing dep_inventory.max_attempts: must be between 1 and 100")
	}
	workerScratchBytes := v.GetInt64("worker.scratch_bytes")
	if workerScratchBytes < 0 {
		return Config{}, errors.New("parsing worker.scratch_bytes: must be non-negative")
	}
	workerMaxMilliCPU := v.GetInt64("worker.max_milli_cpu")
	if workerMaxMilliCPU < 0 {
		return Config{}, errors.New("parsing worker.max_milli_cpu: must be non-negative")
	}
	workerMaxMemBytes := v.GetInt64("worker.max_mem_bytes")
	if workerMaxMemBytes < 0 {
		return Config{}, errors.New("parsing worker.max_mem_bytes: must be non-negative")
	}
	pinMaxAge, err := time.ParseDuration(v.GetString("git_mirror.pin_max_age"))
	if err != nil || pinMaxAge <= 0 {
		return Config{}, errors.New("parsing git_mirror.pin_max_age: must be a positive duration")
	}
	_, maxBytesEnvSet := os.LookupEnv("HIBOU_GIT_MIRROR_MAX_BYTES")
	mirrorMaxBytes := int64(5 << 30)
	if v.IsSet("git_mirror.max_bytes") || maxBytesEnvSet {
		mirrorMaxBytes = v.GetInt64("git_mirror.max_bytes")
	} else if workerScratchBytes > 0 {
		// Compute floor(3*n/4) without overflowing the intermediate product.
		mirrorMaxBytes = workerScratchBytes/4*3 + workerScratchBytes%4*3/4
	}
	gitMirror := GitMirrorConfig{
		Dir:       strings.TrimSpace(v.GetString("git_mirror.dir")),
		MaxBytes:  mirrorMaxBytes,
		PinMaxAge: pinMaxAge,
	}
	if gitMirror.Dir != "" {
		if !strings.HasPrefix(gitMirror.Dir, "/") {
			return Config{}, errors.New("parsing git_mirror.dir: must be an absolute path")
		}
		if gitMirror.MaxBytes <= 0 {
			return Config{}, errors.New("parsing git_mirror.max_bytes: must be positive when git_mirror.dir is set")
		}
	}
	fouineRepositoryExclusions, err := parseFouineRepositoryExclusions(v.GetString("fouine_scan.repository_exclusions"))
	if err != nil {
		return Config{}, fmt.Errorf("parsing fouine_scan.repository_exclusions: %w", err)
	}
	fouineTimeout, err := time.ParseDuration(v.GetString("fouine_scan.timeout"))
	if err != nil || fouineTimeout <= 0 {
		return Config{}, errors.New("parsing fouine_scan.timeout: must be a positive duration")
	}
	fouinePollInterval, err := time.ParseDuration(v.GetString("fouine_scan.poll_interval"))
	if err != nil || fouinePollInterval <= 0 {
		return Config{}, errors.New("parsing fouine_scan.poll_interval: must be a positive duration")
	}
	fouineMaxConcurrency := v.GetInt("fouine_scan.max_concurrency")
	if fouineMaxConcurrency < 1 {
		return Config{}, errors.New("parsing fouine_scan.max_concurrency: must be at least 1")
	}
	fouineMaxAttempts := v.GetInt("fouine_scan.max_attempts")
	if fouineMaxAttempts < 1 || fouineMaxAttempts > 100 {
		return Config{}, errors.New("parsing fouine_scan.max_attempts: must be between 1 and 100")
	}
	fouineJobs := v.GetInt("fouine_scan.jobs")
	if fouineJobs < 1 {
		fouineJobs = 1
	}
	fouineMaxCheckoutBytes := v.GetInt64("fouine_scan.max_checkout_bytes")
	if fouineMaxCheckoutBytes <= 0 {
		return Config{}, errors.New("parsing fouine_scan.max_checkout_bytes: must be positive")
	}
	fouineMaxFiles := v.GetInt("fouine_scan.max_files")
	if fouineMaxFiles <= 0 {
		return Config{}, errors.New("parsing fouine_scan.max_files: must be positive")
	}
	fouineMaxFileBytes := v.GetInt64("fouine_scan.max_file_bytes")
	if fouineMaxFileBytes <= 0 {
		return Config{}, errors.New("parsing fouine_scan.max_file_bytes: must be positive")
	}
	retentionPolicy, err := loadRetentionPolicy(v)
	if err != nil {
		return Config{}, fmt.Errorf("parsing retention policy: %w", err)
	}
	limits, err := loadLimits(v)
	if err != nil {
		return Config{}, err
	}
	metricsCfg, err := loadMetricsConfig(v)
	if err != nil {
		return Config{}, err
	}
	storageUsage, err := loadStorageUsageConfig(v)
	if err != nil {
		return Config{}, err
	}
	allowedOrigins, err := parseAllowedOrigins(v.GetStringSlice("allowed_origins"))
	if err != nil {
		return Config{}, err
	}

	cargoIndexURL, err := validateLicenseRecoveryURL("licenses.recovery.cargo_index_url", v.GetString("licenses.recovery.cargo_index_url"))
	if err != nil {
		return Config{}, err
	}
	cargoDownloadURL, err := validateLicenseRecoveryURL("licenses.recovery.cargo_download_url", v.GetString("licenses.recovery.cargo_download_url"))
	if err != nil {
		return Config{}, err
	}
	goProxyURL, err := validateLicenseRecoveryURL("licenses.recovery.go_proxy_url", v.GetString("licenses.recovery.go_proxy_url"))
	if err != nil {
		return Config{}, err
	}
	goArchiveDir := strings.TrimSpace(v.GetString("licenses.recovery.go_archive_dir"))
	if goArchiveDir != "" && !filepath.IsAbs(goArchiveDir) {
		return Config{}, errors.New("licenses.recovery.go_archive_dir must be an absolute path")
	}
	npmRegistryURL, err := validateLicenseRecoveryURL("licenses.recovery.npm_registry_url", v.GetString("licenses.recovery.npm_registry_url"))
	if err != nil {
		return Config{}, err
	}
	mavenRegistryURL, err := validateLicenseRecoveryURL("licenses.recovery.maven_registry_url", v.GetString("licenses.recovery.maven_registry_url"))
	if err != nil {
		return Config{}, err
	}
	nugetRegistryURL, err := validateLicenseRecoveryURL("licenses.recovery.nuget_registry_url", v.GetString("licenses.recovery.nuget_registry_url"))
	if err != nil {
		return Config{}, err
	}
	pypiRegistryURL, err := validateLicenseRecoveryURL("licenses.recovery.pypi_registry_url", v.GetString("licenses.recovery.pypi_registry_url"))
	if err != nil {
		return Config{}, err
	}
	rubygemsRegistryURL, err := validateLicenseRecoveryURL("licenses.recovery.rubygems_registry_url", v.GetString("licenses.recovery.rubygems_registry_url"))
	if err != nil {
		return Config{}, err
	}
	githubAPIURL, err := validateLicenseRecoveryURL("licenses.recovery.github_api_url", v.GetString("licenses.recovery.github_api_url"))
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		Host:            v.GetString("host"),
		Port:            v.GetInt("port"),
		Development:     v.GetBool("development"),
		MCPEnabled:      v.GetBool("mcp.enabled"),
		MCPPort:         v.GetInt("mcp.port"),
		BaseURL:         v.GetString("base.url"),
		AllowedOrigins:  allowedOrigins,
		APIDocsEnabled:  v.GetBool("api.docs.enabled"),
		DatabaseURL:     v.GetString("database.url"),
		LogLevel:        v.GetString("log.level"),
		LogFormat:       v.GetString("log.format"),
		TriviURL:        v.GetString("trivy.url"),
		OSVURL:          v.GetString("osv.url"),
		OSVGitRanges:    v.GetBool("osv.git_ranges"),
		CacheTTL:        cacheTTL,
		ArtifactBackend: v.GetString("artifact.backend"),
		ArtifactPath:    v.GetString("artifact.path"),
		ArtifactS3: ArtifactS3Config{
			Endpoint:        strings.TrimSpace(v.GetString("artifact.s3.endpoint")),
			Region:          strings.TrimSpace(v.GetString("artifact.s3.region")),
			Bucket:          strings.TrimSpace(v.GetString("artifact.s3.bucket")),
			AccessKeyID:     strings.TrimSpace(v.GetString("artifact.s3.access_key_id")),
			SecretAccessKey: strings.TrimSpace(v.GetString("artifact.s3.secret_access_key")),
			UsePathStyle:    v.GetBool("artifact.s3.use_path_style"),
			UseSSL:          v.GetBool("artifact.s3.use_ssl"),
		},
		UploadWindow:                 uploadWindow,
		ShutdownTimeout:              shutdownTimeout,
		MaxUploadSize:                v.GetInt64("max.upload.size"),
		SessionSecret:                v.GetString("session.secret"),
		EncryptionKey:                strings.TrimSpace(v.GetString("encryption.key")),
		SecretHashKey:                strings.TrimSpace(v.GetString("secret_hash.key")),
		AutoProvisionOrgs:            v.GetBool("auto.provision.orgs"),
		InstanceAdmins:               ParseEmailList(v.GetString("instance.admins")),
		InstanceAdminsFile:           strings.TrimSpace(v.GetString("instance.admins_file")),
		CoverageStoreLines:           v.GetBool("coverage.store_lines"),
		AuditRetentionMonths:         v.GetInt("audit.retention_months"),
		AdvisoryEventRetentionMonths: v.GetInt("advisories.event_retention_months"),
		RetentionPolicy:              retentionPolicy,
		Limits:                       limits,
		Auth: AuthConfig{
			AllowedOrgs:  normalizeProviderList(v.GetStringSlice("auth.allowed_orgs")),
			AllowedUsers: normalizeProviderList(v.GetStringSlice("auth.allowed_users")),
		},
		Background: BackgroundConfig{
			ArtifactProcessingEnabled: v.GetBool("background.artifact_processing.enabled"),
			RetentionEnabled:          v.GetBool("background.retention.enabled"),
			StaleScanEnabled:          v.GetBool("background.stale_scan.enabled"),
			StalePendingEnabled:       v.GetBool("background.stale_pending.enabled"),
			SecretScanEnabled:         v.GetBool("background.secret_scan.enabled"),
			FouineScanEnabled:         v.GetBool("background.fouine_scan.enabled"),
		},
		CVEFeed: CVEFeedConfig{
			Remote:   v.GetString("cve_feed.remote"),
			Interval: cveFeedInterval,
		},
		KEV: KEVConfig{
			Enabled:  v.GetBool("kev.enabled"),
			Interval: kevInterval,
			CISA: KEVSourceConfig{
				Enabled: v.GetBool("kev.cisa.enabled"),
				URL:     strings.TrimSpace(v.GetString("kev.cisa.url")),
			},
			EUVD: KEVSourceConfig{
				Enabled: v.GetBool("kev.euvd.enabled"),
				URL:     strings.TrimSpace(v.GetString("kev.euvd.url")),
			},
		},
		EPSS: EPSSConfig{
			Enabled:  v.GetBool("epss.enabled"),
			URL:      strings.TrimSpace(v.GetString("epss.url")),
			Interval: epssInterval,
		},
		DepsDev: DepsDevConfig{
			HashLookup:        v.GetBool("depsdev.hash_lookup"),
			Enabled:           v.GetBool("depsdev.enabled"),
			URL:               strings.TrimSpace(v.GetString("depsdev.url")),
			Interval:          depsdevInterval,
			PrivateNamespaces: normalizeList(v.GetStringSlice("depsdev.private_namespaces")),
		},
		LicenseRecovery: LicenseRecoveryConfig{
			GoProxyURL:          goProxyURL,
			GoArchiveDir:        goArchiveDir,
			CargoIndexURL:       cargoIndexURL,
			CargoDownloadURL:    cargoDownloadURL,
			NpmRegistryURL:      npmRegistryURL,
			GitHubAPIURL:        githubAPIURL,
			MavenRegistryURL:    mavenRegistryURL,
			NuGetRegistryURL:    nugetRegistryURL,
			PyPIRegistryURL:     pypiRegistryURL,
			RubyGemsRegistryURL: rubygemsRegistryURL,
		},
		OpenSSF: OpenSSFConfig{
			Scorecard: OpenSSFScorecardConfig{
				Enabled:     v.GetBool("openssf.scorecard.enabled"),
				URL:         strings.TrimSpace(v.GetString("openssf.scorecard.url")),
				DailyBudget: scorecardDailyBudget,
			},
		},
		AdvisoryScan: AdvisoryScanConfig{
			Providers:      normalizeProviderList(v.GetStringSlice("advisory_scan.providers")),
			Interval:       advisoryScanInterval,
			MaxConcurrency: advisoryScanMaxConcurrency,
		},
		Worker: WorkerConfig{
			LeaseDuration:     workerLeaseDuration,
			HeartbeatInterval: workerHeartbeatInterval,
			ScratchBytes:      workerScratchBytes,
			MaxMilliCPU:       workerMaxMilliCPU,
			MaxMemBytes:       workerMaxMemBytes,
		},
		SecretScan: SecretScanConfig{
			Enabled:                   v.GetBool("secret_scan.enabled"),
			Providers:                 normalizeList(v.GetStringSlice("secret_scan.providers")),
			TempDir:                   strings.TrimSpace(v.GetString("secret_scan.temp_dir")),
			OnPush:                    v.GetBool("secret_scan.on_push"),
			MaxConcurrency:            secretScanMaxConcurrency,
			BulkMaxConcurrency:        secretScanBulkMax,
			InteractiveMaxConcurrency: secretScanInteractiveMax,
			KingfisherJobs:            kingfisherJobs,
			RuleCacheDir:              strings.TrimSpace(v.GetString("secret_scan.rule_cache_dir")),
			ValidateOnScan:            v.GetBool("secret_scan.validate_on_scan"),
			Timeout:                   secretScanTimeout,
			MaxRepoMB:                 v.GetInt("secret_scan.max_repo_mb"),
			MaxAttempts:               secretScanMaxAttempts,
			PollInterval:              secretScanPollInterval,
		},
		DepInventory: DepInventoryConfig{
			Enabled:        v.GetBool("dep_inventory.enabled"),
			OnPush:         v.GetBool("dep_inventory.on_push"),
			TempDir:        strings.TrimSpace(v.GetString("dep_inventory.temp_dir")),
			MaxConcurrency: depInventoryMaxConcurrency,
			Timeout:        depInventoryTimeout,
			MaxAttempts:    depInventoryMaxAttempts,
			PollInterval:   depInventoryPollInterval,
		},
		GitMirror: gitMirror,
		FouineScan: FouineScanConfig{
			Enabled:          v.GetBool("fouine_scan.enabled"),
			Version:          strings.TrimSpace(v.GetString("fouine_scan.version")),
			CacheDir:         strings.TrimSpace(v.GetString("fouine_scan.cache_dir")),
			Offline:          v.GetBool("fouine_scan.offline"),
			BinaryPath:       strings.TrimSpace(v.GetString("fouine_scan.binary_path")),
			RulePackPath:     strings.TrimSpace(v.GetString("fouine_scan.rule_pack_path")),
			TempDir:          strings.TrimSpace(v.GetString("fouine_scan.temp_dir")),
			MaxConcurrency:   fouineMaxConcurrency,
			Timeout:          fouineTimeout,
			MaxAttempts:      fouineMaxAttempts,
			PollInterval:     fouinePollInterval,
			MaxMemory:        strings.TrimSpace(v.GetString("fouine_scan.max_memory")),
			Jobs:             fouineJobs,
			MaxCheckoutBytes: fouineMaxCheckoutBytes,
			MaxFiles:         fouineMaxFiles,
			MaxFileBytes:     fouineMaxFileBytes,

			RepositoryExclusions: fouineRepositoryExclusions,
		},
		Metrics:      metricsCfg,
		StorageUsage: storageUsage,
		ScannerDistribution: scancatalog.DistributionConfig{
			Mode:           v.GetString("scanner_distribution.mode"),
			MirrorBaseURL:  v.GetString("scanner_distribution.mirror_base_url"),
			MavenMirrorURL: v.GetString("scanner_distribution.maven_mirror_url"),
			Locations:      v.GetStringMapString("scanner_distribution.locations"),
			BundleDir:      v.GetString("scanner_distribution.bundle_dir"),
			ApprovedHosts:  normalizeList(v.GetStringSlice("scanner_distribution.approved_hosts")),
			CABundle:       strings.TrimSpace(v.GetString("scanner_distribution.ca_bundle")),
		}.Normalize(),
	}

	cfg.Forges, err = loadForgeConfigs(v)
	if err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func normalizeProviderList(values []string) []string {
	providers := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			provider := strings.ToLower(strings.TrimSpace(part))
			if provider == "" {
				continue
			}
			if _, ok := seen[provider]; ok {
				continue
			}
			seen[provider] = struct{}{}
			providers = append(providers, provider)
		}
	}
	return providers
}

func (c Config) IsDevelopment() bool {
	return c.Development
}

// MinSessionSecretBytes is the shortest session secret accepted outside
// development: the HMAC key signing sessions must not be guessable offline.
const MinSessionSecretBytes = 32

func (c Config) ValidateStartup(log zerolog.Logger) error {
	if _, err := ManagedExecutionFromEnv(); err != nil {
		return err
	}
	if err := c.validateSessionSecret(log); err != nil {
		return err
	}
	return c.validateForges(log)
}

// ValidateController checks configuration needed by the standalone Kubernetes
// remediation controller without requiring HTTP session secrets.
func (c Config) ValidateController(log zerolog.Logger) error {
	if _, err := ManagedExecutionFromEnv(); err != nil {
		return err
	}
	return c.validateForges(log)
}

// ValidateServe adds the checks that only concern the HTTP listeners of
// `hibou serve`. Outside development it refuses an empty base.url (cookies
// would lose Secure and the __Host- prefix, CSRF would have no origin) and a
// /metrics on the application port without a bearer token. Development keeps
// both, loudly.
func (c Config) ValidateServe(log zerolog.Logger) error {
	var problems []string
	baseURL := strings.TrimSpace(c.BaseURL)
	if baseURL == "" {
		problems = append(problems, "base.url (HIBOU_BASE_URL) is empty; set it to the public URL users reach hibou at, e.g. https://hibou.example.com — without it session cookies are not Secure and lose the __Host- prefix")
	} else if parsed, err := url.Parse(baseURL); err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		problems = append(problems, fmt.Sprintf("base.url (HIBOU_BASE_URL) %q is not an absolute http(s) URL", baseURL))
	} else if parsed.Scheme == "http" {
		log.Warn().Str("base_url", baseURL).Msg("base.url is plain http: session cookies are not marked Secure; use https outside a trusted network")
	}
	if c.Metrics.Enabled && c.Metrics.Port == 0 && c.Metrics.BearerToken == "" {
		problems = append(problems, "/metrics would be served unauthenticated on the application port; set metrics.port (default 9090) or metrics.bearer_token(_file), or metrics.enabled=false")
	}
	if c.Metrics.Enabled && c.Metrics.Port != 0 && c.Metrics.BearerToken == "" && c.Metrics.RequireToken && !isLoopbackBindHost(c.Host) {
		problems = append(problems, fmt.Sprintf("/metrics would be served unauthenticated on %s (not loopback); set metrics.bearer_token(_file), bind host to loopback, or set metrics.require_token=false if the metrics port is unreachable from untrusted networks", c.MetricsListenAddr()))
	}
	if c.MCPEnabled && !c.IsDevelopment() {
		log.Warn().Str("addr", c.MCPListenAddr()).Msg("MCP listener enabled (plain HTTP); keep mcp.port off the public network")
	}
	if remote := strings.TrimSpace(c.CVEFeed.Remote); remote != "" {
		// The feed is cloned with git: a scheme check here fails a bad value
		// at startup instead of at the first sweep (cvefeed checks it again).
		parsed, err := url.Parse(remote)
		if strings.HasPrefix(remote, "-") || err != nil || (parsed.Scheme != "https" && parsed.Scheme != "file") {
			problems = append(problems, "cve_feed.remote must be an https:// (or file://) URL")
		}
	}
	if len(problems) == 0 {
		return nil
	}
	if c.IsDevelopment() {
		for _, problem := range problems {
			log.Warn().Msg("INSECURE (development only): " + problem + "; this is refused outside development")
		}
		return nil
	}
	return errors.New("invalid server configuration: " + strings.Join(problems, "; "))
}

// isLoopbackBindHost reports whether a listen host only accepts local
// connections. Empty, 0.0.0.0 and :: bind every interface.
func isLoopbackBindHost(host string) bool {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

func validateLicenseRecoveryURL(key, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("parsing %s: must be an absolute https URL", key)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && (scheme != "http" || !isLoopbackBindHost(parsed.Hostname())) {
		return "", fmt.Errorf("parsing %s: scheme must be https (or http for loopback)", key)
	}
	return strings.TrimRight(trimmed, "/"), nil
}

// parseAllowedOrigins normalizes allowed_origins entries to scheme://host
// (lower-case, path dropped) and refuses anything that is not an http(s)
// origin, so a typo fails at startup instead of silently not matching.
func parseAllowedOrigins(values []string) ([]string, error) {
	var origins []string
	seen := map[string]struct{}{}
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			parsed, err := url.Parse(part)
			if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || strings.Trim(parsed.Path, "/") != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
				return nil, fmt.Errorf("parsing allowed_origins: %q is not an origin like https://hibou.example.com", part)
			}
			origin := strings.ToLower(parsed.Scheme + "://" + parsed.Host)
			if _, dup := seen[origin]; dup {
				continue
			}
			seen[origin] = struct{}{}
			origins = append(origins, origin)
		}
	}
	return origins, nil
}

func (c Config) validateSessionSecret(log zerolog.Logger) error {
	secret := strings.TrimSpace(c.SessionSecret)
	if secret != "" && secret != DefaultSessionSecret {
		if len(secret) >= MinSessionSecretBytes || c.IsDevelopment() {
			return nil
		}
		return fmt.Errorf("invalid session.secret: HIBOU_SESSION_SECRET/session.secret must be at least %d bytes (generate one with `openssl rand -hex 32`)", MinSessionSecretBytes)
	}

	if c.IsDevelopment() {
		log.Warn().Msg("HIBOU_SESSION_SECRET is empty or using the default development signing secret; replace it with a stable shared secret before any production or multi-replica deployment because rotating it invalidates existing hibou_session and hibou_oauth_state cookies")
		return nil
	}

	return errors.New("invalid session.secret: set HIBOU_SESSION_SECRET/session.secret to a stable random value shared by every replica; empty values and the shipped development default are rejected unless HIBOU_DEVELOPMENT/development is explicitly set for local development")
}

// validateForges refuses, outside development, a forge that would silently
// be skipped (no OAuth client id) or whose webhooks could not be verified (no
// webhook secret). Development keeps both permissive, loudly.
func (c Config) validateForges(log zerolog.Logger) error {
	var problems []string
	for i, fc := range c.Forges {
		switch fc.DeliveryMode() {
		case "webhook":
		case "poll", "hybrid":
			if fc.Type != "github" || fc.AppID <= 0 || strings.TrimSpace(fc.PrivateKey) == "" {
				return fmt.Errorf("forge %q: poll/hybrid requires GitHub App credentials", fc.ID)
			}
		default:
			return fmt.Errorf("forge %q: invalid event_mode %q; want webhook, poll or hybrid", fc.ID, fc.EventMode)
		}
		if fc.PollInterval < 0 || fc.InventoryInterval < 0 {
			return fmt.Errorf("forge %q: reconciliation intervals must be positive", fc.ID)
		}
		switch fc.Tier {
		case "", "read", "report", "propose":
		default:
			// A typo must not silently fall back to the broadest permissions.
			return fmt.Errorf("invalid forge configuration: forge %q (HIBOU_FORGE_%d_TIER) is %q; want read, report or propose", fc.ID, i, fc.Tier)
		}
		if fc.Type == "github" && fc.AppID > 0 && fc.Tier == "" {
			log.Warn().Str("forge", fc.ID).Msgf("HIBOU_FORGE_%d_TIER is not set: installation tokens are capped only by the App's own permissions; set it to report (checks and comments) or propose (pull requests), see ADR-052", i)
		}
		if strings.TrimSpace(fc.ClientID) == "" {
			problems = append(problems, fmt.Sprintf("forge %q (HIBOU_FORGE_%d_CLIENT_ID) has no OAuth client id", fc.ID, i))
		}
		if fc.DeliveryMode() != "poll" && strings.TrimSpace(fc.WebhookSecret) == "" {
			problems = append(problems, fmt.Sprintf("forge %q (HIBOU_FORGE_%d_WEBHOOK_SECRET) has no webhook secret, so webhook payloads cannot be verified", fc.ID, i))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	if c.IsDevelopment() {
		for _, problem := range problems {
			log.Warn().Msg("INSECURE (development only): " + problem + "; this is refused outside development")
		}
		return nil
	}
	return errors.New("invalid forge configuration: " + strings.Join(problems, "; "))
}

func loadMetricsConfig(v *viper.Viper) (MetricsConfig, error) {
	cfg := MetricsConfig{
		Enabled:      v.GetBool("metrics.enabled"),
		Port:         v.GetInt("metrics.port"),
		BearerToken:  strings.TrimSpace(v.GetString("metrics.bearer_token")),
		RequireToken: v.GetBool("metrics.require_token"),
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return MetricsConfig{}, errors.New("parsing metrics.port: must be between 0 and 65535")
	}
	if cfg.Enabled && cfg.Port != 0 && (cfg.Port == v.GetInt("port") || (v.GetBool("mcp.enabled") && cfg.Port == v.GetInt("mcp.port"))) {
		return MetricsConfig{}, fmt.Errorf("parsing metrics.port: %d must differ from port and mcp.port (set metrics.port, default 9090)", cfg.Port)
	}
	if path := strings.TrimSpace(v.GetString("metrics.bearer_token_file")); path != "" {
		raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied config path
		if err != nil {
			return MetricsConfig{}, fmt.Errorf("reading metrics.bearer_token_file: %w", err)
		}
		cfg.BearerToken = strings.TrimSpace(string(raw))
		if cfg.BearerToken == "" {
			return MetricsConfig{}, errors.New("reading metrics.bearer_token_file: file is empty")
		}
	}
	return cfg, nil
}

func loadStorageUsageConfig(v *viper.Viper) (StorageUsageConfig, error) {
	interval, err := time.ParseDuration(v.GetString("storage_usage.interval"))
	if err != nil || interval < time.Minute {
		return StorageUsageConfig{}, errors.New("parsing storage_usage.interval: must be a duration of at least 1m")
	}
	inventoryInterval, err := time.ParseDuration(v.GetString("storage_usage.inventory.interval"))
	if err != nil || inventoryInterval < time.Hour {
		return StorageUsageConfig{}, errors.New("parsing storage_usage.inventory.interval: must be a duration of at least 1h")
	}
	maxObjects := v.GetInt64("storage_usage.inventory.max_objects")
	if maxObjects < 1 {
		return StorageUsageConfig{}, errors.New("parsing storage_usage.inventory.max_objects: must be at least 1")
	}
	return StorageUsageConfig{
		Enabled:  v.GetBool("storage_usage.enabled"),
		Interval: interval,
		Inventory: StorageInventoryConfig{
			Enabled:    v.GetBool("storage_usage.inventory.enabled"),
			Interval:   inventoryInterval,
			MaxObjects: maxObjects,
		},
	}, nil
}

func loadRetentionPolicy(v *viper.Viper) (retention.RetentionPolicy, error) {
	overrides := retention.PolicyOverrides{}

	if duration, ok, err := durationOverride(v, "retention.keep_all"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.KeepAll = &duration
	}
	if budget, ok, err := bytesOverride(v, "retention.storage.budget"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Storage.Budget = &budget
	}
	if warnAt, ok, err := ratioOverride(v, "retention.storage.warn_at"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Storage.WarnAt = &warnAt
	}
	if target, ok, err := ratioOverride(v, "retention.storage.target"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Storage.Target = &target
	}
	if order, ok, err := evictOrderOverride(v, "retention.storage.evict_order"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Storage.EvictOrder = &order
	}
	if enabled, ok := boolOverride(v, "retention.tiers.enabled"); ok {
		overrides.Tiers.Enabled = &enabled
	}
	if anchor, ok, err := weekdayOverride(v, "retention.tiers.week_anchor"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Tiers.WeekAnchor = &anchor
	}
	if rep, ok, err := representativeOverride(v, "retention.tiers.representative"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Tiers.Representative = &rep
	}
	if keep, ok, err := intOverride(v, "retention.tiers.daily.keep"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Tiers.DailyKeep = &keep
	}
	if keep, ok, err := intOverride(v, "retention.tiers.weekly.keep"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Tiers.WeeklyKeep = &keep
	}
	if keep, ok, err := intOverride(v, "retention.tiers.monthly.keep"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Tiers.MonthlyKeep = &keep
	}
	if keep, ok, err := intOverride(v, "retention.tiers.yearly.keep"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.Tiers.YearlyKeep = &keep
	}
	if action, ok, err := thinActionOverride(v, "retention.on_thin.artifacts"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.OnThin.Artifacts = &action
	}
	if action, ok, err := thinActionOverride(v, "retention.on_thin.summary"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.OnThin.Summary = &action
	}
	if enabled, ok := boolOverride(v, "retention.pin.tags"); ok {
		overrides.Pin.Tags = &enabled
	}
	if enabled, ok := boolOverride(v, "retention.pin.latest_per_ref"); ok {
		overrides.Pin.LatestPerRef = &enabled
	}
	if enabled, ok := boolOverride(v, "retention.pin.referenced_by_open_findings"); ok {
		overrides.Pin.ReferencedByOpenFindings = &enabled
	}
	if labels, ok := stringSliceOverride(v, "retention.pin.labels"); ok {
		overrides.Pin.Labels = &labels
	} else if labels, ok := stringSliceOverride(v, "retention.pin.labeled"); ok {
		overrides.Pin.Labels = &labels
	}
	if duration, ok, err := durationOverride(v, "retention.pr.keep_all"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.PRSnapshots.KeepAll = &duration
	} else if duration, ok, err := durationOverride(v, "retention.pr_snapshots.keep_all"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.PRSnapshots.KeepAll = &duration
	}
	if action, ok, err := thinActionOverride(v, "retention.pr.after_close"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.PRSnapshots.AfterClose = &action
	} else if action, ok, err := thinActionOverride(v, "retention.pr_snapshots.after_close"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.PRSnapshots.AfterClose = &action
	}
	if duration, ok, err := durationOverride(v, "retention.failed_retention"); err != nil {
		return retention.RetentionPolicy{}, err
	} else if ok {
		overrides.FailedRetention = &duration
	}
	if enabled, ok := boolOverride(v, "retention.auto_purge"); ok {
		overrides.AutoPurge = &enabled
	}
	if enabled, ok := boolOverride(v, "retention.dry_run"); ok {
		overrides.DryRun = &enabled
	}

	return retention.Resolve(v.GetString("retention.preset"), overrides), nil
}

func durationOverride(v *viper.Viper, key string) (time.Duration, bool, error) {
	raw := strings.TrimSpace(v.GetString(key))
	if raw == "" {
		return 0, false, nil
	}
	parsed, err := parseRetentionDuration(raw)
	if err != nil {
		return 0, false, err
	}
	return parsed, true, nil
}

func bytesOverride(v *viper.Viper, key string) (int64, bool, error) {
	raw := strings.TrimSpace(v.GetString(key))
	if raw == "" {
		return 0, false, nil
	}
	parsed, err := parseByteSize(raw)
	if err != nil {
		return 0, false, err
	}
	return parsed, true, nil
}

func ratioOverride(v *viper.Viper, key string) (float64, bool, error) {
	raw := strings.TrimSpace(v.GetString(key))
	if raw == "" {
		return 0, false, nil
	}
	parsed, err := parseRatio(raw)
	if err != nil {
		return 0, false, err
	}
	return parsed, true, nil
}

func evictOrderOverride(v *viper.Viper, key string) (retention.EvictOrder, bool, error) {
	raw := strings.TrimSpace(v.GetString(key))
	if raw == "" {
		return "", false, nil
	}
	parsed := retention.EvictOrder(raw)
	switch parsed {
	case retention.EvictSpread, retention.EvictOldest, retention.EvictWorstFirst:
		return parsed, true, nil
	default:
		return "", false, fmt.Errorf("invalid evict order %q", raw)
	}
}

func representativeOverride(v *viper.Viper, key string) (retention.RepresentativeChoice, bool, error) {
	raw := strings.TrimSpace(v.GetString(key))
	if raw == "" {
		return "", false, nil
	}
	parsed := retention.RepresentativeChoice(raw)
	switch parsed {
	case retention.RepresentativeLast, retention.RepresentativeFirst, retention.RepresentativeWorst:
		return parsed, true, nil
	default:
		return "", false, fmt.Errorf("invalid representative %q", raw)
	}
}

func weekdayOverride(v *viper.Viper, key string) (time.Weekday, bool, error) {
	raw := strings.ToLower(strings.TrimSpace(v.GetString(key)))
	if raw == "" {
		return 0, false, nil
	}
	weekdays := map[string]time.Weekday{
		"sunday":    time.Sunday,
		"monday":    time.Monday,
		"tuesday":   time.Tuesday,
		"wednesday": time.Wednesday,
		"thursday":  time.Thursday,
		"friday":    time.Friday,
		"saturday":  time.Saturday,
	}
	weekday, ok := weekdays[raw]
	if !ok {
		return 0, false, fmt.Errorf("invalid week anchor %q", raw)
	}
	return weekday, true, nil
}

func thinActionOverride(v *viper.Viper, key string) (retention.ThinAction, bool, error) {
	raw := strings.TrimSpace(v.GetString(key))
	if raw == "" {
		return "", false, nil
	}
	parsed := retention.ThinAction(raw)
	switch parsed {
	case retention.ThinKeep, retention.ThinPurge:
		return parsed, true, nil
	default:
		return "", false, fmt.Errorf("invalid thin action %q", raw)
	}
}

func intOverride(v *viper.Viper, key string) (int, bool, error) {
	raw := strings.TrimSpace(v.GetString(key))
	if raw == "" {
		return 0, false, nil
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false, err
	}
	return parsed, true, nil
}

func boolOverride(v *viper.Viper, key string) (bool, bool) {
	raw := strings.TrimSpace(v.GetString(key))
	if raw == "" {
		return false, false
	}
	return v.GetBool(key), true
}

func stringSliceOverride(v *viper.Viper, key string) ([]string, bool) {
	values := normalizeList(v.GetStringSlice(key))
	if len(values) == 0 {
		return nil, false
	}
	return values, true
}

func parseByteSize(value string) (int64, error) {
	trimmed := strings.ToUpper(strings.TrimSpace(value))
	multiplier := int64(1)
	for suffix, candidate := range map[string]int64{"KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40} {
		if strings.HasSuffix(trimmed, suffix) {
			multiplier = candidate
			trimmed = strings.TrimSpace(strings.TrimSuffix(trimmed, suffix))
			break
		}
	}
	parsed, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return 0, err
	}
	return int64(parsed * float64(multiplier)), nil
}

func parseRatio(value string) (float64, error) {
	trimmed := strings.TrimSpace(value)
	if strings.HasSuffix(trimmed, "%") {
		parsed, err := strconv.ParseFloat(strings.TrimSuffix(trimmed, "%"), 64)
		if err != nil {
			return 0, err
		}
		return parsed / 100, nil
	}
	return strconv.ParseFloat(trimmed, 64)
}

func parseRetentionDuration(value string) (time.Duration, error) {
	trimmed := strings.TrimSpace(value)
	if strings.HasSuffix(strings.ToLower(trimmed), "d") {
		days, err := strconv.ParseFloat(strings.TrimSpace(trimmed[:len(trimmed)-1]), 64)
		if err != nil {
			return 0, err
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(trimmed)
}

// loadForgeConfigs reads indexed HIBOU_FORGE_N_* environment variables.
// Example:
//
//	HIBOU_FORGE_0_TYPE=forgejo
//	HIBOU_FORGE_0_ID=my-forgejo
//	HIBOU_FORGE_0_URL=http://localhost:3030
//	HIBOU_FORGE_0_CLIENT_ID=abc
//	HIBOU_FORGE_0_CLIENT_SECRET=def
//	HIBOU_FORGE_0_WEBHOOK_SECRET=ghi
//	HIBOU_FORGE_0_TOKEN=jkl
func loadForgeConfigs(v *viper.Viper) ([]ForgeConfig, error) {
	var configs []ForgeConfig
	var raw []map[string]any
	if err := v.UnmarshalKey("forges", &raw); err != nil {
		return nil, fmt.Errorf("parse forges: %w", err)
	}
	if err := v.UnmarshalKey("forges", &configs); err != nil {
		return nil, fmt.Errorf("parse forges: %w", err)
	}

	for i := 0; ; i++ {
		prefix := "HIBOU_FORGE_" + strconv.Itoa(i) + "_"
		forgeType := strings.TrimSpace(os.Getenv(prefix + "TYPE"))
		if forgeType == "" {
			if i >= len(configs) {
				break
			}
			forgeType = configs[i].Type
		}
		if i >= len(configs) {
			configs = append(configs, ForgeConfig{})
		}
		fc := &configs[i]
		env := func(key, fallback string) string {
			if value, ok := os.LookupEnv(prefix + key); ok {
				return strings.TrimSpace(value)
			}
			return fallback
		}
		id := env("ID", fc.ID)
		if id == "" {
			id = forgeType
		}

		*fc = ForgeConfig{
			Type:              forgeType,
			ID:                id,
			URL:               env("URL", fc.URL),
			ClientID:          env("CLIENT_ID", fc.ClientID),
			ClientSecret:      env("CLIENT_SECRET", fc.ClientSecret),
			WebhookSecret:     env("WEBHOOK_SECRET", fc.WebhookSecret),
			Token:             env("TOKEN", fc.Token),
			AppID:             fc.AppID,
			PrivateKey:        env("PRIVATE_KEY", fc.PrivateKey),
			IPAllowlist:       strings.EqualFold(env("IP_ALLOWLIST", strconv.FormatBool(fc.IPAllowlist)), "true"),
			RateLimitRPS:      fc.RateLimitRPS,
			AllowedCIDRs:      env("ALLOWED_CIDRS", fc.AllowedCIDRs),
			Tier:              strings.ToLower(env("TIER", fc.Tier)),
			EventMode:         strings.ToLower(env("EVENT_MODE", fc.EventMode)),
			PollInterval:      fc.PollInterval,
			InventoryInterval: fc.InventoryInterval,
		}
		if _, ok := os.LookupEnv(prefix + "APP_ID"); ok {
			fc.AppID = parseForgeInt64(prefix + "APP_ID")
		}
		if _, ok := os.LookupEnv(prefix + "RATE_LIMIT_RPS"); ok {
			fc.RateLimitRPS = parseForgeFloat64(prefix + "RATE_LIMIT_RPS")
		}
		for key, dst := range map[string]*time.Duration{"POLL_INTERVAL": &fc.PollInterval, "INVENTORY_INTERVAL": &fc.InventoryInterval} {
			value, ok := os.LookupEnv(prefix + key)
			if !ok && i < len(raw) {
				if original, exists := raw[i][strings.ToLower(key)]; exists {
					value = fmt.Sprint(original)
					ok = true
				}
			}
			if ok {
				duration, err := time.ParseDuration(value)
				if err != nil || duration <= 0 {
					return nil, fmt.Errorf("forge %q: %s must be a positive duration", id, key)
				}
				*dst = duration
			}
		}
		if fc.PollInterval == 0 {
			fc.PollInterval = 5 * time.Minute
		}
		if fc.InventoryInterval == 0 {
			fc.InventoryInterval = 30 * time.Minute
		}
	}

	return configs, nil
}

func (f ForgeConfig) DeliveryMode() string {
	if f.EventMode == "" {
		return "webhook"
	}
	return f.EventMode
}

func (f ForgeConfig) PollingEnabled() bool {
	return f.DeliveryMode() == "poll" || f.DeliveryMode() == "hybrid"
}

func parseUploadWindow(value string) (time.Duration, error) {
	const defaultUploadWindow = 10 * time.Minute

	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return defaultUploadWindow, nil
	}

	duration, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, err
	}
	if duration <= 0 {
		return defaultUploadWindow, nil
	}

	return duration, nil
}

func parseForgeInt64(envKey string) int64 {
	value := strings.TrimSpace(os.Getenv(envKey))
	if value == "" {
		return 0
	}

	parsed, _ := strconv.ParseInt(value, 10, 64)
	return parsed
}

func parseForgeFloat64(envKey string) float64 {
	value := strings.TrimSpace(os.Getenv(envKey))
	if value == "" {
		return 0
	}

	parsed, _ := strconv.ParseFloat(value, 64)
	return parsed
}

func normalizeList(values []string) []string {
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			normalized = append(normalized, trimmed)
		}
	}
	return normalized
}
