package server

import (
	"context"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/config"
)

// Route classes the hardening middleware treat differently. Matched on the
// escaped path (routePath) because the body limit and connection deadlines
// run before chi has resolved a route, and chi routes on the escaped form.
const (
	apiPrefix         = "/api/v1/"
	uploadPath        = "/api/v1/upload"
	websocketPath     = "/api/v1/ws"
	secretCheckPath   = "/api/v1/secret-scan/check" // #nosec G101 -- route path, not a credential
	toolSBOMCompare   = "/api/v1/tools/sbom/compare"
	swaggerDocsPrefix = "/api/v1/docs/"
	webhooksPrefix    = "/api/v1/webhooks/"
	binPrefix         = "/api/v1/bin/"
	orgsPrefix        = "/api/v1/orgs/"
	// downloadWriteTimeout bounds how long a slow reader may hold an
	// authenticated download.
	downloadWriteTimeout = time.Hour
	// binDownloadWriteTimeout bounds the anonymous CLI binary download: about
	// 85 KB/s for a 50 MB binary, and short enough that anonymous slow
	// readers cannot pin connections for an hour each.
	binDownloadWriteTimeout = 10 * time.Minute
	// uploadMinBodyRate is the slowest upload body the read deadline allows
	// for: the deadline is Content-Length at this rate, at least
	// uploadMinReadBudget, at most http.upload_read_timeout.
	uploadMinBodyRate   = 64 << 10
	uploadMinReadBudget = time.Minute
)

// routePath is the path the hardening middleware classify a request by: the
// escaped path, which is what chi matches routes on. Classifying on the
// decoded r.URL.Path let an encoded slash ("acme%2Fsnapshots%2Fx%2Ffiles")
// pick the limits of a route other than the one chi then serves.
func routePath(r *http.Request) string {
	return r.URL.EscapedPath()
}

func isSBOMComparePath(path string) bool {
	return path == toolSBOMCompare || (strings.HasPrefix(path, orgsPrefix) && strings.HasSuffix(path, "/sbom/compare"))
}

// isDownloadPath matches responses that stream files and may outlast the
// write timeout on a slow link.
func isDownloadPath(path string) bool {
	if strings.HasPrefix(path, binPrefix) {
		return true
	}
	if !strings.HasPrefix(path, orgsPrefix) {
		return false
	}
	return (strings.Contains(path, "/snapshots/") && strings.Contains(path, "/files")) ||
		strings.Contains(path, "/compliance/") ||
		strings.HasSuffix(path, "/vex/export")
}

// isLongRunningPath matches authenticated routes exempt from the request
// timeout: they carry their own bound (upload size, secret_scan.timeout) or
// legitimately run longer (synchronous scans, downloads).
func isLongRunningPath(path string) bool {
	return path == uploadPath ||
		path == secretCheckPath ||
		isDownloadPath(path) ||
		strings.HasSuffix(path, "/components/scan")
}

// effectiveLimits fills zero fields from the defaults, so a Server built
// without config.Load (tests, embedders) still gets bounded behaviour.
func effectiveLimits(cfg config.LimitsConfig) config.LimitsConfig {
	defaults := config.DefaultLimits()
	if cfg.DB.MaxOpenConns <= 0 {
		cfg.DB = defaults.DB
	}
	if cfg.HTTP.ReadTimeout <= 0 {
		cfg.HTTP.ReadTimeout = defaults.HTTP.ReadTimeout
	}
	if cfg.HTTP.UploadReadTimeout <= 0 {
		cfg.HTTP.UploadReadTimeout = defaults.HTTP.UploadReadTimeout
	}
	if cfg.HTTP.WriteTimeout <= 0 {
		cfg.HTTP.WriteTimeout = defaults.HTTP.WriteTimeout
	}
	if cfg.HTTP.RequestTimeout <= 0 {
		cfg.HTTP.RequestTimeout = defaults.HTTP.RequestTimeout
	}
	if cfg.HTTP.MaxHeaderBytes <= 0 {
		cfg.HTTP.MaxHeaderBytes = defaults.HTTP.MaxHeaderBytes
	}
	if cfg.HTTP.MaxBodyBytes <= 0 {
		cfg.HTTP.MaxBodyBytes = defaults.HTTP.MaxBodyBytes
	}
	if cfg.HTTP.WebhookMaxBodyBytes <= 0 {
		cfg.HTTP.WebhookMaxBodyBytes = defaults.HTTP.WebhookMaxBodyBytes
	}
	if cfg.Upload.MaxConcurrent <= 0 {
		cfg.Upload.MaxConcurrent = defaults.Upload.MaxConcurrent
	}
	if cfg.Upload.QueueWait <= 0 {
		cfg.Upload.QueueWait = defaults.Upload.QueueWait
	}
	if cfg.Upload.MaxItems <= 0 {
		cfg.Upload.MaxItems = defaults.Upload.MaxItems
	}
	if cfg.Upload.ProcessingConcurrency <= 0 {
		cfg.Upload.ProcessingConcurrency = defaults.Upload.ProcessingConcurrency
	}
	if cfg.Upload.MaxConcurrentPerPrincipal <= 0 {
		cfg.Upload.MaxConcurrentPerPrincipal = defaults.Upload.MaxConcurrentPerPrincipal
	}
	if cfg.Upload.MaxConcurrentPerOrg <= 0 {
		cfg.Upload.MaxConcurrentPerOrg = defaults.Upload.MaxConcurrentPerOrg
	}
	if cfg.Upload.MinThroughputBytes <= 0 {
		cfg.Upload.MinThroughputBytes = defaults.Upload.MinThroughputBytes
	}
	if cfg.Upload.MinThroughputWindow <= 0 {
		cfg.Upload.MinThroughputWindow = defaults.Upload.MinThroughputWindow
	}
	// RateLimit.Enabled is not defaulted: a zero config means "off".
	return cfg
}

// bodyLimitFor is the request body cap of a path: 1 MB unless the route is
// one of the few that take documents.
func (s *Server) bodyLimitFor(path string) int64 {
	switch {
	case path == uploadPath:
		if s.cfg.MaxUploadSize > 0 {
			return s.cfg.MaxUploadSize
		}
		return defaultMaxUploadSize
	case strings.HasPrefix(path, webhooksPrefix):
		return s.limits.HTTP.WebhookMaxBodyBytes
	case isSBOMComparePath(path):
		return maxSBOMCompareBytes
	default:
		return s.limits.HTTP.MaxBodyBytes
	}
}

// bodyLimitMiddleware caps every request body. Handlers that decode JSON
// straight from r.Body then fail on a MaxBytesError instead of buffering
// whatever a client sends.
func (s *Server) bodyLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			limit := s.bodyLimitFor(routePath(r))
			if r.ContentLength > limit {
				api.JSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

// connectionDeadlineMiddleware adjusts the server-wide write deadline for
// download routes, which stream to slow clients. Nothing here runs after
// authentication, so nothing here may lift a deadline for an anonymous
// caller beyond a bounded download: the websocket clears its deadlines in
// its handler once the session is validated (ws.HTTPHandler), and an upload
// gets its read budget once admitted to a slot (uploadConcurrencyMiddleware).
// A websocket handshake carries no body; one that does is refused, so the
// handshake cannot be used to trickle a body under the relaxed deadlines.
func (s *Server) connectionDeadlineMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := http.NewResponseController(w)
		now := time.Now()
		path := routePath(r)
		switch {
		case path == websocketPath:
			if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
				api.JSONError(w, http.StatusBadRequest, "a websocket handshake carries no body")
				return
			}
		case strings.HasPrefix(path, binPrefix):
			_ = controller.SetWriteDeadline(now.Add(binDownloadWriteTimeout))
		case isDownloadPath(path):
			_ = controller.SetWriteDeadline(now.Add(downloadWriteTimeout))
		}
		next.ServeHTTP(w, r)
	})
}

// uploadReadBudget is how long an admitted upload of contentLength bytes may
// take to arrive: at uploadMinBodyRate, at least uploadMinReadBudget, at most
// http.upload_read_timeout.
func uploadReadBudget(contentLength int64, ceiling time.Duration) time.Duration {
	budget := uploadMinReadBudget
	if seconds := contentLength / uploadMinBodyRate; seconds > int64(budget/time.Second) {
		if seconds >= int64(ceiling/time.Second) {
			return ceiling
		}
		budget = time.Duration(seconds) * time.Second
	}
	if budget > ceiling {
		return ceiling
	}
	return budget
}

// requestTimeoutMiddleware bounds an ordinary API request's context, so a
// slow query or forge call is cancelled instead of holding a connection and a
// pool slot. Long-running routes are exempt (isLongRunningPath).
func (s *Server) requestTimeoutMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isLongRunningPath(routePath(r)) || s.limits.HTTP.RequestTimeout <= 0 {
			next.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), s.limits.HTTP.RequestTimeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// securityHeadersMiddleware sets the browser hardening headers on every
// response. The SPA bundle is self-hosted with no inline script or <style>
// tags; Vue and Chart.js set inline style attributes (style-src-attr), and
// avatars come from forge hosts, hence the style-attr and img allowances. API
// responses never render, so they get a sandboxing policy that also covers raw
// artifact downloads. Swagger UI loads its bootstrap script as a same-origin
// file via swaggerDocsHandler so script-src stays 'self' across the whole origin.
func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	spaPolicy := spaContentSecurityPolicy(s.cfg.BaseURL)
	hsts := strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.cfg.BaseURL)), "https://")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		header.Set("Cross-Origin-Opener-Policy", "same-origin")
		header.Set("Cross-Origin-Resource-Policy", "same-origin")
		if hsts {
			header.Set("Strict-Transport-Security", "max-age=31536000")
		}
		switch path := routePath(r); {
		case strings.HasPrefix(path, swaggerDocsPrefix):
			header.Set("Content-Security-Policy", swaggerContentSecurityPolicy)
		case strings.HasPrefix(path, apiPrefix) || path == "/metrics":
			header.Set("Content-Security-Policy", apiContentSecurityPolicy)
		default:
			header.Set("Content-Security-Policy", spaPolicy)
		}
		next.ServeHTTP(w, r)
	})
}

const (
	apiContentSecurityPolicy     = "default-src 'none'; frame-ancestors 'none'; sandbox"
	swaggerContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

func spaContentSecurityPolicy(baseURL string) string {
	connect := "'self'"
	upgrade := ""
	// Older Safari does not let 'self' cover ws(s): name the origin outright.
	if parsed, err := url.Parse(strings.TrimSpace(baseURL)); err == nil && parsed.Host != "" {
		switch parsed.Scheme {
		case "https":
			connect += " wss://" + parsed.Host
			upgrade = "; upgrade-insecure-requests"
		case "http":
			connect += " ws://" + parsed.Host
		}
	}
	return "default-src 'none'; script-src 'self'; " +
		"style-src 'self' 'unsafe-inline'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; " +
		"img-src 'self' data: blob: https:; font-src 'self' data:; manifest-src 'self'; " +
		"connect-src " + connect + "; worker-src 'self' blob:; " +
		"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'" + upgrade
}

// rateLimiters holds the token buckets of rate_limit.*. A nil field means
// that class is not limited.
type rateLimiters struct {
	api       *ipRateLimiter
	upload    *ipRateLimiter
	scan      *ipRateLimiter
	auth      *ipRateLimiter
	anonymous *ipRateLimiter
	// deviceCode and deviceLookup are fixed ADR-043 limits, on whenever rate
	// limiting is: 10 device-login codes per minute per client IP, and 10
	// user-code lookups per minute per signed-in user.
	deviceCode   *ipRateLimiter
	deviceLookup *ipRateLimiter
	// authFailure counts bearer tokens that authenticate nothing, per client
	// IP, with the rate_limit.auth bucket (authFailureGate).
	authFailure *ipRateLimiter
}

func newRateLimiters(ctx context.Context, cfg config.RateLimitConfig) rateLimiters {
	if !cfg.Enabled {
		return rateLimiters{}
	}
	build := func(bucket config.RateLimitBucket) *ipRateLimiter {
		return newIPRateLimiter(ctx, bucket.RPS, bucket.Burst)
	}
	return rateLimiters{
		api:          build(cfg.API),
		upload:       build(cfg.Upload),
		scan:         build(cfg.Scan),
		auth:         build(cfg.Auth),
		anonymous:    build(cfg.Anonymous),
		deviceCode:   newIPRateLimiter(ctx, 10.0/60, 10),
		deviceLookup: newIPRateLimiter(ctx, 10.0/60, 10),
		authFailure:  build(cfg.Auth),
	}
}

func requestClientIP(r *http.Request) string {
	if host := middleware.GetClientIP(r.Context()); host != "" {
		return host
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// principalRateKey keys a bucket by API key, else user, else client IP, so a
// CI fleet behind one NAT shares nothing with a person using the UI.
func principalRateKey(r *http.Request) string {
	if tokenAuth := auth.TokenAuthFromContext(r.Context()); tokenAuth != nil {
		return "key:" + tokenAuth.KeyID.String()
	}
	if user := UserFromContext(r.Context()); user != nil {
		return "user:" + user.ID.String()
	}
	return ipRateKey(r)
}

// ipRateKey keys a bucket by client IPv4 address or IPv6 /64.
func ipRateKey(r *http.Request) string {
	return "ip:" + rateLimitIPKey(requestClientIP(r))
}

// rateLimitMiddleware answers 429 with Retry-After once a key's bucket is
// empty. A nil limiter passes everything through.
func rateLimitMiddleware(limiter *ipRateLimiter, key func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if limiter == nil {
			return next
		}
		retryAfter := strconv.Itoa(retryAfterSeconds(limiter))
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !limiter.getLimiter(key(r)).Allow() {
				w.Header().Set("Retry-After", retryAfter)
				api.JSONError(w, http.StatusTooManyRequests, "rate limit exceeded, retry later")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// authFailureGate runs before SessionAuth on the authenticated API. Every
// bearer token is looked up by hash, and the principal-keyed limits only
// apply once a token resolves, so random tokens would reach the database
// unthrottled. A client IP whose bearer tokens failed more than the
// rate_limit.auth bucket allows is refused before the lookup; requests
// without an Authorization header (browsers) are never held back here.
func (s *Server) authFailureGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limiter := s.rateLimiters.authFailure
		if limiter != nil && r.Header.Get("Authorization") != "" && authFailuresExhausted(limiter, ipRateKey(r)) {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(limiter)))
			api.JSONError(w, http.StatusTooManyRequests, "too many failed authentication attempts, retry later")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authFailuresExhausted reports an address whose own failed-token bucket is
// empty. The global overflow bucket never refuses here: it is shared by
// every client the limiter has no room for, so refusing on it would let one
// flood lock valid tokens out from everywhere. Those requests still meet the
// per-principal limits once their token resolves.
func authFailuresExhausted(limiter *ipRateLimiter, key string) bool {
	bucket, global := limiter.limiterFor(key)
	return !global && bucket.Tokens() < 1
}

// authFailureCount runs right after SessionAuth and charges a bearer token
// that authenticated nothing to its client IP (authFailureGate).
func (s *Server) authFailureCount(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limiter := s.rateLimiters.authFailure; limiter != nil && r.Header.Get("Authorization") != "" && !s.hasPrincipal(r) {
			limiter.getLimiter(ipRateKey(r)).Allow()
		}
		next.ServeHTTP(w, r)
	})
}

func retryAfterSeconds(limiter *ipRateLimiter) int {
	if limiter.rate > 0 && float64(limiter.rate) < 1 {
		return int(math.Ceil(1 / float64(limiter.rate)))
	}
	return 1
}

// uploadConcurrencyMiddleware holds at most upload.max_concurrent uploads in
// flight per replica: each one buffers its decoded artifact several times
// over, so the cap is what keeps a burst of CI jobs from exhausting memory.
// An upload must announce its size (Content-Length, else 411). Before
// queueing, the caller must be a principal able to upload somewhere
// (uploadAdmission), and one principal or org holds at most
// upload.max_concurrent_per_{principal,org} uploads, never every slot
// (uploadKeyLimit), so a single tenant cannot take them all. A request
// waits up to upload.queue_wait for its slots, then gets 429. Only once
// admitted to a slot does the body get its read budget (uploadReadBudget,
// instead of http.read_timeout), and a body slower than
// upload.min_throughput_* is cut off (uploadThroughputGuard).
func (s *Server) uploadConcurrencyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength < 0 {
			api.JSONError(w, http.StatusLengthRequired, "uploads must send Content-Length")
			return
		}
		keys, ok := s.uploadAdmission(w, r)
		if !ok {
			return
		}
		timer := time.NewTimer(s.limits.Upload.QueueWait)
		defer timer.Stop()
		acquired, cancelled := s.uploadInFlight.acquire(r.Context(), timer.C, keys)
		if !acquired {
			if !cancelled {
				w.Header().Set("Retry-After", "30")
				api.JSONError(w, http.StatusTooManyRequests, "too many uploads in flight for this principal or organization, retry later")
			}
			return
		}
		defer s.uploadInFlight.release(keys)
		select {
		case s.uploadSlots <- struct{}{}:
			defer func() { <-s.uploadSlots }()
			controller := http.NewResponseController(w)
			budget := uploadReadBudget(r.ContentLength, s.limits.HTTP.UploadReadTimeout)
			now := time.Now()
			_ = controller.SetReadDeadline(now.Add(budget))
			_ = controller.SetWriteDeadline(now.Add(budget + s.limits.HTTP.WriteTimeout))
			guard := newUploadThroughputGuard(w, r.Body, s.limits.Upload.MinThroughputBytes, s.limits.Upload.MinThroughputWindow)
			// Once the body is in, processing is bounded by the write
			// deadline; an expiring read deadline would cancel the request
			// context through the server's background read.
			guard.onEOF = func() { _ = controller.SetReadDeadline(time.Now().Add(s.limits.HTTP.WriteTimeout)) }
			defer guard.stop()
			r.Body = guard
			next.ServeHTTP(w, r)
		case <-timer.C:
			w.Header().Set("Retry-After", "30")
			api.JSONError(w, http.StatusTooManyRequests, "upload capacity reached, retry later")
		case <-r.Context().Done():
		}
	})
}

// trustedProxyClientIP returns middleware that takes the client IP from
// header when the peer the ingress saw (chi's X-Forwarded-For result, else
// the TCP peer) is inside cidrs: behind a CDN that peer is a CDN edge, and
// every client would otherwise share its rate-limit bucket, audit IP and
// webhook allowlist verdict. Nil when not configured.
func trustedProxyClientIP(header string, cidrs []netip.Prefix) func(http.Handler) http.Handler {
	if header == "" || len(cidrs) == 0 {
		return nil
	}
	fromHeader := middleware.ClientIPFromHeader(header)
	return func(next http.Handler) http.Handler {
		viaHeader := fromHeader(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if peer := requestPeerAddr(r); peer.IsValid() && prefixesContain(cidrs, peer) {
				viaHeader.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func requestPeerAddr(r *http.Request) netip.Addr {
	if addr := middleware.GetClientIPAddr(r.Context()); addr.IsValid() {
		return addr.Unmap()
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func prefixesContain(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
