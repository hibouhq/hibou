// Package workload provides the ADR-056 remediation-only Kubernetes execution
// boundary. It intentionally uses the standard library instead of importing the
// client-go dependency graph for a small, fixed, versioned REST surface.
package workload

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hibouhq/hibou/internal/toolchain"
)

const (
	ClassRemediation = "remediation"
	UID              = 65532
	MaxBodyBytes     = 192 << 20
)

// Isolation modes select the operator-qualified execution boundary (ADR-056).
const (
	// IsolationUserNamespace requires hostUsers:false on a qualified sandbox RuntimeClass.
	IsolationUserNamespace = "userNamespace"
	// IsolationGVisor runs on a gVisor (runsc) RuntimeClass with hostUsers:true, because
	// runsc cannot yet join CRI pod user namespaces; the Sentry is its own user boundary.
	IsolationGVisor = "gvisor"
	// IsolationUnsandboxed keeps hostUsers:false but runs on the shared host kernel
	// without a sandbox runtime. Requires explicit operator risk acceptance.
	IsolationUnsandboxed = "unsandboxed"
	// AcceptUnsandboxedRisk is the exact acknowledgement required for IsolationUnsandboxed.
	AcceptUnsandboxedRisk = "jobs-share-host-kernel"
	// UnsandboxedRiskWarning is surfaced wherever unsandboxed execution is enabled.
	UnsandboxedRiskWarning = "remediation jobs run untrusted repository code on the shared host kernel without a sandbox runtime; a kernel or container-runtime escape compromises the node, the cluster and every secret it can reach. Only use with trusted repositories."
)

var (
	dnsName     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	secretName  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	digestImage = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[a-f0-9]{64}$`)
	qtyPattern  = regexp.MustCompile(`^[1-9][0-9]*(m|Ki|Mi|Gi)?$`)
)

// Resources holds Kubernetes compute and ephemeral-storage requests and limits.
type Resources struct {
	CPURequest, CPULimit, MemoryRequest, MemoryLimit, StorageRequest, StorageLimit string
}

// DefaultResources returns the default bounded compute and scratch limits for workload pods.
func DefaultResources() Resources {
	return Resources{"250m", "2", "256Mi", "2Gi", "1Gi", "2Gi"}
}

// Config configures the out-of-band Kubernetes remediation Job runner and broker.
type Config struct {
	Namespace, ControllerNamespace, RuntimeClass, ServiceAccount string
	// Images is derived from the approved toolchain catalog, never repository input.
	Images              []string
	BrokerURL, CABundle string
	ImagePullSecrets    []string
	RuntimeValidated    bool
	// Isolation is one of the Isolation* modes; empty means IsolationUserNamespace.
	Isolation, AcceptRisk         string
	Deadline, PollInterval        time.Duration
	MaxInputBytes, MaxOutputBytes int64
	MaxConcurrent                 int
	Resources                     Resources
}

func (c Config) normalized() (Config, error) {
	if c.Isolation == "" {
		c.Isolation = IsolationUserNamespace
	}
	switch c.Isolation {
	case IsolationUserNamespace, IsolationGVisor:
	case IsolationUnsandboxed:
		if c.AcceptRisk != AcceptUnsandboxedRisk {
			return c, errors.New("unsandboxed workload isolation requires accepting risk " + AcceptUnsandboxedRisk)
		}
	default:
		return c, errors.New("workload isolation must be userNamespace, gvisor or unsandboxed")
	}
	names := []string{c.Namespace, c.ControllerNamespace, c.ServiceAccount}
	if c.RuntimeClass != "" || c.Isolation != IsolationUnsandboxed {
		names = append(names, c.RuntimeClass)
	}
	for _, s := range names {
		if len(s) > 63 || !dnsName.MatchString(s) {
			return c, errors.New("workload requires valid namespace, runtime class and service account names")
		}
	}
	if c.Namespace == c.ControllerNamespace {
		return c, errors.New("execution namespace must differ from controller/API namespace")
	}
	if len(c.ImagePullSecrets) > 8 {
		return c, errors.New("at most eight approved image pull secrets are supported")
	}
	seen := make(map[string]bool, len(c.ImagePullSecrets))
	for _, name := range c.ImagePullSecrets {
		if len(name) > 253 || !secretName.MatchString(name) || seen[name] {
			return c, errors.New("invalid or duplicate execution-namespace image pull secret name")
		}
		seen[name] = true
	}
	c.ImagePullSecrets = slices.Clone(c.ImagePullSecrets)

	if len(c.Images) == 0 || len(c.Images) > 32 {
		return c, errors.New("workload requires one to 32 approved digest images")
	}
	images := make(map[string]bool, len(c.Images))
	for _, image := range c.Images {
		if len(image) > 2048 || !digestImage.MatchString(image) || images[image] {
			return c, errors.New("workload images must be unique and pinned by sha256 digest")
		}
		images[image] = true
	}
	c.Images = slices.Clone(c.Images)
	slices.Sort(c.Images)

	if !c.RuntimeValidated {
		return c, errors.New("operator must validate sandbox runtime and user namespace support")
	}
	u, err := secureURL(c.BrokerURL)
	if err != nil || u.Path != "" {
		return c, errors.New("broker URL must be an HTTPS origin without path")
	}
	if _, err := tlsClient(c.CABundle); err != nil {
		return c, err
	}
	if c.Deadline == 0 {
		c.Deadline = 10 * time.Minute
	}
	if c.PollInterval == 0 {
		c.PollInterval = 2 * time.Second
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = MaxBodyBytes
	}
	if c.MaxOutputBytes == 0 {
		c.MaxOutputBytes = MaxBodyBytes
	}
	if c.Deadline < time.Second || c.Deadline > 30*time.Minute || c.PollInterval < 100*time.Millisecond || c.PollInterval > 30*time.Second {
		return c, errors.New("invalid workload deadline or polling interval")
	}
	if c.MaxInputBytes < 1 || c.MaxInputBytes > MaxBodyBytes || c.MaxOutputBytes < 1 || c.MaxOutputBytes > MaxBodyBytes {
		return c, errors.New("invalid workload transport bounds")
	}
	if c.MaxConcurrent == 0 {
		c.MaxConcurrent = 1
	}
	if c.MaxConcurrent < 1 || c.MaxConcurrent > 16 {
		return c, errors.New("workload max concurrency must be between 1 and 16")
	}
	if c.Resources == (Resources{}) {
		c.Resources = DefaultResources()
	}
	for _, v := range []string{c.Resources.CPURequest, c.Resources.CPULimit, c.Resources.MemoryRequest, c.Resources.MemoryLimit, c.Resources.StorageRequest, c.Resources.StorageLimit} {
		if !qtyPattern.MatchString(v) {
			return c, errors.New("invalid workload resource quantity")
		}
	}
	return c, nil
}

// ConfigFromEnv loads workload runner settings and derives allowed worker images
// directly from HIBOU_REMEDIATION_PROFILES.
func ConfigFromEnv() (Config, error) {
	c := Config{
		Namespace:           os.Getenv("HIBOU_WORKLOAD_NAMESPACE"),
		ControllerNamespace: os.Getenv("HIBOU_WORKLOAD_CONTROLLER_NAMESPACE"),
		RuntimeClass:        os.Getenv("HIBOU_WORKLOAD_RUNTIME_CLASS"),
		ServiceAccount:      os.Getenv("HIBOU_WORKLOAD_SERVICE_ACCOUNT"),
		BrokerURL:           os.Getenv("HIBOU_WORKLOAD_BROKER_URL"),
		CABundle:            os.Getenv("HIBOU_WORKLOAD_CA"),
		RuntimeValidated:    os.Getenv("HIBOU_WORKLOAD_RUNTIME_VALIDATED") == "true",
		Isolation:           os.Getenv("HIBOU_WORKLOAD_ISOLATION"),
		AcceptRisk:          os.Getenv("HIBOU_WORKLOAD_ISOLATION_ACCEPT_RISK"),
		Resources:           DefaultResources(),
	}
	if os.Getenv("HIBOU_WORKLOAD_IMAGE") != "" {
		return c, errors.New("HIBOU_WORKLOAD_IMAGE is retired; configure HIBOU_REMEDIATION_PROFILES")
	}
	profiles, err := toolchain.ParseCatalog([]byte(os.Getenv("HIBOU_REMEDIATION_PROFILES")))
	if err != nil {
		return c, err
	}
	seenImages := make(map[string]bool, len(profiles))
	for _, profile := range profiles {
		if !seenImages[profile.Image] {
			seenImages[profile.Image] = true
			c.Images = append(c.Images, profile.Image)
		}
	}
	if names := os.Getenv("HIBOU_WORKLOAD_IMAGE_PULL_SECRETS"); names != "" {
		for _, entry := range strings.Split(names, ",") {
			if trimmed := strings.TrimSpace(entry); trimmed != "" {
				c.ImagePullSecrets = append(c.ImagePullSecrets, trimmed)
			}
		}
	}
	for _, p := range []struct {
		key string
		dst *string
	}{
		{"CPU_REQUEST", &c.Resources.CPURequest}, {"CPU_LIMIT", &c.Resources.CPULimit},
		{"MEMORY_REQUEST", &c.Resources.MemoryRequest}, {"MEMORY_LIMIT", &c.Resources.MemoryLimit},
		{"STORAGE_REQUEST", &c.Resources.StorageRequest}, {"STORAGE_LIMIT", &c.Resources.StorageLimit},
	} {
		if v := os.Getenv("HIBOU_WORKLOAD_" + p.key); v != "" {
			*p.dst = v
		}
	}
	if v := os.Getenv("HIBOU_WORKLOAD_DEADLINE_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1800 {
			return c, errors.New("invalid workload deadline")
		}
		c.Deadline = time.Duration(n) * time.Second
	}
	if v := os.Getenv("HIBOU_WORKLOAD_MAX_CONCURRENT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 16 {
			return c, errors.New("workload max concurrency must be between 1 and 16")
		}
		c.MaxConcurrent = n
	}
	return c.normalized()
}

// HostUsers reports the hostUsers value required for the configured isolation mode.
func (c Config) HostUsers() bool { return c.Isolation == IsolationGVisor }

func (c Config) approvedImage(image string) bool {
	return slices.Contains(c.Images, image)
}

func (c Config) approvedPodImage(p PodSpec) bool {
	return len(p.Containers) == 1 && c.approvedImage(p.Containers[0].Image)
}

func secureURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return nil, errors.New("HTTPS URL without credentials, query or fragment required")
	}
	return u, nil
}

func tlsClient(ca string) (*http.Client, error) {
	return tlsClientWithMinVersion(ca, tls.VersionTLS12)
}

func brokerTLSClient(ca string) (*http.Client, error) {
	return tlsClientWithMinVersion(ca, tls.VersionTLS13)
}

func tlsClientWithMinVersion(ca string, minVersion uint16) (*http.Client, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca)) {
		return nil, errors.New("valid public CA PEM required")
	}
	return &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			// CurvePreferences stays unset so Go 1.26+ negotiates X25519MLKEM768 automatically on TLS 1.3.
			TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: minVersion},
			MaxIdleConnsPerHost:    8,
			ResponseHeaderTimeout:  60 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects forbidden") },
	}, nil
}

func invalidStatus(code int) error { return fmt.Errorf("workload endpoint returned HTTP %d", code) }

func boundedString(s string, maxLen int) bool {
	return s != "" && len(s) <= maxLen && !strings.ContainsAny(s, "\x00\r\n")
}
