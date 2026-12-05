package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hibouhq/hibou/internal/remediation"
	"github.com/hibouhq/hibou/internal/remediation/scalibrplan"
	"github.com/hibouhq/hibou/internal/workload"
)

const workloadScratchDir = "/scratch"

var workloadExecuteCmd = &cobra.Command{
	Use: "workload-execute", Short: "Execute one fixed isolated remediation workload", Hidden: true,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		if os.Geteuid() == 0 {
			return errors.New("workload execution requires a non-root identity")
		}
		scratchDir := workloadScratchDir
		if override := strings.TrimSpace(os.Getenv("HIBOU_WORKLOAD_SCRATCH")); override != "" {
			if !filepath.IsAbs(override) || filepath.Clean(override) == "/" {
				return errors.New("HIBOU_WORKLOAD_SCRATCH must be an isolated absolute path")
			}
			scratchDir = filepath.Clean(override)
		}
		if err := os.Setenv("TMPDIR", scratchDir); err != nil {
			return err
		}
		if err := os.Setenv("HOME", scratchDir); err != nil {
			return err
		}
		transport, err := workload.NewWorkerTransport(
			os.Getenv("HIBOU_WORKLOAD_URL"), os.Getenv("HIBOU_WORKLOAD_TOKEN"),
			os.Getenv("HIBOU_WORKLOAD_CA"), os.Getenv("HIBOU_WORKLOAD_POD_UID"),
		)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		data, err := transport.Input(ctx)
		if err != nil {
			return err
		}
		var request remediation.ManagedWorkload
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			return err
		}
		if decoder.Decode(&struct{}{}) != io.EOF || request.Input.BaseSHA != request.Snapshot.SourceSHA ||
			(request.Input.Operation != "generate" && request.Input.Operation != "verify") {
			return errors.New("invalid immutable workload input or operation")
		}
		sourceSHA := request.Input.BaseSHA
		repository, syntheticSHA, cleanup, err := remediation.MaterializeManagedSnapshot(ctx, request.Snapshot, scratchDir)
		if err != nil {
			return err
		}
		defer cleanup()
		request.Input.BaseSHA = syntheticSHA
		if candidate := request.Input.Candidate; candidate != nil {
			if candidate.Artifact == nil || candidate.Artifact.BaseSHA != sourceSHA {
				return errors.New("verification candidate differs from immutable workload source")
			}
			candidate.Artifact.BaseSHA = syntheticSHA
		}
		match := func(ctx context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
			body, err := json.Marshal(struct {
				Purls []string `json:"purls"`
			}{Purls: purls})
			if err != nil {
				return nil, err
			}
			response, err := transport.Do(ctx, http.MethodPost, "/match", body)
			if err != nil {
				return nil, err
			}
			var matches []remediation.AdvisoryMatch
			if err := json.Unmarshal(response, &matches); err != nil {
				return nil, err
			}
			return matches, nil
		}
		registry := &http.Client{
			Transport: &workloadRegistryTransport{worker: transport},
			Timeout:   45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("workload registry redirects are forbidden")
			},
		}
		result, err := remediation.ExecuteManagedMulti(
			ctx, request.Input, repository, scratchDir, match, registry,
			scalibrplan.PlanNPMManifest, scalibrplan.PlanMavenManifest, scalibrplan.PlanPythonManifest,
		)
		if err != nil {
			if isTransientWorkloadError(ctx, err) {
				return err
			}
			output, marshalErr := json.Marshal(remediation.ManagedResult{Error: sanitizeWorkloadError(err, scratchDir)})
			if marshalErr != nil {
				return err
			}
			return transport.Output(ctx, output)
		}
		if result.Artifact != nil {
			result.Artifact.BaseSHA = sourceSHA
		}
		output, err := json.Marshal(result)
		if err != nil {
			return err
		}
		return transport.Output(ctx, output)
	},
}

type workloadRegistryTransport struct{ worker *workload.WorkerTransport }

func (t *workloadRegistryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.User != nil ||
		(req.Method != http.MethodGet && req.Method != http.MethodHead) {
		return nil, errors.New("only approved read-only registry identities may cross the workload broker")
	}
	var routePrefix string
	var defaultAccept string
	switch {
	case req.URL.Host == "registry.npmjs.org":
		routePrefix = "/registry" + req.URL.EscapedPath()
		defaultAccept = "application/vnd.npm.install-v1+json"
	case req.URL.Host == "repo.maven.apache.org" && strings.HasPrefix(req.URL.EscapedPath(), "/maven2/"):
		routePrefix = "/maven/" + strings.TrimPrefix(req.URL.EscapedPath(), "/maven2/")
	case req.URL.Host == "pypi.org" && strings.HasPrefix(req.URL.EscapedPath(), "/simple/"):
		routePrefix = "/pypi/" + strings.TrimPrefix(req.URL.EscapedPath(), "/simple/")
	case req.URL.Host == "files.pythonhosted.org":
		routePrefix = "/pypi-files" + req.URL.EscapedPath()
	default:
		return nil, errors.New("only approved read-only registry identities may cross the workload broker")
	}
	target := t.worker.ProxyURL() + routePrefix
	if req.URL.RawQuery != "" {
		target += "?" + req.URL.RawQuery
	}
	// #nosec G704 -- fixed authenticated HTTPS attempt origin from WorkerTransport; only validated registry path/query vary, and RoundTrip independently rejects other destinations.
	clone, err := http.NewRequestWithContext(req.Context(), req.Method, target, nil)
	if err != nil {
		return nil, err
	}
	if accept := req.Header.Get("Accept"); accept != "" {
		clone.Header.Set("Accept", accept)
	} else if defaultAccept != "" {
		clone.Header.Set("Accept", defaultAccept)
	}
	return t.worker.RoundTrip(clone)
}

func isTransientWorkloadError(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, remediation.ErrAdvisoryEvidence) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	msg := err.Error()
	for _, code := range []string{"HTTP 429", "HTTP 502", "HTTP 503", "HTTP 504", "status 429", "status 502", "status 503", "status 504"} {
		if strings.Contains(msg, code) {
			return true
		}
	}
	return false
}

func sanitizeWorkloadError(err error, scratchDir string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if scratchDir != "" {
		msg = strings.ReplaceAll(msg, scratchDir, "<workspace>")
	}
	if brokerURL := strings.TrimSpace(os.Getenv("HIBOU_WORKLOAD_URL")); brokerURL != "" {
		msg = strings.ReplaceAll(msg, brokerURL, "<broker>")
	}
	msg = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(msg)
	msg = strings.Join(strings.Fields(msg), " ")
	const maxLen = 400
	runes := []rune(msg)
	if len(runes) > maxLen {
		msg = string(runes[:maxLen-3]) + "..."
	}
	return msg
}
