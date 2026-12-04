package workload

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// LocalDevRunner executes `hibou workload-execute` directly as a constrained
// local subprocess against the authenticated TLS Broker for development setups
// that do not have a Kubernetes cluster running. Never enable outside development.
type LocalDevRunner struct {
	broker     *Broker
	brokerURL  string
	caPEM      string
	binaryPath string
	deadline   time.Duration
	mu         sync.Mutex
	active     map[string]bool
}

// NewLocalDevRunner constructs a dev-only subprocess runner wired to b.
func NewLocalDevRunner(b *Broker, brokerURL, caPEM, binaryPath string, deadline time.Duration) (*LocalDevRunner, error) {
	if b == nil {
		return nil, errors.New("local dev runner requires a workload broker")
	}
	if _, err := secureURL(brokerURL); err != nil {
		return nil, fmt.Errorf("invalid local broker URL: %w", err)
	}
	if strings.TrimSpace(caPEM) == "" {
		return nil, errors.New("local dev runner requires broker CA PEM")
	}
	if !filepath.IsAbs(binaryPath) {
		return nil, errors.New("local dev runner requires an absolute executable path")
	}
	if deadline <= 0 {
		deadline = 10 * time.Minute
	}
	return &LocalDevRunner{
		broker:     b,
		brokerURL:  strings.TrimRight(brokerURL, "/"),
		caPEM:      caPEM,
		binaryPath: binaryPath,
		deadline:   deadline,
		active:     make(map[string]bool),
	}, nil
}

// Ready verifies that the workload binary is executable.
func (r *LocalDevRunner) Ready(context.Context) error {
	info, err := os.Stat(r.binaryPath)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("local workload executable must be a regular file")
	}
	return nil
}

// Cleanup is a no-op for ephemeral local subprocesses because each Run owns its scratch dir.
func (r *LocalDevRunner) Cleanup(context.Context) error { return nil }

type boundedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() < b.max {
		avail := b.max - b.buf.Len()
		if len(p) > avail {
			_, _ = b.buf.Write(p[:avail])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string { return b.buf.String() }

// Run executes one workload attempt in a clean temporary scratch directory via
// the TLS broker and returns the verified serialized ManagedResult.
func (r *LocalDevRunner) Run(ctx context.Context, req Request) (result Result, err error) {
	if req.Class != ClassRemediation || !boundedString(req.ID, 256) || !boundedString(req.Fence, 256) || req.OnIdentity == nil {
		return result, errors.New("remediation class, bounded ID/fence and durable identity callback required")
	}
	if int64(len(req.Input)) > MaxBodyBytes {
		return result, errors.New("workload input exceeds limit")
	}

	r.mu.Lock()
	if r.active[req.ID] {
		r.mu.Unlock()
		return result, errors.New("workload intent already active")
	}
	r.active[req.ID] = true
	r.mu.Unlock()
	defer func() { r.mu.Lock(); delete(r.active, req.ID); r.mu.Unlock() }()

	attemptCtx, cancel := context.WithTimeout(ctx, r.deadline)
	defer cancel()

	attemptID := randomID()
	jobUID := "local-job-" + attemptID[:12]
	podUID := "local-pod-" + attemptID[:12]
	a := &attempt{
		token:     randomToken(),
		fence:     req.Fence,
		jobUID:    jobUID,
		podUID:    podUID,
		input:     append([]byte(nil), req.Input...),
		handler:   req.Handler,
		maxInput:  MaxBodyBytes,
		maxOutput: MaxBodyBytes,
		sem:       make(chan struct{}, defaultAttemptConcurrency),
	}
	a.ctx, a.cancel = attemptCtx, cancel
	a.validate = func(_ context.Context, gotPodUID string, _ bool) error {
		if attemptCtx.Err() != nil || subtle.ConstantTimeCompare([]byte(gotPodUID), []byte(podUID)) != 1 {
			return errors.New("unauthorized local workload identity")
		}
		return nil
	}

	r.broker.add(attemptID, a)
	defer r.broker.revoke(attemptID)

	if err := req.OnIdentity(ctx, Identity{Attempt: attemptID, JobUID: jobUID, PodUID: podUID}); err != nil {
		return result, err
	}

	scratch, err := os.MkdirTemp("", "hibou-local-workload-")
	if err != nil {
		return result, err
	}
	defer func() { _ = os.RemoveAll(scratch) }()

	// #nosec G204 -- r.binaryPath is the validated controller binary for development local execution.
	cmd := exec.CommandContext(attemptCtx, r.binaryPath, "workload-execute")
	superviseLocalProcess(cmd)
	cmd.Dir = scratch
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HIBOU_WORKLOAD_URL=" + r.brokerURL + "/v1/workloads/" + attemptID,
		"HIBOU_WORKLOAD_TOKEN=" + a.token,
		"HIBOU_WORKLOAD_CA=" + r.caPEM,
		"HIBOU_WORKLOAD_POD_UID=" + podUID,
		"HIBOU_WORKLOAD_SCRATCH=" + scratch,
	}
	stderr := &boundedBuffer{max: 32 << 10}
	cmd.Stderr = stderr
	if runErr := cmd.Run(); runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return result, fmt.Errorf("local workload execution failed: %w", runErr)
		}
		return result, fmt.Errorf("local workload execution failed: %w (%s)", runErr, msg)
	}

	a.mu.Lock()
	submitted := a.submitted
	output := append([]byte(nil), a.output...)
	a.mu.Unlock()
	if !submitted || len(output) == 0 {
		return result, errors.New("local workload completed without submitting output")
	}

	return Result{
		Output:  output,
		Attempt: attemptID,
		JobUID:  jobUID,
		PodUID:  podUID,
	}, nil
}
