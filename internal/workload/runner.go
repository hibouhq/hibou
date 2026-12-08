package workload

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	podCacheTTL     = 5 * time.Second
	maxCleanupPages = 10
)

// Identity binds an execution attempt to the created Kubernetes Job and live Pod UID.
type Identity struct{ Attempt, JobUID, PodUID string }

// Request specifies an isolated Kubernetes remediation execution attempt.
type Request struct {
	ID, Fence, Class string
	Image            string
	Input            []byte
	Handler          http.Handler
	OnIdentity       func(context.Context, Identity) error
}

// Result contains the serialized output and verified Kubernetes resource identities.
type Result struct {
	Output                  []byte
	Attempt, JobUID, PodUID string
}

// Runner creates, authenticates, monitors, and cleans up single-attempt Kubernetes Jobs.
type Runner struct {
	config Config
	client *Client
	broker *Broker
	mu     sync.Mutex
	active map[string]bool
}

// NewRunner creates a Runner for a normalized workload Config, Kubernetes Client, and Broker.
func NewRunner(config Config, c *Client, b *Broker) (*Runner, error) {
	cfg, err := config.normalized()
	if err != nil {
		return nil, err
	}
	if c == nil || b == nil {
		return nil, errors.New("workload requires Kubernetes client and broker")
	}
	return &Runner{config: cfg, client: c, broker: b, active: make(map[string]bool)}, nil
}

// MaxConcurrent returns the bounded concurrent Jobs permitted per controller.
func (r *Runner) MaxConcurrent() int { return r.config.MaxConcurrent }

// Ready checks minimum Kubernetes version requirements and dry-runs admission for each approved image.
func (r *Runner) Ready(ctx context.Context) error {
	if err := r.client.version(ctx); err != nil {
		return err
	}
	if r.config.Isolation == IsolationGVisor {
		handler, err := r.client.runtimeClassHandler(ctx, r.config.RuntimeClass)
		if err != nil {
			return err
		}
		if handler != "runsc" && !strings.HasPrefix(handler, "runsc-") {
			return errors.New("gvisor isolation requires a RuntimeClass with a runsc handler")
		}
	}
	for _, image := range r.config.Images {
		var response Job
		if err := r.client.request(ctx, http.MethodPost, r.client.jobs(r.config.Namespace)+"?dryRun=All&fieldValidation=Strict", r.config.job(randomID(), randomToken(), "preflight", image), &response); err != nil {
			return err
		}
		p := response.Spec.Template.Spec
		if !p.hostUsersPresent || p.HostUsers != r.config.HostUsers() || !r.config.approvedPodImage(p) || p.Containers[0].Image != image ||
			p.RuntimeClassName != r.config.RuntimeClass || p.ServiceAccountName != r.config.ServiceAccount ||
			p.ActiveDeadlineSeconds != int64(r.config.Deadline.Seconds()) || !r.config.approvedPullSecrets(p) {
			return errors.New("admission did not preserve required image/user namespace/runtime/identity fields")
		}
	}
	return nil
}

func randomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func randomToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// Run executes one remediation workload Job and enforces live Pod identity and fencing.
func (r *Runner) Run(ctx context.Context, req Request) (result Result, err error) {
	if !r.config.approvedImage(req.Image) {
		return result, errors.New("workload request must select an approved digest image")
	}
	if req.Class != ClassRemediation || !boundedString(req.ID, 256) || !boundedString(req.Fence, 256) || req.OnIdentity == nil {
		return result, errors.New("remediation class, bounded ID/fence and durable identity callback required")
	}
	if int64(len(req.Input)) > r.config.MaxInputBytes {
		return result, errors.New("workload input exceeds limit")
	}

	r.mu.Lock()
	if r.active[req.ID] {
		r.mu.Unlock()
		return result, errors.New("workload intent already active")
	}
	if len(r.active) >= r.config.MaxConcurrent {
		r.mu.Unlock()
		return result, errors.New("controller attempt capacity reached")
	}
	r.active[req.ID] = true
	r.mu.Unlock()
	defer func() { r.mu.Lock(); delete(r.active, req.ID); r.mu.Unlock() }()

	ctx, cancel := context.WithTimeout(ctx, r.config.Deadline)
	defer cancel()
	result.Attempt = randomID()
	a := &attempt{
		token: randomToken(), fence: req.Fence,
		input: append([]byte(nil), req.Input...), handler: req.Handler,
		maxInput: r.config.MaxInputBytes, maxOutput: r.config.MaxOutputBytes,
		sem: make(chan struct{}, defaultAttemptConcurrency),
	}
	a.ctx, a.cancel = context.WithCancel(ctx)
	job := r.config.job(result.Attempt, a.token, req.Fence, req.Image)

	var created Job
	err = r.client.request(ctx, http.MethodPost, r.client.jobs(r.config.Namespace)+"?fieldValidation=Strict", job, &created)
	if err == nil && (created.Metadata.UID == "" || created.Metadata.Name != job.Metadata.Name) {
		err = errors.New("invalid Job identity returned by Kubernetes")
	}
	if err == nil && (!r.config.approvedPodImage(created.Spec.Template.Spec) || created.Spec.Template.Spec.Containers[0].Image != req.Image) {
		err = errors.New("admission changed selected workload image")
	}
	if err != nil {
		reconcile, stop := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer stop()
		var orphan Job
		if getErr := r.client.request(reconcile, http.MethodGet, r.client.jobs(r.config.Namespace)+"/"+job.Metadata.Name, nil, &orphan); getErr == nil && orphan.Metadata.UID != "" && r.owned(orphan, orphan.Metadata.UID, result.Attempt, req.Fence) {
			result.JobUID = orphan.Metadata.UID
			err = errors.Join(err, r.client.delete(reconcile, r.config.Namespace, job.Metadata.Name, orphan.Metadata.UID))
		}
		return result, err
	}

	result.JobUID = created.Metadata.UID
	a.jobUID = result.JobUID
	defer func() {
		a.mu.Lock()
		result.PodUID = a.podUID
		a.mu.Unlock()
		r.broker.revoke(result.Attempt)
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if delErr := r.client.delete(cleanup, r.config.Namespace, job.Metadata.Name, result.JobUID); delErr != nil && err != nil {
			err = errors.Join(err, delErr)
		}
	}()

	if err = req.OnIdentity(ctx, Identity{Attempt: result.Attempt, JobUID: result.JobUID}); err != nil {
		return result, err
	}

	var identityMu sync.Mutex
	var lastValidatedUID string
	var lastValidatedAt time.Time
	a.validate = func(callCtx context.Context, podUID string, fresh bool) error {
		identityMu.Lock()
		defer identityMu.Unlock()
		if !boundedString(podUID, 128) || ctx.Err() != nil {
			return errors.New("expired workload")
		}
		if !fresh && lastValidatedUID == podUID && time.Since(lastValidatedAt) < podCacheTTL {
			return nil
		}
		pod, err := r.livePod(callCtx, job.Metadata.Name, result.JobUID, podUID, result.Attempt, req.Fence)
		if err != nil {
			lastValidatedUID = ""
			return err
		}
		if pod.Spec.Containers[0].Image != req.Image {
			return errors.New("live Pod changed selected workload image")
		}
		if a.podUID != "" && a.podUID != pod.Metadata.UID {
			return errors.New("workload Pod replaced")
		}
		if err := req.OnIdentity(callCtx, Identity{result.Attempt, result.JobUID, pod.Metadata.UID}); err != nil {
			a.cancel()
			return err
		}
		if a.podUID == "" {
			a.mu.Lock()
			a.podUID = pod.Metadata.UID
			a.mu.Unlock()
		}
		lastValidatedUID = pod.Metadata.UID
		lastValidatedAt = time.Now()
		return nil
	}

	r.broker.add(result.Attempt, a)
	ticker := time.NewTicker(r.config.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return result, errors.Join(errors.New("workload deadline exceeded, including Pending/runtime/user-namespace failures; no fallback"), ctx.Err())
			}
			return result, ctx.Err()
		case <-a.ctx.Done():
			return result, errors.New("workload capability revoked")
		case <-ticker.C:
		}
		var current Job
		if err = r.client.request(ctx, http.MethodGet, r.client.jobs(r.config.Namespace)+"/"+job.Metadata.Name, nil, &current); err != nil {
			return result, err
		}
		if !r.owned(current, result.JobUID, result.Attempt, req.Fence) || current.Spec.Template.Spec.Containers[0].Image != req.Image {
			return result, errors.New("Job identity or fence changed")
		}
		if current.Status.Failed > 0 {
			return result, errors.New("workload Job failed")
		}
		for _, condition := range current.Status.Conditions {
			if condition.Type == "Failed" && condition.Status == "True" {
				return result, errors.New("workload deadline or execution failure")
			}
		}
		if current.Status.Succeeded > 0 {
			a.mu.Lock()
			podUID := a.podUID
			submitted := a.submitted
			data := append([]byte(nil), a.output...)
			a.mu.Unlock()
			if !submitted || podUID == "" {
				return result, errors.New("successful Job did not submit authenticated output")
			}
			if err = a.validate(ctx, podUID, true); err != nil {
				return result, err
			}
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			result.PodUID = podUID
			result.Output = data
			return result, nil
		}
	}
}

func (r *Runner) owned(j Job, uid, attempt, fence string) bool {
	return j.Metadata.UID == uid && j.Metadata.DeletionTimestamp == nil &&
		j.Metadata.Labels[ownerLabel] == r.config.owner() && j.Metadata.Labels[attemptLabel] == attempt &&
		j.Metadata.Labels[fenceLabel] == hash(fence) && j.Metadata.Labels[classLabel] == ClassRemediation &&
		j.Spec.Template.Spec.ServiceAccountName == r.config.ServiceAccount &&
		r.config.approvedPodImage(j.Spec.Template.Spec) &&
		j.Spec.Template.Spec.RuntimeClassName == r.config.RuntimeClass
}

func (r *Runner) livePod(ctx context.Context, name, jobUID, podUID, attempt, fence string) (Pod, error) {
	var j Job
	if err := r.client.request(ctx, http.MethodGet, r.client.jobs(r.config.Namespace)+"/"+name, nil, &j); err != nil {
		return Pod{}, err
	}
	if !r.owned(j, jobUID, attempt, fence) {
		return Pod{}, errors.New("Job no longer owns attempt")
	}
	if j.Status.Failed > 0 {
		return Pod{}, errors.New("Job has failed")
	}
	for _, condition := range j.Status.Conditions {
		if condition.Type == "Failed" && condition.Status == "True" {
			return Pod{}, errors.New("Job has failed")
		}
	}
	var list struct {
		Items    []Pod `json:"items"`
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
	}
	query := "?limit=3&labelSelector=" + url.QueryEscape("batch.kubernetes.io/job-name="+name)
	if err := r.client.request(ctx, http.MethodGet, r.client.pods(r.config.Namespace)+query, nil, &list); err != nil {
		return Pod{}, err
	}
	if len(list.Items) != 1 || list.Metadata.Continue != "" {
		return Pod{}, errors.New("expected exactly one workload Pod")
	}
	p := list.Items[0]
	if p.Metadata.UID != podUID || p.Metadata.Name == "" {
		return Pod{}, errors.New("Pod UID mismatch")
	}
	if err := r.client.request(ctx, http.MethodGet, r.client.pods(r.config.Namespace)+"/"+url.PathEscape(p.Metadata.Name), nil, &p); err != nil {
		return Pod{}, err
	}
	if p.Metadata.UID != podUID || p.Metadata.DeletionTimestamp != nil || p.Spec.ServiceAccountName != r.config.ServiceAccount ||
		p.Spec.RuntimeClassName != r.config.RuntimeClass || !p.Spec.hostUsersPresent || p.Spec.HostUsers != r.config.HostUsers() ||
		!r.config.approvedPodImage(p.Spec) || p.Spec.Containers[0].Image != j.Spec.Template.Spec.Containers[0].Image ||
		p.Spec.ActiveDeadlineSeconds != int64(r.config.Deadline.Seconds()) || !r.config.approvedPullSecrets(p.Spec) {
		return Pod{}, errors.New("invalid live Pod identity")
	}
	if p.Status.Phase != "Running" && p.Status.Phase != "Succeeded" && p.Status.Phase != "Pending" {
		return Pod{}, errors.New("Pod is not active")
	}
	if len(p.Metadata.OwnerReferences) != 1 {
		return Pod{}, errors.New("invalid Pod owner")
	}
	o := p.Metadata.OwnerReferences[0]
	if o.APIVersion != "batch/v1" || o.Kind != "Job" || o.UID != jobUID || o.Name != name || !o.Controller {
		return Pod{}, errors.New("Pod is not owned by Job")
	}
	return p, nil
}

// Cleanup reconciles this release's expired owned Jobs across bounded pages.
func (r *Runner) Cleanup(ctx context.Context) error {
	continueToken := ""
	var errs []error
	for page := 0; page < maxCleanupPages; page++ {
		var list struct {
			Items    []Job `json:"items"`
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
		}
		path := r.client.jobs(r.config.Namespace) + "?limit=100&labelSelector=" + url.QueryEscape(ownerLabel+"="+r.config.owner())
		if continueToken != "" {
			path += "&continue=" + url.QueryEscape(continueToken)
		}
		if err := r.client.request(ctx, http.MethodGet, path, nil, &list); err != nil {
			errs = append(errs, err)
			break
		}
		for _, j := range list.Items {
			if j.Metadata.Labels[ownerLabel] != r.config.owner() || j.Metadata.Labels[classLabel] != ClassRemediation ||
				!r.config.approvedPodImage(j.Spec.Template.Spec) ||
				j.Spec.Template.Spec.ServiceAccountName != r.config.ServiceAccount || j.Spec.Template.Spec.RuntimeClassName != r.config.RuntimeClass ||
				j.Metadata.Name != "hibou-"+j.Metadata.Labels[attemptLabel] || j.Metadata.UID == "" {
				errs = append(errs, errors.New("unrecognized owned orphan; operator reconciliation required"))
				continue
			}
			if j.Metadata.CreationTimestamp == nil || j.Metadata.CreationTimestamp.IsZero() || j.Spec.ActiveDeadlineSeconds < 1 || j.Spec.ActiveDeadlineSeconds > 1800 ||
				time.Now().Before(j.Metadata.CreationTimestamp.Add(time.Duration(j.Spec.ActiveDeadlineSeconds)*time.Second+30*time.Second)) {
				continue
			}
			if err := r.client.delete(ctx, r.config.Namespace, j.Metadata.Name, j.Metadata.UID); err != nil {
				errs = append(errs, err)
			}
		}
		if list.Metadata.Continue == "" {
			return errors.Join(errs...)
		}
		continueToken = list.Metadata.Continue
	}
	errs = append(errs, errors.New("orphan cleanup exceeds bounded page limit"))
	return errors.Join(errs...)
}
