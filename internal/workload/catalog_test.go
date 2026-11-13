package workload

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestApprovedImagesConfiguration(t *testing.T) {
	f := setup(t)
	a := f.cfg.Images[0]
	b := "mirror.internal/workload@sha256:" + strings.Repeat("b", 64)
	for _, images := range [][]string{nil, {}, {a, a}, {"image:latest"}, {b + "\n"}, make([]string, 33)} {
		cfg := f.cfg
		cfg.Images = images
		if _, err := cfg.normalized(); err == nil {
			t.Fatalf("accepted invalid image allowlist %q", images)
		}
	}
	cfg := f.cfg
	cfg.Images = []string{b, a}
	normalized, err := cfg.normalized()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Images[0] = "changed"
	if strings.Join(normalized.Images, ",") != a+","+b {
		t.Fatal("approved images not copied and deterministically ordered")
	}
}

func TestConfigFromEnvImageCatalog(t *testing.T) {
	f := setup(t)
	for key, value := range map[string]string{
		"HIBOU_WORKLOAD_NAMESPACE": f.cfg.Namespace, "HIBOU_WORKLOAD_CONTROLLER_NAMESPACE": f.cfg.ControllerNamespace,
		"HIBOU_WORKLOAD_RUNTIME_CLASS": f.cfg.RuntimeClass, "HIBOU_WORKLOAD_RUNTIME_VALIDATED": "true",
		"HIBOU_WORKLOAD_SERVICE_ACCOUNT": f.cfg.ServiceAccount, "HIBOU_WORKLOAD_BROKER_URL": f.cfg.BrokerURL, "HIBOU_WORKLOAD_CA": f.cfg.CABundle,
		"HIBOU_WORKLOAD_IMAGE": "",
	} {
		t.Setenv(key, value)
	}
	a := f.cfg.Images[0]
	b := "mirror.internal/workload@sha256:" + strings.Repeat("b", 64)
	data, _ := json.Marshal([]string{b, a})
	t.Setenv("HIBOU_WORKLOAD_IMAGES", string(data))
	cfg, err := ConfigFromEnv()
	if err != nil || len(cfg.Images) != 2 || cfg.Images[0] != a || cfg.Images[1] != b {
		t.Fatalf("catalog environment not honored: %#v %v", cfg.Images, err)
	}
	for _, invalid := range []string{"", "null", "[]", `"image"`, `{}`, `["image:latest"]`, `["` + a + `","` + a + `"]`, `["` + a + `",null]`, string(data) + `{}`} {
		t.Setenv("HIBOU_WORKLOAD_IMAGES", invalid)
		if _, err := ConfigFromEnv(); err == nil {
			t.Fatalf("accepted invalid image environment %q", invalid)
		}
	}
	t.Setenv("HIBOU_WORKLOAD_IMAGES", string(data))
	t.Setenv("HIBOU_WORKLOAD_IMAGE", a)
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatal("singular image environment silently ignored")
	}
}

func TestRunnerRejectsMissingAndUnapprovedRequestImage(t *testing.T) {
	f := setup(t)
	for _, image := range []string{"", "mirror.internal/workload:latest", "attacker.invalid/workload@sha256:" + strings.Repeat("a", 64), "mirror.internal/workload@sha256:" + strings.Repeat("b", 64)} {
		req := request()
		req.Image = image
		if _, err := f.runner.Run(context.Background(), req); err == nil || !strings.Contains(err.Error(), "approved digest image") {
			t.Fatalf("request image %q not rejected before execution: %v", image, err)
		}
	}
	if len(f.api.created) != 0 {
		t.Fatal("unapproved request reached Kubernetes")
	}
}

func TestReadyDryRunsEveryApprovedImageAndRejectsMutation(t *testing.T) {
	f := setup(t)
	b := "mirror.internal/workload@sha256:" + strings.Repeat("b", 64)
	cfg := f.cfg
	cfg.Images = []string{b, f.cfg.Images[0]}
	r, err := NewRunner(cfg, f.client, f.broker)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.api.mu.Lock()
	if strings.Join(f.api.dryRunImages, ",") != strings.Join(r.config.Images, ",") {
		t.Error("not every approved image was dry-run in deterministic order")
	}
	f.api.mu.Unlock()
	for _, mutated := range []string{b, "attacker.invalid/workload@sha256:" + strings.Repeat("a", 64)} {
		f.api.mu.Lock()
		f.api.dryRunImage = mutated
		f.api.mu.Unlock()
		if err := r.Ready(context.Background()); err == nil {
			t.Fatal("readiness accepted image substitution")
		}
	}
}

func TestRunnerSelectsSecondImageAndRejectsLivePodSubstitution(t *testing.T) {
	f := setup(t)
	second := "mirror.internal/workload@sha256:" + strings.Repeat("b", 64)
	cfg := f.cfg
	cfg.Images = append([]string{second}, cfg.Images...)
	r, err := NewRunner(cfg, f.client, f.broker)
	if err != nil {
		t.Fatal(err)
	}
	req := request()
	req.Image = second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := r.Run(ctx, req); done <- err }()
	var job Job
	select {
	case job = <-f.api.created:
	case <-time.After(time.Second):
		t.Fatal("approved selected image did not execute")
	}
	if job.Spec.Template.Spec.Containers[0].Image != second {
		t.Fatal("runner fell back to another approved image")
	}
	w := workerFor(t, f, job)
	waitInput(t, w)
	for _, image := range []string{f.cfg.Images[0], "attacker.invalid/workload@sha256:" + strings.Repeat("a", 64)} {
		f.api.mu.Lock()
		f.api.pod.Spec.Containers = append([]Container(nil), f.api.pod.Spec.Containers...)
		f.api.pod.Spec.Containers[0].Image = image
		f.api.mu.Unlock()
		if _, err := w.Input(context.Background()); err == nil {
			t.Fatalf("live Pod image substitution %q accepted", image)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runner did not stop")
	}
}

func TestCleanupAcceptsMixedApprovedImagesAndRejectsArbitraryImage(t *testing.T) {
	f := setup(t)
	cfg := f.cfg
	cfg.Images = append([]string{"mirror.internal/workload@sha256:" + strings.Repeat("b", 64)}, cfg.Images...)
	r, err := NewRunner(cfg, f.client, f.broker)
	if err != nil {
		t.Fatal(err)
	}
	var jobs []Job
	for _, image := range cfg.Images {
		job := r.config.job(randomID(), randomToken(), "orphan", image)
		job.Metadata.UID = randomID()
		expired := time.Now().Add(-time.Hour)
		job.Metadata.CreationTimestamp = &expired
		jobs = append(jobs, job)
	}
	f.api.mu.Lock()
	f.api.listed = jobs
	f.api.mu.Unlock()
	if err := r.Cleanup(context.Background()); err != nil || len(f.api.deleted) != 2 {
		t.Fatalf("mixed approved images not reconciled: %v", err)
	}
	jobs[0].Spec.Template.Spec.Containers[0].Image = "attacker.invalid/workload@sha256:" + strings.Repeat("a", 64)
	f.api.mu.Lock()
	f.api.listed = jobs[:1]
	f.api.mu.Unlock()
	if err := r.Cleanup(context.Background()); err == nil || len(f.api.deleted) != 2 {
		t.Fatal("arbitrary-image orphan was not rejected")
	}
}
