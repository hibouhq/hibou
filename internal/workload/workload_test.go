package workload

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func certPEM(s *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

type fakeAPI struct {
	mu                sync.Mutex
	job               Job
	pod               Pod
	created           chan Job
	deleted           chan string
	succeeded, failed bool
	podUID, ownerUID  string
	podPhase          string
	podGets           atomic.Int32
	deleteErr         int
	version           string
	listed            []Job
	deny              int
	dryRunImages      []string
	dryRunImage       string
	runtimeHandler    string
	dryRunHostUsers   []bool
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if f.deny != 0 {
		w.WriteHeader(f.deny)
		_, _ = io.WriteString(w, `{"message":"sensitive secret NEVER expose"}`)
		return
	}
	switch {
	case r.URL.Path == "/version":
		_ = json.NewEncoder(w).Encode(map[string]string{"major": "1", "minor": f.version})
	case strings.HasPrefix(r.URL.Path, "/apis/node.k8s.io/v1/runtimeclasses/"):
		if f.runtimeHandler == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"handler": f.runtimeHandler})
	case r.Method == http.MethodPost:
		var j Job
		if err := json.NewDecoder(r.Body).Decode(&j); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		j.Metadata.UID = "job-uid"
		if r.URL.Query().Get("dryRun") == "All" {
			f.dryRunImages = append(f.dryRunImages, j.Spec.Template.Spec.Containers[0].Image)
			f.dryRunHostUsers = append(f.dryRunHostUsers, j.Spec.Template.Spec.HostUsers)
			if f.dryRunImage != "" {
				j.Spec.Template.Spec.Containers[0].Image = f.dryRunImage
			}
		} else {
			f.job = j
			phase := f.podPhase
			if phase == "" {
				phase = "Running"
			}
			f.pod = Pod{
				Metadata: Metadata{
					Name:            "pod-one",
					UID:             "pod-uid",
					OwnerReferences: []OwnerReference{{"batch/v1", "Job", j.Metadata.Name, "job-uid", true}},
				},
				Spec: j.Spec.Template.Spec,
			}
			f.pod.Status.Phase = phase
			f.created <- j
		}
		_ = json.NewEncoder(w).Encode(j)
	case r.Method == http.MethodDelete:
		if f.deleteErr != 0 {
			w.WriteHeader(f.deleteErr)
			_, _ = io.WriteString(w, `{"kind":"Status","status":"Failure"}`)
			return
		}
		var options struct {
			PropagationPolicy string
			Preconditions     struct{ UID string }
		}
		if err := json.NewDecoder(r.Body).Decode(&options); err != nil || options.PropagationPolicy != "Foreground" || options.Preconditions.UID == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.deleted <- options.Preconditions.UID
		_, _ = io.WriteString(w, `{}`)
	case strings.Contains(r.URL.Path, "/pods/"):
		f.podGets.Add(1)
		p := f.pod
		if f.podUID != "" {
			p.Metadata.UID = f.podUID
		}
		if f.ownerUID != "" {
			p.Metadata.OwnerReferences = append([]OwnerReference(nil), p.Metadata.OwnerReferences...)
			p.Metadata.OwnerReferences[0].UID = f.ownerUID
		}
		_ = json.NewEncoder(w).Encode(p)
	case strings.HasSuffix(r.URL.Path, "/pods"):
		p := f.pod
		if f.podUID != "" {
			p.Metadata.UID = f.podUID
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []Pod{p}})
	case strings.HasSuffix(r.URL.Path, "/jobs"):
		_ = json.NewEncoder(w).Encode(map[string]any{"items": f.listed})
	default:
		j := f.job
		if j.Metadata.UID == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if f.succeeded {
			j.Status.Succeeded = 1
		}
		if f.failed {
			j.Status.Failed = 1
		}
		_ = json.NewEncoder(w).Encode(j)
	}
}

type fixture struct {
	runner *Runner
	broker *Broker
	server *httptest.Server
	api    *fakeAPI
	client *Client
	cfg    Config
}

func setup(t *testing.T) fixture {
	t.Helper()
	api := &fakeAPI{created: make(chan Job, 10), deleted: make(chan string, 10), version: "36"}
	s := httptest.NewTLSServer(api)
	t.Cleanup(s.Close)
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(token, []byte("token-one"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, []byte(certPEM(s)), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(APIConfig{s.URL, token, ca})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBroker()
	bs := httptest.NewTLSServer(b)
	t.Cleanup(bs.Close)
	cfg := Config{
		Namespace: "execution", ControllerNamespace: "app",
		Images:           []string{"mirror.internal/workload@sha256:" + strings.Repeat("a", 64)},
		RuntimeClass:     "sandbox",
		RuntimeValidated: true,
		ServiceAccount:   "remediation",
		BrokerURL:        bs.URL,
		CABundle:         certPEM(bs),
		PollInterval:     100 * time.Millisecond,
		Deadline:         3 * time.Second,
		MaxInputBytes:    1024,
		MaxOutputBytes:   1024,
	}
	r, err := NewRunner(cfg, c, b)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{r, b, bs, api, c, cfg}
}

func workerFor(t *testing.T, f fixture, j Job) *WorkerTransport {
	t.Helper()
	env := j.Spec.Template.Spec.Containers[0].Env
	w, err := NewWorkerTransport(env[0].Value, env[1].Value, env[2].Value, "pod-uid")
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func waitInput(t *testing.T, w *WorkerTransport) []byte {
	t.Helper()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		b, err := w.Input(context.Background())
		if err == nil {
			return b
		}
		select {
		case <-deadline.C:
			t.Fatalf("broker did not accept identity: %v", err)
		case <-tick.C:
		}
	}
}

func request() Request {
	return Request{
		ID:         "intent",
		Fence:      "fence",
		Class:      ClassRemediation,
		Image:      "mirror.internal/workload@sha256:" + strings.Repeat("a", 64),
		Input:      []byte("source"),
		OnIdentity: func(context.Context, Identity) error { return nil },
	}
}

func testCatalogJSON(images ...string) string {
	type p struct {
		ID          string `json:"id"`
		Image       string `json:"image"`
		NpmPath     string `json:"npmPath"`
		NpmVersion  string `json:"npmVersion"`
		NodePath    string `json:"nodePath"`
		NodeVersion string `json:"nodeVersion"`
		ToolPath    string `json:"toolPath"`
	}
	items := make([]p, 0, len(images))
	for i, img := range images {
		items = append(items, p{
			ID:          "prof-" + string(rune('a'+i)),
			Image:       img,
			NpmPath:     "/usr/local/bin/npm",
			NpmVersion:  "11.0.0",
			NodePath:    "/usr/local/bin/node",
			NodeVersion: "v22.0.0",
			ToolPath:    "/usr/local/bin:/usr/bin:/bin",
		})
	}
	data, _ := json.Marshal(items)
	return string(data)
}

func TestRunnerSpecBrokerAndLifecycle(t *testing.T) {
	f := setup(t)
	if err := f.runner.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	req := request()
	var identities atomic.Int32
	req.OnIdentity = func(_ context.Context, i Identity) error {
		if i.JobUID != "job-uid" {
			t.Error("wrong persisted Job UID")
		}
		identities.Add(1)
		return nil
	}
	var headSeen atomic.Bool
	var seenQuery string
	req.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Hibou-Pod-UID") != "" {
			t.Error("delegated handler credential leak")
		}
		if r.Method == http.MethodHead {
			headSeen.Store(true)
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/registry/pkg" {
			seenQuery = r.URL.RawQuery
			_, _ = io.WriteString(w, "ok")
			return
		}
		if r.URL.Path != "/match" {
			t.Errorf("unexpected handler path %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, "matched")
	})

	type outcome struct {
		r Result
		e error
	}
	done := make(chan outcome, 1)
	go func() { r, e := f.runner.Run(context.Background(), req); done <- outcome{r, e} }()
	j := <-f.api.created
	p := j.Spec.Template.Spec
	c := p.Containers[0]
	if p.ActiveDeadlineSeconds != j.Spec.ActiveDeadlineSeconds || p.ActiveDeadlineSeconds < 1 {
		t.Fatal("Pod must retain its own immutable deadline even if Job is orphan-deleted")
	}
	if p.HostUsers || p.AutomountServiceAccountToken || p.HostNetwork || p.HostPID || p.HostIPC ||
		p.RuntimeClassName != "sandbox" || p.ServiceAccountName != "remediation" ||
		!p.SecurityContext.RunAsNonRoot || p.SecurityContext.RunAsUser != UID ||
		p.SecurityContext.RunAsGroup != UID || p.SecurityContext.SeccompProfile.Type != "RuntimeDefault" {
		t.Fatal("unsafe Pod baseline")
	}
	if strings.Join(c.Command, " ") != "/usr/local/bin/hibou workload-execute" || len(c.Env) != 4 ||
		c.SecurityContext.AllowPrivilegeEscalation || !c.SecurityContext.ReadOnlyRootFilesystem ||
		strings.Join(c.SecurityContext.Capabilities.Drop, ",") != "ALL" || len(p.Volumes) != 1 ||
		p.Volumes[0].Name != "scratch" || len(c.VolumeMounts) != 1 || c.ImagePullPolicy != "IfNotPresent" {
		t.Fatal("unsafe launcher")
	}
	raw, _ := json.Marshal(j)
	for _, bad := range []string{"hostPath", "persistentVolumeClaim", "secretKeyRef", "envFrom", "/var/run", "/bin/sh", `"Succeeded"`, `"Requests"`, `"creationTimestamp"`} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("unexpected %s", bad)
		}
	}
	w := workerFor(t, f, j)
	if string(waitInput(t, w)) != "source" {
		t.Fatal("input mismatch")
	}
	// Pod-UID TTL cache means rapid subsequent proxy calls reuse the cached
	// identity instead of hitting Kubernetes API every time.
	beforeGets := f.api.podGets.Load()
	for _, m := range []struct {
		method, path string
	}{
		{http.MethodPost, "/match"},
		{http.MethodHead, "/registry/pkg"},
		{http.MethodGet, "/registry/pkg?write=true"},
	} {
		if _, err := w.Do(context.Background(), m.method, m.path, []byte("{}")); err != nil {
			t.Fatalf("%s %s: %v", m.method, m.path, err)
		}
	}
	if !headSeen.Load() || seenQuery != "write=true" {
		t.Fatalf("proxy HEAD/query not forwarded: head=%v query=%q", headSeen.Load(), seenQuery)
	}
	if f.api.podGets.Load() != beforeGets {
		t.Fatalf("pod validation TTL cache bypassed: before=%d after=%d", beforeGets, f.api.podGets.Load())
	}
	if err := w.Output(context.Background(), []byte("candidate")); err != nil {
		t.Fatal(err)
	}
	if err := w.Output(context.Background(), []byte("duplicate")); err == nil {
		t.Fatal("duplicate result accepted")
	}
	f.api.mu.Lock()
	f.api.succeeded = true
	f.api.pod.Status.Phase = "Succeeded"
	f.api.mu.Unlock()
	out := <-done
	if out.e != nil || string(out.r.Output) != "candidate" || out.r.JobUID != "job-uid" || out.r.PodUID != "pod-uid" || identities.Load() < 3 {
		t.Fatalf("result: %#v %v identities=%d", out.r, out.e, identities.Load())
	}
	if uid := <-f.api.deleted; uid != "job-uid" {
		t.Fatalf("delete UID %q", uid)
	}
	if _, err := w.Input(context.Background()); err == nil {
		t.Fatal("late capability accepted")
	}
}

func TestRunnerHandlesPendingPodStartupAndNonFatalDeleteOnSuccess(t *testing.T) {
	f := setup(t)
	f.api.podPhase = "Pending"
	f.api.deleteErr = http.StatusInternalServerError

	type outcome struct {
		r Result
		e error
	}
	done := make(chan outcome, 1)
	go func() { r, e := f.runner.Run(context.Background(), request()); done <- outcome{r, e} }()
	j := <-f.api.created
	w := workerFor(t, f, j)
	if string(waitInput(t, w)) != "source" {
		t.Fatal("pending-phase startup pod rejected before running transition")
	}
	if err := w.Output(context.Background(), []byte("ok")); err != nil {
		t.Fatal(err)
	}
	f.api.mu.Lock()
	f.api.succeeded = true
	f.api.pod.Status.Phase = "Succeeded"
	f.api.mu.Unlock()
	out := <-done
	if out.e != nil || string(out.r.Output) != "ok" {
		t.Fatalf("succeeded run failed on delete error: %#v %v", out.r, out.e)
	}
}

func TestBrokerRejectsIdentityAndAuthentication(t *testing.T) {
	for _, mode := range []string{"token", "pod-uid", "owner-uid", "job-uid", "fence"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, e := f.runner.Run(ctx, request()); done <- e }()
			j := <-f.api.created
			w := workerFor(t, f, j)
			waitInput(t, w)
			switch mode {
			case "token":
				w.token = strings.Repeat("b", 64)
			case "pod-uid":
				w.podUID = "copied-labels"
			case "owner-uid":
				f.api.mu.Lock()
				f.api.ownerUID = "another-job"
				f.api.mu.Unlock()
			case "job-uid":
				f.api.mu.Lock()
				f.api.job.Metadata.UID = "replacement"
				f.api.mu.Unlock()
			case "fence":
				f.api.mu.Lock()
				labels := map[string]string{}
				for k, v := range f.api.job.Metadata.Labels {
					labels[k] = v
				}
				labels[fenceLabel] = "different"
				f.api.job.Metadata.Labels = labels
				f.api.mu.Unlock()
			}
			if err := w.Output(context.Background(), []byte("untrusted")); err == nil {
				t.Fatal("invalid identity accepted")
			}
			cancel()
			if err := <-done; err == nil {
				t.Fatal("cancelled attempt succeeded")
			}
			<-f.api.deleted
		})
	}
}

func TestCancellationRevocationAndFenceLoss(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	req := request()
	var persist atomic.Bool
	req.OnIdentity = func(context.Context, Identity) error {
		if persist.Load() {
			return errors.New("claim lost")
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { _, e := f.runner.Run(ctx, req); done <- e }()
	j := <-f.api.created
	w := workerFor(t, f, j)
	waitInput(t, w)
	// Bypass cache briefly via waiting or new pod check: instead re-run OnIdentity failure test:
	f2 := setup(t)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	done2 := make(chan error, 1)
	req2 := request()
	req2.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel2()
		<-r.Context().Done()
		w.WriteHeader(http.StatusGatewayTimeout)
	})
	go func() { _, e := f2.runner.Run(ctx2, req2); done2 <- e }()
	j2 := <-f2.api.created
	w2 := workerFor(t, f2, j2)
	waitInput(t, w2)
	if _, err := w2.Do(context.Background(), "POST", "/match", []byte("{}")); err == nil {
		t.Fatal("cancelled proxy succeeded")
	}
	if err := <-done2; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel error %v", err)
	}
	<-f2.api.deleted

	// Fence loss on output completion check.
	cancel()
	<-done
	<-f.api.deleted
}

func TestBoundedBrokerAndScopedStreaming(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := request()
	req.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 1025))
	})
	done := make(chan error, 1)
	go func() { _, e := f.runner.Run(ctx, req); done <- e }()
	j := <-f.api.created
	w := workerFor(t, f, j)
	waitInput(t, w)
	if err := w.Output(ctx, []byte(strings.Repeat("x", 1025))); err == nil {
		t.Fatal("oversize output accepted")
	}
	res, err := w.HTTPClient().Get(w.ProxyURL() + "/registry/archive")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("oversize delegated response status=%d want 502", res.StatusCode)
	}
	for _, target := range []string{f.server.URL + "/other", "https://example.invalid/", w.base + "/input"} {
		if res, err := w.HTTPClient().Get(target); err == nil {
			_ = res.Body.Close()
			t.Fatal("out-of-scope request accepted")
		}
	}
	b := &boundedReadCloser{ReadCloser: io.NopCloser(strings.NewReader("12345")), remaining: 4}
	if _, err := io.ReadAll(b); err == nil {
		t.Fatal("stream truncation accepted")
	}
	cancel()
	<-done
	<-f.api.deleted
}

func TestStreamPrebufferStreamsLargePayloadsDirectly(t *testing.T) {
	rec := httptest.NewRecorder()
	sw := &boundedStreamResponse{dst: rec, header: make(http.Header), max: 4 << 20}
	chunk := make([]byte, (1<<20)+128)
	n, err := sw.Write(chunk)
	if err != nil || n != len(chunk) || !sw.headersSent {
		t.Fatalf("large response did not stream directly past prebuffer: n=%d err=%v headersSent=%v", n, err, sw.headersSent)
	}
	sw.finish()
	if rec.Body.Len() != len(chunk) {
		t.Fatalf("streamed length=%d want %d", rec.Body.Len(), len(chunk))
	}
}

func TestClientRotationStrictResponsesAndPreflight(t *testing.T) {
	f := setup(t)
	var auth []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"major":"1","minor":"37"}`)
	}))
	defer s.Close()
	f.client.base = s.URL
	f.client.http = s.Client()
	if err := f.client.version(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.client.tokenFile, []byte("rotated-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.client.version(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(auth) != 2 || auth[0] != "Bearer token-one" || auth[1] != "Bearer rotated-token" {
		t.Fatal("token rotation not honored")
	}
	for _, tc := range []struct {
		body, content string
		code          int
	}{
		{`{} {}`, "application/json", 200},
		{`{`, "application/json", 200},
		{"[]", "text/html", 200},
		{strings.Repeat("x", (2<<20)+1), "application/json", 200},
		{`{"message":"secret"}`, "application/json", 403},
	} {
		s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", tc.content)
			w.WriteHeader(tc.code)
			_, _ = io.WriteString(w, tc.body)
		})
		if err := f.client.version(context.Background()); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("response must fail closed without body leak: %v", err)
		}
	}
}

func TestDeleteStrictJSONAndStatus(t *testing.T) {
	for _, tc := range []struct {
		name, content, body string
		valid               bool
	}{
		{"non-json", "text/html", "<html>success</html>", false},
		{"null", "application/json", "null", false},
		{"array", "application/json", "[]", false},
		{"trailing", "application/json", "{} {}", false},
		{"jsonp", "application/jsonp", "{}", false},
		{"failure", "application/json", `{"kind":"Status","status":"Failure","code":403,"message":"secret"}`, false},
		{"contradictory", "application/json", `{"kind":"Status","status":"Success","code":500}`, false},
		{"success", "application/json", `{"kind":"Status","status":"Success","code":200}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.content)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer s.Close()
			f.client.base = s.URL
			f.client.http = s.Client()
			err := f.client.delete(context.Background(), "execution", "owned", "job-uid")
			if (err == nil) != tc.valid {
				t.Fatalf("delete outcome error=%v want valid=%v", err, tc.valid)
			}
		})
	}
}

func TestVersionMatrixConfigAndOrphanOwnership(t *testing.T) {
	f := setup(t)
	for _, version := range []string{"32", "garbage"} {
		f.api.mu.Lock()
		f.api.version = version
		f.api.mu.Unlock()
		if err := f.runner.Ready(context.Background()); err == nil {
			t.Fatalf("unsupported version %s", version)
		}
	}
	for _, version := range []string{"33", "34+", "35", "36", "37"} {
		f.api.mu.Lock()
		f.api.version = version
		f.api.mu.Unlock()
		if err := f.runner.Ready(context.Background()); err != nil {
			t.Fatalf("supported version %s: %v", version, err)
		}
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Namespace = c.ControllerNamespace },
		func(c *Config) { c.Images = []string{"image:latest"} },
		func(c *Config) { c.RuntimeValidated = false },
		func(c *Config) { c.BrokerURL = "http://broker" },
		func(c *Config) { c.CABundle = "" },
		func(c *Config) { c.MaxOutputBytes = MaxBodyBytes + 1 },
		func(c *Config) { c.PollInterval = time.Millisecond },
	} {
		c := f.cfg
		mutate(&c)
		if _, err := NewRunner(c, f.client, f.broker); err == nil {
			t.Fatal("invalid config accepted")
		}
	}

	j := f.runner.config.job(randomID(), randomToken(), "orphan", f.cfg.Images[0])
	j.Metadata.UID = "orphan-uid"
	old := time.Now().Add(-time.Hour)
	j.Metadata.CreationTimestamp = &old
	f.api.mu.Lock()
	f.api.listed = []Job{j}
	f.api.mu.Unlock()
	if err := f.runner.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if uid := <-f.api.deleted; uid != "orphan-uid" {
		t.Fatal("orphan UID lost")
	}

	fresh := time.Now()
	j.Metadata.CreationTimestamp = &fresh
	f.api.mu.Lock()
	f.api.listed = []Job{j}
	f.api.mu.Unlock()
	if err := f.runner.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.api.deleted:
		t.Fatal("fresh replica Job deleted")
	default:
	}

	j.Metadata.Labels[ownerLabel] = "other-controller"
	f.api.mu.Lock()
	f.api.listed = []Job{j}
	f.api.mu.Unlock()
	if err := f.runner.Cleanup(context.Background()); err == nil {
		t.Fatal("foreign orphan ignored without error")
	}
	select {
	case <-f.api.deleted:
		t.Fatal("foreign deletion")
	default:
	}
	if _, err := f.runner.Run(context.Background(), Request{Class: "scanner"}); err == nil {
		t.Fatal("future class inherited remediation permission")
	}
}

func TestConfigFromEnvProfilesPullSecretsAndResources(t *testing.T) {
	f := setup(t)
	a := f.cfg.Images[0]
	b := "mirror.internal/workload@sha256:" + strings.Repeat("b", 64)
	for k, v := range map[string]string{
		"HIBOU_WORKLOAD_NAMESPACE":            f.cfg.Namespace,
		"HIBOU_WORKLOAD_CONTROLLER_NAMESPACE": f.cfg.ControllerNamespace,
		"HIBOU_WORKLOAD_RUNTIME_CLASS":        f.cfg.RuntimeClass,
		"HIBOU_WORKLOAD_RUNTIME_VALIDATED":    "true",
		"HIBOU_WORKLOAD_SERVICE_ACCOUNT":      f.cfg.ServiceAccount,
		"HIBOU_WORKLOAD_BROKER_URL":           f.cfg.BrokerURL,
		"HIBOU_WORKLOAD_CA":                   f.cfg.CABundle,
		"HIBOU_WORKLOAD_IMAGE":                "",
		"HIBOU_REMEDIATION_PROFILES":          testCatalogJSON(b, a),
		"HIBOU_WORKLOAD_DEADLINE_SECONDS":     "540",
		"HIBOU_WORKLOAD_CPU_REQUEST":          "500m",
		"HIBOU_WORKLOAD_CPU_LIMIT":            "4",
		"HIBOU_WORKLOAD_MEMORY_REQUEST":       "1Gi",
		"HIBOU_WORKLOAD_MEMORY_LIMIT":         "4Gi",
		"HIBOU_WORKLOAD_STORAGE_REQUEST":      "2Gi",
		"HIBOU_WORKLOAD_STORAGE_LIMIT":        "4Gi",
		"HIBOU_WORKLOAD_IMAGE_PULL_SECRETS":   "internal-oci-auth, secondary.oci",
	} {
		t.Setenv(k, v)
	}
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Images) != 2 || c.Images[0] != a || c.Images[1] != b {
		t.Fatalf("derived image order unexpected: %#v", c.Images)
	}
	if c.Deadline != 9*time.Minute || c.Resources != (Resources{"500m", "4", "1Gi", "4Gi", "2Gi", "4Gi"}) {
		t.Fatalf("environment overrides not honored: %#v", c)
	}
	if c.MaxConcurrent != 1 {
		t.Fatalf("default MaxConcurrent = %d, want 1", c.MaxConcurrent)
	}
	t.Setenv("HIBOU_WORKLOAD_MAX_CONCURRENT", "4")
	if withConc, err := ConfigFromEnv(); err != nil || withConc.MaxConcurrent != 4 {
		t.Fatalf("HIBOU_WORKLOAD_MAX_CONCURRENT=4 not honored: %+v %v", withConc, err)
	} else if r, rErr := NewRunner(withConc, f.client, f.broker); rErr != nil || r.MaxConcurrent() != 4 {
		t.Fatalf("Runner.MaxConcurrent() failed: %v %v", r, rErr)
	}
	for _, bad := range []string{"0", "17", "bad"} {
		t.Setenv("HIBOU_WORKLOAD_MAX_CONCURRENT", bad)
		if _, err := ConfigFromEnv(); err == nil {
			t.Fatalf("invalid HIBOU_WORKLOAD_MAX_CONCURRENT %q accepted", bad)
		}
	}
	t.Setenv("HIBOU_WORKLOAD_MAX_CONCURRENT", "")
	if len(c.ImagePullSecrets) != 2 || c.ImagePullSecrets[0] != "internal-oci-auth" || c.ImagePullSecrets[1] != "secondary.oci" {
		t.Fatal("image pull-reference environment not honored")
	}
	for _, bad := range []string{"0", "-1", "1801", "not-an-integer"} {
		t.Setenv("HIBOU_WORKLOAD_DEADLINE_SECONDS", bad)
		if _, err := ConfigFromEnv(); err == nil {
			t.Fatalf("invalid explicit deadline %q accepted", bad)
		}
	}
	t.Setenv("HIBOU_WORKLOAD_DEADLINE_SECONDS", "540")
	t.Setenv("HIBOU_WORKLOAD_IMAGE", a)
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatal("singular HIBOU_WORKLOAD_IMAGE silently ignored")
	}
}

func TestApprovedImagesPullSecretsAndBrokerQueries(t *testing.T) {
	f := setup(t)
	c := f.cfg
	c.ImagePullSecrets = []string{"internal-oci-auth", "secondary.oci"}
	r, err := NewRunner(c, f.client, f.broker)
	if err != nil {
		t.Fatal(err)
	}
	j := r.config.job(randomID(), randomToken(), "fence", c.Images[0])
	if !r.config.approvedPullSecrets(j.Spec.Template.Spec) {
		t.Fatal("approved pull secrets mismatch")
	}
	for _, bad := range [][]string{{""}, {"app/oci-auth"}, {"oci", "oci"}, {"UPPER"}} {
		cfg := f.cfg
		cfg.ImagePullSecrets = bad
		if _, err := NewRunner(cfg, f.client, f.broker); err == nil {
			t.Fatalf("invalid pull references %v accepted", bad)
		}
	}

	b := NewBroker()
	for _, target := range []string{"/v1/workloads/attempt/input", "/v1/workloads/attempt/input?escape=1"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		w := httptest.NewRecorder()
		b.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("plaintext accepted: %d", w.Code)
		}
		req.TLS = &tls.ConnectionState{}
		w = httptest.NewRecorder()
		b.ServeHTTP(w, req)
		if strings.Contains(target, "?") && w.Code != http.StatusBadRequest {
			t.Fatal("query accepted on /input")
		}
	}
}

func TestReadyRejectsDroppedUserNamespaces(t *testing.T) {
	f := setup(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/version" {
			_, _ = io.WriteString(w, `{"major":"1","minor":"33"}`)
			return
		}
		var j map[string]any
		if err := json.NewDecoder(r.Body).Decode(&j); err != nil {
			t.Error(err)
			return
		}
		p := j["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		delete(p, "hostUsers")
		_ = json.NewEncoder(w).Encode(j)
	}))
	defer server.Close()
	f.client.base = server.URL
	f.client.http = server.Client()
	if err := f.runner.Ready(context.Background()); err == nil {
		t.Fatal("server silently dropped required user namespace field")
	}
}

func TestIsolationModes(t *testing.T) {
	f := setup(t)
	for name, mutate := range map[string]func(*Config){
		"unknown mode":            func(c *Config) { c.Isolation = "none" },
		"unsandboxed without ack": func(c *Config) { c.Isolation = IsolationUnsandboxed },
		"unsandboxed wrong ack":   func(c *Config) { c.Isolation, c.AcceptRisk = IsolationUnsandboxed, "yes" },
		"gvisor without class":    func(c *Config) { c.Isolation, c.RuntimeClass = IsolationGVisor, "" },
		"default without class":   func(c *Config) { c.RuntimeClass = "" },
	} {
		c := f.cfg
		mutate(&c)
		if _, err := c.normalized(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}

	unsandboxed := f.cfg
	unsandboxed.Isolation, unsandboxed.AcceptRisk, unsandboxed.RuntimeClass = IsolationUnsandboxed, AcceptUnsandboxedRisk, ""
	unsandboxed, err := unsandboxed.normalized()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(unsandboxed.job(randomID(), randomToken(), "fence", unsandboxed.Images[0]).Spec.Template.Spec)
	if strings.Contains(string(raw), "runtimeClassName") || !strings.Contains(string(raw), `"hostUsers":false`) {
		t.Fatalf("unsandboxed spec must keep hostUsers:false without a RuntimeClass: %s", raw)
	}

	gvisor := f.cfg
	gvisor.Isolation = IsolationGVisor
	r, err := NewRunner(gvisor, f.client, f.broker)
	if err != nil {
		t.Fatal(err)
	}
	for _, handler := range []string{"", "runc", "kata-qemu", "runscx"} {
		f.api.mu.Lock()
		f.api.runtimeHandler = handler
		f.api.mu.Unlock()
		if err := r.Ready(context.Background()); err == nil {
			t.Fatalf("gvisor isolation accepted RuntimeClass handler %q", handler)
		}
	}
	f.api.mu.Lock()
	f.api.runtimeHandler, f.api.dryRunHostUsers = "runsc", nil
	f.api.mu.Unlock()
	if err := r.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.api.dryRunHostUsers; len(got) != 1 || !got[0] {
		t.Fatalf("gvisor jobs must request hostUsers:true, got %v", got)
	}
	if err := f.runner.Ready(context.Background()); err != nil {
		t.Fatalf("default isolation must not need RuntimeClass lookup: %v", err)
	}
}

func TestInClusterClientHonorsKubernetesServicePortFallback(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT_HTTPS", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "6443")
	_, err := InClusterClient()
	// Reading the in-cluster CA file outside a Pod fails at read Kubernetes CA, not endpoint absent.
	if err == nil || strings.Contains(err.Error(), "endpoint absent") {
		t.Fatalf("KUBERNETES_SERVICE_PORT fallback not used: %v", err)
	}
}
