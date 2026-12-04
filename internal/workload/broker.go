package workload

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	streamPrebufferLimit      = 1 << 20 // Buffer small responses up to 1 MiB to allow 502 on overflow, then stream directly.
	maxProxyBodyBytes         = 4 << 20 // Proxy endpoints only accept bounded match JSON (4 MiB) or empty GET/HEAD bodies.
	defaultAttemptConcurrency = 16
	brokerSemWaitTimeout      = 15 * time.Second
)

type attempt struct {
	mu                           sync.Mutex
	ctx                          context.Context
	cancel                       context.CancelFunc
	token, fence, jobUID, podUID string
	input, output                []byte
	submitted                    bool
	handler                      http.Handler
	maxInput, maxOutput          int64
	validate                     func(context.Context, string, bool) error
	sem                          chan struct{}
}

// Broker must be mounted only on the controller's authenticated TLS listener.
// Each capability is ephemeral, attempt/fence scoped and revoked before cleanup.
type Broker struct {
	mu       sync.RWMutex
	attempts map[string]*attempt
}

// NewBroker constructs a workload attempt broker.
func NewBroker() *Broker { return &Broker{attempts: make(map[string]*attempt)} }

func (b *Broker) add(id string, a *attempt) { b.mu.Lock(); b.attempts[id] = a; b.mu.Unlock() }

func (b *Broker) revoke(id string) {
	b.mu.Lock()
	a := b.attempts[id]
	delete(b.attempts, id)
	b.mu.Unlock()
	if a != nil {
		a.cancel()
		a.mu.Lock()
		a.input = nil
		a.output = nil
		a.mu.Unlock()
	}
}

func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || len(r.URL.Path) > 2048 || len(r.URL.RawQuery) > 512 || strings.ContainsAny(r.URL.RawQuery, "\x00\r\n\t ") {
		http.Error(w, "invalid transport", http.StatusBadRequest)
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/v1/workloads/"), "/", 2)
	if !strings.HasPrefix(r.URL.Path, "/v1/workloads/") || len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	isProxy := strings.HasPrefix(parts[1], "proxy/")
	if !isProxy && r.URL.RawQuery != "" {
		http.Error(w, "invalid query on workload endpoint", http.StatusBadRequest)
		return
	}
	if r.URL.RawPath != "" && !isAllowedEscapedProxyRoute(parts[0], parts[1], r.URL.RawPath) {
		http.Error(w, "invalid escaped route", http.StatusBadRequest)
		return
	}
	b.mu.RLock()
	a := b.attempts[parts[0]]
	b.mu.RUnlock()
	if a == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+a.token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	select {
	case <-a.ctx.Done():
		http.Error(w, "expired", http.StatusGone)
		return
	default:
	}
	semTimer := time.NewTimer(brokerSemWaitTimeout)
	select {
	case a.sem <- struct{}{}:
		semTimer.Stop()
		defer func() { <-a.sem }()
	case <-a.ctx.Done():
		semTimer.Stop()
		http.Error(w, "expired", http.StatusGone)
		return
	case <-r.Context().Done():
		semTimer.Stop()
		return
	case <-semTimer.C:
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(a.ctx, cancel)
	defer stop()

	if err := a.validate(ctx, r.Header.Get("X-Hibou-Pod-UID"), parts[1] == "output"); err != nil {
		http.Error(w, "identity unavailable", http.StatusForbidden)
		return
	}

	switch {
	case parts[1] == "input" && r.Method == http.MethodGet:
		a.mu.Lock()
		if a.ctx.Err() != nil {
			a.mu.Unlock()
			http.Error(w, "expired", http.StatusGone)
			return
		}
		input := a.input
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(input)
	case parts[1] == "output" && r.Method == http.MethodPost:
		data, err := readBounded(r.Body, a.maxOutput)
		if err != nil {
			http.Error(w, "output exceeds bounds", http.StatusRequestEntityTooLarge)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.ctx.Err() != nil {
			http.Error(w, "expired", http.StatusGone)
			return
		}
		if a.submitted {
			http.Error(w, "already submitted", http.StatusConflict)
			return
		}
		a.output = data
		a.submitted = true
		w.WriteHeader(http.StatusNoContent)
	case isProxy && a.handler != nil:
		var bodyLimit int64
		switch {
		case r.Method == http.MethodPost && parts[1] == "proxy/match":
			bodyLimit = min(a.maxInput, maxProxyBodyBytes)
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
			bodyLimit = min(a.maxInput, 4<<10)
		default:
			bodyLimit = 0
		}
		data, err := readBounded(r.Body, bodyLimit)
		if err != nil {
			http.Error(w, "request exceeds bounds", http.StatusRequestEntityTooLarge)
			return
		}
		proxy := r.Clone(ctx)
		u := *r.URL
		u.Path = "/" + strings.TrimPrefix(parts[1], "proxy/")
		u.RawPath = ""
		if r.URL.RawPath != "" {
			u.RawPath = strings.TrimPrefix(r.URL.RawPath, "/v1/workloads/"+parts[0]+"/proxy")
		}
		proxy.URL = &u
		proxy.RequestURI = u.RequestURI()
		proxy.Body = io.NopCloser(bytes.NewReader(data))
		proxy.ContentLength = int64(len(data))
		proxy.Header = make(http.Header)
		for _, k := range []string{"Content-Type", "Accept"} {
			if v := r.Header.Get(k); len(v) <= 256 {
				proxy.Header.Set(k, v)
			}
		}
		out := &boundedStreamResponse{dst: w, header: make(http.Header), max: a.maxOutput}
		a.handler.ServeHTTP(out, proxy)
		if ctx.Err() != nil {
			if !out.headersSent {
				http.Error(w, "expired", http.StatusGone)
			}
			return
		}
		if out.overflow && !out.headersSent {
			http.Error(w, "response exceeds bounds", http.StatusBadGateway)
			return
		}
		out.finish()
	default:
		http.NotFound(w, r)
	}
}

func isAllowedEscapedProxyRoute(attemptID, rel, rawPath string) bool {
	for _, prefix := range []string{"proxy/registry/", "proxy/maven/", "proxy/pypi/", "proxy/pypi-files/"} {
		if strings.HasPrefix(rel, prefix) && strings.HasPrefix(rawPath, "/v1/workloads/"+attemptID+"/"+prefix) {
			return true
		}
	}
	return false
}

func readBounded(r io.Reader, n int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > n {
		return nil, errors.New("body exceeds limit")
	}
	return b, nil
}

type boundedStreamResponse struct {
	dst         http.ResponseWriter
	header      http.Header
	buf         bytes.Buffer
	written     int64
	code        int
	max         int64
	headersSent bool
	overflow    bool
}

func (w *boundedStreamResponse) Header() http.Header { return w.header }

func (w *boundedStreamResponse) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}

func (w *boundedStreamResponse) flushHeaders() {
	if w.headersSent {
		return
	}
	if w.code == 0 {
		w.code = http.StatusOK
	}
	if v := w.header.Get("Content-Type"); v != "" {
		w.dst.Header().Set("Content-Type", v)
	}
	w.dst.WriteHeader(w.code)
	w.headersSent = true
}

func (w *boundedStreamResponse) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	if w.written+int64(len(p)) > w.max {
		w.overflow = true
		return 0, errors.New("response exceeds limit")
	}
	w.written += int64(len(p))
	if w.headersSent {
		return w.dst.Write(p)
	}
	if int64(w.buf.Len()+len(p)) <= streamPrebufferLimit {
		return w.buf.Write(p)
	}
	w.flushHeaders()
	if w.buf.Len() > 0 {
		if _, err := w.dst.Write(w.buf.Bytes()); err != nil {
			return 0, err
		}
		w.buf.Reset()
	}
	return w.dst.Write(p)
}

func (w *boundedStreamResponse) finish() {
	if w.headersSent || w.overflow {
		return
	}
	w.flushHeaders()
	if w.buf.Len() > 0 {
		_, _ = w.dst.Write(w.buf.Bytes())
		w.buf.Reset()
	}
}
