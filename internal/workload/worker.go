package workload

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// WorkerTransport is the only supported source/result transport for the
// disposable launcher. It has no Kubernetes/forge/database credentials.
type WorkerTransport struct {
	base, token, podUID string
	http                *http.Client
}

// NewWorkerTransport validates the attempt-scoped broker endpoint, token, CA PEM, and Pod UID.
func NewWorkerTransport(endpoint, token, ca, podUID string) (*WorkerTransport, error) {
	u, err := secureURL(endpoint)
	if err != nil || !strings.HasPrefix(u.Path, "/v1/workloads/") || strings.Contains(strings.TrimPrefix(u.Path, "/v1/workloads/"), "/") ||
		len(strings.TrimPrefix(u.Path, "/v1/workloads/")) != 32 || !boundedString(token, 128) || !boundedString(podUID, 128) {
		return nil, errors.New("invalid worker capability configuration")
	}
	h, err := brokerTLSClient(ca)
	if err != nil {
		return nil, err
	}
	return &WorkerTransport{endpoint, token, podUID, h}, nil
}

func isRetryableMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= http.StatusInternalServerError
}

func (w *WorkerTransport) request(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	if len(body) > MaxBodyBytes {
		return nil, errors.New("worker request exceeds limit")
	}
	attempts := 1
	if isRetryableMethod(method) {
		attempts = 3
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(attempt) * 200 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, w.base+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+w.token)
		req.Header.Set("X-Hibou-Pod-UID", w.podUID)
		req.Header.Set("Content-Type", "application/json")
		res, err := w.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			data, readErr := readBounded(res.Body, MaxBodyBytes)
			_ = res.Body.Close()
			return data, readErr
		}
		code := res.StatusCode
		_ = res.Body.Close()
		lastErr = invalidStatus(code)
		if !isRetryableStatus(code) {
			return nil, lastErr
		}
	}
	return nil, lastErr
}

// Input fetches the immutable workload request JSON from the broker.
func (w *WorkerTransport) Input(ctx context.Context) ([]byte, error) {
	return w.request(ctx, http.MethodGet, "/input", nil)
}

// Output submits the verified workload result JSON to the broker.
func (w *WorkerTransport) Output(ctx context.Context, data []byte) error {
	_, err := w.request(ctx, http.MethodPost, "/output", data)
	return err
}

// Do forwards a relative path to the per-attempt delegated domain handler.
func (w *WorkerTransport) Do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "#\\\x00\r\n\t ") || strings.Contains(path, "..") || strings.Contains(path, "%") || len(path) > 1024 {
		return nil, errors.New("invalid scoped broker path")
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodPost {
		return nil, errors.New("unsupported scoped broker method")
	}
	return w.request(ctx, method, "/proxy"+path, body)
}

// ProxyURL is the base URL for a domain RegistryClient.
func (w *WorkerTransport) ProxyURL() string { return w.base + "/proxy" }

// HTTPClient returns an http.Client enforcing redirect denial and attempt scope.
func (w *WorkerTransport) HTTPClient() *http.Client {
	return &http.Client{Timeout: w.http.Timeout, Transport: w, CheckRedirect: w.http.CheckRedirect}
}

// RoundTrip implements http.RoundTripper for this attempt's delegated proxy only.
func (w *WorkerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("workload proxy request required")
	}
	prefix := w.ProxyURL() + "/"
	if req.URL == nil || !strings.HasPrefix(req.URL.String(), prefix) || len(req.URL.RawQuery) > 512 || strings.ContainsAny(req.URL.RawQuery, "\x00\r\n\t ") ||
		req.URL.Fragment != "" || req.URL.User != nil ||
		(req.Method != http.MethodGet && req.Method != http.MethodHead && req.Method != http.MethodPost) || req.ContentLength > MaxBodyBytes {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("request outside delegated workload scope")
	}
	reqCopy := req.Clone(req.Context())
	reqCopy.Header = req.Header.Clone()
	reqCopy.Header.Set("Authorization", "Bearer "+w.token)
	reqCopy.Header.Set("X-Hibou-Pod-UID", w.podUID)
	if reqCopy.Body != nil {
		reqCopy.Body = &boundedReadCloser{ReadCloser: reqCopy.Body, remaining: MaxBodyBytes}
	}
	res, err := w.http.Transport.RoundTrip(reqCopy)
	if err != nil {
		return nil, err
	}
	if res.ContentLength > MaxBodyBytes {
		_ = res.Body.Close()
		return nil, errors.New("worker response exceeds limit")
	}
	res.Body = &boundedReadCloser{ReadCloser: res.Body, remaining: MaxBodyBytes}
	return res, nil
}

type boundedReadCloser struct {
	io.ReadCloser
	remaining int64
}

func (b *boundedReadCloser) Read(p []byte) (int, error) {
	if b.remaining == 0 {
		var extra [1]byte
		n, err := b.ReadCloser.Read(extra[:])
		if n > 0 {
			return 0, errors.New("worker stream exceeds limit")
		}
		return 0, err
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	return n, err
}
