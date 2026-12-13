// Package workerbudget reserves a pod-wide share of CPU, memory and scratch
// disk before a background job is claimed (ADR-066 "Shared worker
// capacity"). Secrets, SCA and Fouine draw from one budget so concurrent
// engines cannot overcommit the pod together.
package workerbudget

import (
	"errors"
	"fmt"
	"sync"
)

// ErrNoCapacity means the request fits the configured totals but not the
// currently free share; the caller should leave the job queued.
var ErrNoCapacity = errors.New("worker capacity temporarily exhausted")

// ErrTooLarge means the request can never fit this worker's totals. The
// caller must fail the job explicitly instead of deferring it forever.
var ErrTooLarge = errors.New("job exceeds worker capacity")

// Request is a job's estimated peak usage, including child processes.
type Request struct {
	Engine    string
	MilliCPU  int64
	MemBytes  int64
	DiskBytes int64
}

// Limits are the totals available to background jobs after headroom for
// the worker runtime. A zero field is unlimited.
type Limits struct {
	MilliCPU  int64
	MemBytes  int64
	DiskBytes int64
}

// Budget tracks in-flight reservations. The zero value is not usable.
type Budget struct {
	mu     sync.Mutex
	limits Limits
	used   Request
	// diskUsed reports bytes held outside reservations (mirror cache,
	// shared CAS), so free disk reflects what is really on the volume.
	diskUsed func() int64
	active   map[string]int
}

func New(limits Limits, diskUsed func() int64) *Budget {
	return &Budget{limits: limits, diskUsed: diskUsed, active: map[string]int{}}
}

// TryReserve returns a release function, ErrNoCapacity or ErrTooLarge.
// Release is idempotent and must run after the job's cleanup.
func (b *Budget) TryReserve(req Request) (func(), error) {
	if req.MilliCPU < 0 || req.MemBytes < 0 || req.DiskBytes < 0 {
		return nil, errors.New("negative reservation")
	}
	if over(b.limits.MilliCPU, req.MilliCPU) || over(b.limits.MemBytes, req.MemBytes) || over(b.limits.DiskBytes, req.DiskBytes) {
		return nil, fmt.Errorf("%w: %s needs cpu=%dm mem=%d disk=%d, limits cpu=%dm mem=%d disk=%d", ErrTooLarge,
			req.Engine, req.MilliCPU, req.MemBytes, req.DiskBytes, b.limits.MilliCPU, b.limits.MemBytes, b.limits.DiskBytes)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	external := int64(0)
	if b.diskUsed != nil {
		external = b.diskUsed()
	}
	if over(b.limits.MilliCPU, b.used.MilliCPU+req.MilliCPU) ||
		over(b.limits.MemBytes, b.used.MemBytes+req.MemBytes) ||
		over(b.limits.DiskBytes, b.used.DiskBytes+external+req.DiskBytes) {
		return nil, ErrNoCapacity
	}
	b.used.MilliCPU += req.MilliCPU
	b.used.MemBytes += req.MemBytes
	b.used.DiskBytes += req.DiskBytes
	b.active[req.Engine]++
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.used.MilliCPU -= req.MilliCPU
			b.used.MemBytes -= req.MemBytes
			b.used.DiskBytes -= req.DiskBytes
			b.active[req.Engine]--
		})
	}, nil
}

// Snapshot reports current reservations for metrics and heartbeats.
func (b *Budget) Snapshot() (Request, map[string]int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	active := make(map[string]int, len(b.active))
	for k, v := range b.active {
		active[k] = v
	}
	return b.used, active
}

// Limits returns the configured totals.
func (b *Budget) Limits() Limits { return b.limits }

func over(limit, value int64) bool { return limit > 0 && value > limit }
