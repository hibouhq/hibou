// Package workerbudget reserves a pod-wide share of CPU, memory and scratch
// disk before a background job is claimed (ADR-066 "Shared worker
// capacity"). Secrets, SCA and Fouine draw from one budget so concurrent
// engines cannot overcommit the pod together.
package workerbudget

import (
	"errors"
	"fmt"
	"math"
	"sync"

	"golang.org/x/sync/singleflight"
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
	diskUsed    func() int64
	measurement singleflight.Group
	active      map[string]int
}

func New(limits Limits, diskUsed func() int64) *Budget {
	return &Budget{limits: limits, diskUsed: diskUsed, active: map[string]int{}}
}

// TryReserve returns a release function, ErrNoCapacity or ErrTooLarge.
// Release is idempotent and must run after the job's cleanup.
func (b *Budget) TryReserve(req Request) (func(), error) {
	release, _, err := b.ReserveWithUsage(req)
	return release, err
}

// ReserveWithUsage also reports estimated scratch use at admission, including
// the external usage sampled for this reservation.
func (b *Budget) ReserveWithUsage(req Request) (func(), int64, error) {
	if req.MilliCPU < 0 || req.MemBytes < 0 || req.DiskBytes < 0 {
		return nil, 0, errors.New("negative reservation")
	}
	if over(b.limits.MilliCPU, req.MilliCPU) || over(b.limits.MemBytes, req.MemBytes) || over(b.limits.DiskBytes, req.DiskBytes) {
		return nil, 0, fmt.Errorf("%w: %s needs cpu=%dm mem=%d disk=%d, limits cpu=%dm mem=%d disk=%d", ErrTooLarge,
			req.Engine, req.MilliCPU, req.MemBytes, req.DiskBytes, b.limits.MilliCPU, b.limits.MemBytes, b.limits.DiskBytes)
	}
	// Do not hold the reservation lock across filesystem I/O. Share an
	// in-flight measurement, then recheck all limits against live reservations.
	var external int64
	if b.diskUsed != nil {
		b.mu.Lock()
		fits := b.fits(req, 0)
		b.mu.Unlock()
		if !fits {
			return nil, 0, ErrNoCapacity
		}
		n, _, _ := b.measurement.Do("disk", func() (any, error) { return b.diskUsed(), nil })
		external = n.(int64)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.fits(req, external) {
		return nil, 0, ErrNoCapacity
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
	}, b.used.DiskBytes + external, nil
}

// Caller holds b.mu. Subtract from remaining capacity to avoid wrapping
// large counters, even when the configured limit is unlimited.
func (b *Budget) fits(req Request, external int64) bool {
	remaining := func(limit, used int64) int64 {
		if limit == 0 {
			limit = math.MaxInt64
		}
		return limit - used
	}
	return external >= 0 &&
		req.MilliCPU <= remaining(b.limits.MilliCPU, b.used.MilliCPU) &&
		req.MemBytes <= remaining(b.limits.MemBytes, b.used.MemBytes) &&
		external <= remaining(b.limits.DiskBytes, b.used.DiskBytes)-req.DiskBytes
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
