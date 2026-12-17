package workerbudget

import (
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBudgetReserveReleaseAndLimits(t *testing.T) {
	var externalDisk atomic.Int64
	externalDisk.Store(400)
	b := New(Limits{MilliCPU: 1000, MemBytes: 1024, DiskBytes: 1000}, externalDisk.Load)

	if _, err := b.TryReserve(Request{Engine: "fouine", MilliCPU: 1001, MemBytes: 100, DiskBytes: 100}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("cpu oversize err = %v, want ErrTooLarge", err)
	}
	if _, err := b.TryReserve(Request{Engine: "fouine", MilliCPU: 100, MemBytes: 1025, DiskBytes: 100}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("mem oversize err = %v, want ErrTooLarge", err)
	}
	if _, err := b.TryReserve(Request{Engine: "fouine", MilliCPU: 100, MemBytes: 100, DiskBytes: 1001}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("disk oversize err = %v, want ErrTooLarge", err)
	}

	rel1, err := b.TryReserve(Request{Engine: "secret_scan", MilliCPU: 600, MemBytes: 512, DiskBytes: 400})
	if err != nil {
		t.Fatalf("first reserve: %v", err)
	}
	// Disk has 400 external + 400 reserved = 800 used out of 1000. Requesting 300 fails temporarily.
	if _, err := b.TryReserve(Request{Engine: "dep_extraction", MilliCPU: 100, MemBytes: 100, DiskBytes: 300}); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("disk exhausted err = %v, want ErrNoCapacity", err)
	}
	// Requesting 150 fits within remaining 200 disk, 400 cpu, 512 mem.
	rel2, err := b.TryReserve(Request{Engine: "dep_extraction", MilliCPU: 100, MemBytes: 100, DiskBytes: 150})
	if err != nil {
		t.Fatalf("second reserve: %v", err)
	}

	// Double-release must be idempotent.
	rel1()
	rel1()
	rel2()

	used, active := b.Snapshot()
	if used.MilliCPU != 0 || used.MemBytes != 0 || used.DiskBytes != 0 || active["secret_scan"] != 0 || active["dep_extraction"] != 0 {
		t.Fatalf("after release snapshot = %+v active=%v", used, active)
	}
}

func TestBudgetConcurrency(t *testing.T) {
	b := New(Limits{MilliCPU: 1000, MemBytes: 1000, DiskBytes: 1000}, nil)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				rel, err := b.TryReserve(Request{Engine: "fouine", MilliCPU: 250, MemBytes: 250, DiskBytes: 250})
				if err == nil {
					rel()
				}
			}
		}()
	}
	wg.Wait()
	used, _ := b.Snapshot()
	if used.MilliCPU != 0 || used.MemBytes != 0 || used.DiskBytes != 0 {
		t.Fatalf("leaked reservation: %+v", used)
	}
}

func TestBudgetReleaseDuringDiskMeasurement(t *testing.T) {
	started, resume := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	b := New(Limits{DiskBytes: 100}, func() int64 {
		if calls.Add(1) == 2 {
			close(started)
			<-resume
			return 20
		}
		return 0
	})
	first, err := b.TryReserve(Request{DiskBytes: 40})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		release, err := b.TryReserve(Request{DiskBytes: 60})
		if err == nil {
			release()
		}
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("no measurement: %v", err)
	}
	released := make(chan struct{})
	go func() { first(); close(released) }()
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Error("disk measurement blocked release")
	}
	close(resume)
	if err := <-done; err != nil {
		t.Errorf("reservation after release: %v", err)
	}
}

func TestBudgetOverflow(t *testing.T) {
	b := New(Limits{DiskBytes: math.MaxInt64}, func() int64 { return math.MaxInt64 - 1 })
	if _, err := b.TryReserve(Request{DiskBytes: 2}); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("overflow accepted: %v", err)
	}
}

func TestThreeEnginesSharedLimitsContention(t *testing.T) {
	const (
		cpuLimit  int64 = 1000
		memLimit  int64 = 1024
		diskLimit int64 = 1000
	)
	var externalDisk atomic.Int64
	externalDisk.Store(200)
	b := New(Limits{MilliCPU: cpuLimit, MemBytes: memLimit, DiskBytes: diskLimit}, externalDisk.Load)

	jobs := []struct {
		req   Request
		count int
	}{
		{req: Request{Engine: "secret_scan", MilliCPU: 350, MemBytes: 256, DiskBytes: 200}, count: 12},
		{req: Request{Engine: "dep_extraction", MilliCPU: 300, MemBytes: 256, DiskBytes: 200}, count: 12},
		{req: Request{Engine: "fouine", MilliCPU: 500, MemBytes: 512, DiskBytes: 300}, count: 10},
	}

	var (
		completed  atomic.Int64
		contended  atomic.Int64
		peakCPU    atomic.Int64
		peakMem    atomic.Int64
		peakDisk   atomic.Int64
		recordPeak = func(target *atomic.Int64, val int64) {
			for {
				cur := target.Load()
				if val <= cur || target.CompareAndSwap(cur, val) {
					return
				}
			}
		}
	)

	var wg sync.WaitGroup
	for _, spec := range jobs {
		for i := 0; i < spec.count; i++ {
			wg.Add(1)
			go func(req Request) {
				defer wg.Done()
				deadline := time.Now().Add(5 * time.Second)
				for {
					rel, totalDisk, err := b.ReserveWithUsage(req)
					if errors.Is(err, ErrNoCapacity) {
						contended.Add(1)
						if time.Now().After(deadline) {
							t.Errorf("engine %s starved waiting for capacity", req.Engine)
							return
						}
						time.Sleep(time.Millisecond)
						continue
					}
					if err != nil {
						t.Errorf("engine %s unexpected error: %v", req.Engine, err)
						return
					}
					used, _ := b.Snapshot()
					recordPeak(&peakCPU, used.MilliCPU)
					recordPeak(&peakMem, used.MemBytes)
					recordPeak(&peakDisk, totalDisk)
					if used.MilliCPU > cpuLimit || used.MemBytes > memLimit || totalDisk > diskLimit {
						t.Errorf("limit exceeded: used=%+v totalDisk=%d", used, totalDisk)
					}
					time.Sleep(2 * time.Millisecond)
					rel()
					completed.Add(1)
					return
				}
			}(spec.req)
		}
	}
	wg.Wait()

	if got, want := completed.Load(), int64(12+12+10); got != want {
		t.Fatalf("completed = %d, want %d", got, want)
	}
	if contended.Load() == 0 {
		t.Log("warning: no ErrNoCapacity contention observed")
	}
	used, active := b.Snapshot()
	if used.MilliCPU != 0 || used.MemBytes != 0 || used.DiskBytes != 0 {
		t.Fatalf("leaked reservation after wait: %+v", used)
	}
	for engine, count := range active {
		if count != 0 {
			t.Fatalf("active[%s] = %d, want 0", engine, count)
		}
	}
	t.Logf("3-engine contention peak cpu=%dm/%dm mem=%d/%d disk=%d/%d contended=%d",
		peakCPU.Load(), cpuLimit, peakMem.Load(), memLimit, peakDisk.Load(), diskLimit, contended.Load())
}
