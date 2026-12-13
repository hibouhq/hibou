package metrics

import "github.com/prometheus/client_golang/prometheus"

var (
	ScansTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "hibou",
		Name:      "scans_total",
		Help:      "Total number of scans processed.",
	}, []string{"status"})

	ScanDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: "hibou",
		Name:      "scan_duration_seconds",
		Help:      "Duration of scan processing in seconds.",
		Buckets:   prometheus.DefBuckets,
	})

	CacheHits = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "hibou",
		Name:      "advisory_cache_hits_total",
		Help:      "Advisory cache hits.",
	}, []string{"provider"})

	CacheMisses = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "hibou",
		Name:      "advisory_cache_misses_total",
		Help:      "Advisory cache misses.",
	}, []string{"provider"})

	WebSocketConnections = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "hibou",
		Name:      "websocket_connections_active",
		Help:      "Number of active WebSocket connections.",
	})

	NotificationDeliveries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "hibou",
		Name:      "notification_deliveries_total",
		Help:      "Total notification deliveries.",
	}, []string{"type", "status"})

	UploadsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "hibou",
		Name:      "uploads_total",
		Help:      "Total uploads processed.",
	}, []string{"upload_type", "status"})

	// Secret scan jobs clone repositories, so duration and outcome are the
	// signals that tell an operator whether workers are keeping up or a repo is
	// pathological. Queue depth is exposed separately on /metrics as the
	// autoscaling signal.
	SecretScansTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "hibou",
		Name:      "secret_scans_total",
		Help:      "Secret scan jobs finished, by mode and outcome.",
	}, []string{"mode", "status"})

	SecretScanDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "hibou",
		Name:      "secret_scan_duration_seconds",
		Help:      "Wall-clock duration of secret scan jobs, including the clone.",
		// Clone-dominated work: seconds to minutes, so the buckets span that.
		Buckets: []float64{1, 5, 15, 30, 60, 120, 300, 600},
	}, []string{"mode"})

	// ForgeUnconfinedRepositories counts, per forge, the repositories where
	// Hibou's forge identity could write outside hibou/* branches (ADR-052).
	// Alert on any value above zero.
	ForgeUnconfinedRepositories = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "hibou",
		Name:      "forge_unconfined_repositories",
		Help:      "Repositories where Hibou's forge identity could write outside hibou/* branches, by forge.",
	}, []string{"forge"})

	// WorkerJobDuration records background engine job execution latency by engine and lane.
	WorkerJobDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "hibou",
		Name:      "worker_job_duration_seconds",
		Help:      "Wall-clock execution time of background scan/extraction jobs, by engine and lane.",
		Buckets:   []float64{0.1, 0.5, 1, 5, 15, 30, 60, 120, 300, 600},
	}, []string{"engine", "lane"})

	// WorkerQueueWait records queue wait from job creation to claim, by engine and lane.
	WorkerQueueWait = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "hibou",
		Name:      "worker_queue_wait_seconds",
		Help:      "Queue wait latency before a worker claims a job, by engine and lane.",
		Buckets:   []float64{0.1, 0.5, 1, 5, 15, 30, 60, 120, 300},
	}, []string{"engine", "lane"})

	// GitMirrorRequests counts mirror lookups by engine and outcome (hit, miss, error).
	GitMirrorRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "hibou",
		Name:      "git_mirror_requests_total",
		Help:      "Shared git mirror lookups by engine and outcome.",
	}, []string{"engine", "outcome"})

	// GitMirrorLockWait records time spent waiting on mirror locks/population by engine.
	GitMirrorLockWait = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "hibou",
		Name:      "git_mirror_lock_wait_seconds",
		Help:      "Time spent acquiring/populating the shared git mirror, by engine.",
		Buckets:   []float64{0.005, 0.025, 0.1, 0.5, 1, 5, 15, 30, 60},
	}, []string{"engine"})

	// GitMirrorUsageBytes tracks current bytes stored in the pod's shared mirror cache.
	GitMirrorUsageBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "hibou",
		Name:      "git_mirror_usage_bytes",
		Help:      "Current bytes occupied by the pod's shared git mirror cache.",
	})

	// WorkerScratchHighWaterBytes tracks the observed peak scratch usage on the pod.
	WorkerScratchHighWaterBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "hibou",
		Name:      "worker_scratch_high_water_bytes",
		Help:      "Observed high-water mark of mirror + reserved scratch bytes on this worker.",
	})
)

func init() {
	prometheus.MustRegister(
		ScansTotal,
		ScanDuration,
		CacheHits,
		CacheMisses,
		WebSocketConnections,
		NotificationDeliveries,
		UploadsTotal,
		SecretScansTotal,
		SecretScanDuration,
		ForgeUnconfinedRepositories,
		WorkerJobDuration,
		WorkerQueueWait,
		GitMirrorRequests,
		GitMirrorLockWait,
		GitMirrorUsageBytes,
		WorkerScratchHighWaterBytes,
	)
}
