package scorecard

const (
	HealthSettingKey = "scorecard_last_sync"
	CursorSettingKey = "scorecard_sync_cursor"
	BudgetSettingKey = "scorecard_daily_budget"
)

type Health struct {
	At              string `json:"at"`
	SucceededAt     string `json:"succeeded_at,omitempty"`
	DurationMillis  int64  `json:"duration_ms,omitempty"`
	Candidates      int    `json:"candidates,omitempty"`
	Unsupported     int    `json:"unsupported,omitempty"`
	LookedUp        int    `json:"looked_up,omitempty"`
	NotFound        int    `json:"not_found,omitempty"`
	Deferred        int    `json:"deferred,omitempty"`
	Stored          int64  `json:"stored,omitempty"`
	Budget          int    `json:"budget,omitempty"`
	BudgetUsed      int    `json:"budget_used,omitempty"`
	Error           string `json:"error,omitempty"`
	FailingSince    string `json:"failing_since,omitempty"`
	IntervalSeconds int    `json:"interval_seconds,omitempty"`
	URL             string `json:"url,omitempty"`
}
