package changes

// ChangesParams requests a pre-commit or branch delta across `uncommitted`,
// `staged`, or `branch` scopes (ADR-069 §6).
type ChangesParams struct {
	Root                  string   `json:"root,omitempty"`
	Scope                 string   `json:"scope,omitempty"`
	Paths                 []string `json:"paths,omitempty"`
	BaseRef               string   `json:"baseRef,omitempty"`
	DefaultBranch         string   `json:"defaultBranch,omitempty"`
	IncludeUnchangedCount *bool    `json:"includeUnchangedCount,omitempty"`
	AllFiles              *bool    `json:"allFiles,omitempty"`
}

// LspPosition is a 0-based UTF-16 LSP position.
type LspPosition struct {
	Line      int `json:"line"`
	Character int `json:"character"`
}

// LspRange is a 0-based LSP range.
type LspRange struct {
	Start LspPosition `json:"start"`
	End   LspPosition `json:"end"`
}

// CWE identifies a CWE weakness on a finding.
type CWE struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// FlowHop is one step of a multi-hop taint or IaC provenance trace.
type FlowHop struct {
	URI     string `json:"uri,omitempty"`
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message,omitempty"`
}

// DomainSummary reports per-domain delta outcome without masking unevaluated domains.
type DomainSummary struct {
	Domain string `json:"domain"`
	State  string `json:"state"` // clean | added | fixed | unverified | not_evaluated | stale
	Added  int    `json:"added"`
	Fixed  int    `json:"fixed"`
	Note   string `json:"note,omitempty"`
}

// ChangeFinding extends PanelFinding with pre-commit delta metadata (ADR-069 §6.A).
type ChangeFinding struct {
	Fingerprint       string    `json:"fingerprint"`
	MatchBasedID      string    `json:"matchBasedId,omitempty"`
	Root              string    `json:"root,omitempty"`
	Title             string    `json:"title"`
	Severity          string    `json:"severity"`
	Status            string    `json:"status"`
	Accepted          bool      `json:"accepted"`
	Type              string    `json:"type"`
	Category          string    `json:"category,omitempty"`
	Origin            string    `json:"origin,omitempty"`     // local | server | merged
	Provenance        string    `json:"provenance,omitempty"` // legacy alias
	Rule              string    `json:"rule,omitempty"`
	RuleID            string    `json:"ruleId,omitempty"`
	Scanner           string    `json:"scanner,omitempty"`
	Component         string    `json:"component,omitempty"`
	Package           string    `json:"package,omitempty"`
	Version           string    `json:"version,omitempty"`
	AdvisoryID        string    `json:"advisoryId,omitempty"`
	Path              string    `json:"path,omitempty"`
	URI               string    `json:"uri,omitempty"`
	Range             LspRange  `json:"range"`
	BaselinePath      string    `json:"baselinePath,omitempty"`
	BaselineRange     *LspRange `json:"baselineRange,omitempty"`
	Edited            bool      `json:"edited,omitempty"`
	KEV               bool      `json:"kev,omitempty"`
	Presence          string    `json:"presence,omitempty"`
	History           bool      `json:"history,omitempty"`
	Commit            string    `json:"commit,omitempty"`
	CWEs              []CWE     `json:"cwes,omitempty"`
	CodeFlow          []FlowHop `json:"codeFlow,omitempty"`
	CVSS              *float64  `json:"cvss,omitempty"`
	CVSSVersion       string    `json:"cvssVersion,omitempty"`
	EPSS              *float64  `json:"epss,omitempty"`
	EPSSPercentile    *float64  `json:"epssPercentile,omitempty"`
	WebURL            string    `json:"webUrl"`
	Delta             string    `json:"delta"`      // added | fixed | unverified
	Confidence        string    `json:"confidence"` // verified_local | manifest_diff | unverified
	Resolution        string    `json:"resolution,omitempty"`
	Reason            string    `json:"reason,omitempty"`
	Blocking          bool      `json:"blocking"`
	PreviousVersion   string    `json:"previousVersion,omitempty"`
	FixedByVersion    string    `json:"fixedByVersion,omitempty"`
	LicenseTransition string    `json:"licenseTransition,omitempty"`
	CooldownUntil     string    `json:"cooldownUntil,omitempty"`
}

// ChangesResult is the shared delta contract for `hibou/changes`, `fouine/changes`,
// `hibou diff --format json`, and `fouine diff --format json`.
type ChangesResult struct {
	Root           string          `json:"root"`
	Scope          string          `json:"scope"`
	BaseRef        string          `json:"baseRef"`
	BaseCommit     string          `json:"baseCommit,omitempty"`
	HeadCommit     string          `json:"headCommit,omitempty"`
	ChangedFiles   int             `json:"changedFiles"`
	UnstagedFiles  int             `json:"unstagedFiles"`
	ConfigModified bool            `json:"configModified"`
	Truncated      bool            `json:"truncated"`
	Stale          bool            `json:"stale"`
	Domains        []DomainSummary `json:"domains"`
	Added          []ChangeFinding `json:"added"`
	Fixed          []ChangeFinding `json:"fixed"`
	Unverified     []ChangeFinding `json:"unverified"`
	UnchangedCount int             `json:"unchangedCount"`
	Error          string          `json:"error"`
}

// ServerFinding is a pre-mapped snapshot finding supplied by `hibou lsp` / `hibou diff`
// for in-place enrichment and ADR-034 unverified attribution.
type ServerFinding struct {
	Fingerprint    string
	Title          string
	Severity       string
	Status         string
	Accepted       bool
	Type           string
	RuleID         string
	Scanner        string
	Path           string
	URI            string
	Range          LspRange
	EditedInScope  bool
	HistoryOnly    bool
	Commit         string
	KEV            bool
	Presence       string
	CWEs           []CWE
	CVSS           *float64
	CVSSVersion    string
	EPSS           *float64
	EPSSPercentile *float64
	WebURL         string
}

// ServerEnrichOptions controls Connected Mode enrichment of local Fouine deltas.
type ServerEnrichOptions struct {
	Root           string
	ShowSuppressed bool
	ServerFindings []ServerFinding
	ChangedPaths   map[string]bool
}
