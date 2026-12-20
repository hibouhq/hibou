package fouinerun

type RunConfig struct {
	BinaryPath       string
	RulePackPath     string
	SourceDir        string
	CacheDir         string
	ScratchDir       string
	Jobs             int
	MaxMemory        string
	NoRepoRules      bool
	ExcludePaths     []string
	ExcludeRustTests bool
}

type RunResult struct {
	SARIF  []byte
	Stderr string
}

type VerifyConfig struct {
	BinaryPath    string
	RuntimeBytes  []byte
	TestsBytes    []byte
	ScratchDir    string
	MinAssertions int
	MaxMemory     string
}

type VerifyResult struct {
	Passed          bool
	Incomplete      bool
	RulesChecked    int
	AssertionsTotal int
	AssertionsPass  int
	Diagnostics     string
}
