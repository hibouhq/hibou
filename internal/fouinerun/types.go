package fouinerun

type RunConfig struct {
	BinaryPath   string
	RulePackPath string
	SourceDir    string
	CacheDir     string
	ScratchDir   string
	Jobs         int
	MaxMemory    string
	NoRepoRules  bool
}

type RunResult struct {
	SARIF  []byte
	Stderr string
}
