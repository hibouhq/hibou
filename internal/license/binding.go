package license

// Binding identifies a package occurrence, never an authorization to contact
// an upstream. Origin is a logical identifier, never a URL from a lockfile.
type Binding struct {
	Origin     string `json:"origin"`
	Integrity  string `json:"integrity,omitempty"`
	Commit     string `json:"commit,omitempty"`
	Path       string `json:"path,omitempty"`
	Repository string `json:"repository,omitempty"`
}

type Declaration struct {
	Binding Binding  `json:"binding"`
	Raw     []string `json:"raw,omitempty"`
	Source  string   `json:"source"`
}
