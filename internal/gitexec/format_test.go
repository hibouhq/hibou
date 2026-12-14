package gitexec

import (
	"os/exec"
	"testing"
)

func TestObjectFormat(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for _, want := range []string{"sha1", "sha256"} {
		t.Run(want, func(t *testing.T) {
			dir := t.TempDir()
			cfg := Config{Dir: dir, Home: t.TempDir(), LocalOnly: true}
			if _, err := Run(t.Context(), cfg, nil, "init", "--quiet", "--object-format="+want); err != nil {
				t.Fatalf("git init --object-format=%s: %v", want, err)
			}
			got, err := ObjectFormat(t.Context(), cfg)
			if err != nil {
				t.Fatalf("ObjectFormat: %v", err)
			}
			if got != want {
				t.Fatalf("ObjectFormat = %q, want %q", got, want)
			}
		})
	}
}
