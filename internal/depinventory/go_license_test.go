package depinventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/sbom"
)

func TestGoModuleLicenseBinding(t *testing.T) {
	digest := "h1:" + strings.Repeat("A", 43) + "="
	const mod = "module example.org/app\n\ngo 1.22\nrequire example.org/Lib v1.2.3\n"
	sum := "example.org/Lib v1.2.3 " + digest + "\n"
	for _, tc := range []struct {
		name, extra, sums, work string
		want                    bool
	}{
		{"exact", "", sum, "", true},
		{"manifest", "", "example.org/Lib v1.2.3/go.mod " + digest + "\n", "", false},
		{"old", "", strings.Replace(sum, "1.2.3", "1.2.2", 1), "", false},
		{"conflict", "", sum + strings.Replace(sum, "h1:A", "h1:B", 1), "", false},
		{"replacement", "replace example.org/Lib => ./local\n", sum, "", false},
		{"workspace", "", sum, "go 1.22\nuse .\nreplace example.org/Lib => ./local\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for file, content := range map[string]string{"go.mod": mod + tc.extra, "go.sum": tc.sums, "go.work": tc.work} {
				if content == "" {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			inv, err := Extract(t.Context(), dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			data, err := ToCycloneDX(inv, "fixture", "1", time.Unix(0, 0))
			if err != nil {
				t.Fatal(err)
			}
			comps, _, _, _, err := sbom.ParseCycloneDXJSONGraph(data)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, c := range comps {
				for _, claim := range c.LicenseClaims {
					if b := claim.Binding; b != nil && b.Origin == "go" {
						found = true
						if b.Integrity != digest || !licenseresolve.ValidPublicBinding(c.PURL, *b) {
							t.Fatalf("invalid Go binding %+v", c)
						}
					}
				}
			}
			if found != tc.want {
				t.Fatalf("got %+v", inv.Components)
			}
		})
	}
}
