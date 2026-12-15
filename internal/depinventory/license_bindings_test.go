package depinventory

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/sbom"
)

func TestGitBindingValidation(t *testing.T) {
	t.Parallel()
	validSHA := "0123456789abcdef0123456789abcdef01234567"
	cases := []struct {
		name   string
		source string
		want   license.Binding
	}{
		{
			name:   "valid github commit",
			source: "git+https://github.com/acme/crate.git#" + validSHA,
			want:   license.Binding{Origin: "github.com", Repository: "acme/crate", Commit: validSHA},
		},
		{
			name:   "rejects credentials",
			source: "git+https://user:secret@github.com/acme/crate.git#" + validSHA,
			want:   license.Binding{Origin: "private"},
		},
		{
			name:   "rejects short commit",
			source: "git+https://github.com/acme/crate.git#012345",
			want:   license.Binding{Origin: "private"},
		},
		{
			name:   "rejects non-github host",
			source: "git+https://gitlab.example.com/acme/crate.git#" + validSHA,
			want:   license.Binding{Origin: "private"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := license.Binding{Origin: "private"}
			gitBinding(&b, tc.source)
			if b != tc.want {
				t.Fatalf("gitBinding(%q) = %+v, want %+v", tc.source, b, tc.want)
			}
		})
	}
}

func TestLockDeclarationsAndCycloneDXRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cargoSHA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	gitSHA := "0123456789abcdef0123456789abcdef01234567"
	cargoLock := `version = 3

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "` + cargoSHA + `"

[[package]]
name = "internal-git"
version = "0.2.0"
source = "git+https://github.com/acme/internal-git.git#` + gitSHA + `"

[[package]]
name = "local-path"
version = "0.1.0"
`
	if err := os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte(cargoLock), 0o600); err != nil {
		t.Fatal(err)
	}

	pkgLock := `{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/shared": {
      "version": "1.2.3",
      "resolved": "https://registry.npmjs.org/shared/-/shared-1.2.3.tgz",
      "integrity": "sha512-public==",
      "license": "MIT"
    },
    "node_modules/other/node_modules/shared": {
      "name": "shared",
      "version": "1.2.3",
      "resolved": "https://npm.internal.example/shared/-/shared-1.2.3.tgz",
      "integrity": "sha512-private==",
      "license": "SEE LICENSE IN LICENSE.txt"
    }
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(pkgLock), 0o600); err != nil {
		t.Fatal(err)
	}

	components := []Component{
		{Purl: "pkg:cargo/serde@1.0.219", Name: "serde", Version: "1.0.219", Ecosystem: "cargo", Path: "Cargo.lock", Relationship: RelationshipDirect},
		{Purl: "pkg:cargo/internal-git@0.2.0", Name: "internal-git", Version: "0.2.0", Ecosystem: "cargo", Path: "Cargo.lock", Relationship: RelationshipDirect},
		{Purl: "pkg:cargo/local-path@0.1.0", Name: "local-path", Version: "0.1.0", Ecosystem: "cargo", Path: "Cargo.lock", Relationship: RelationshipDirect},
		{Purl: "pkg:npm/shared@1.2.3", Name: "shared", Version: "1.2.3", Ecosystem: "npm", Path: "package-lock.json", Relationship: RelationshipDirect},
	}
	addLockDeclarations(dir, components, DefaultMaxFileSize)

	if len(components[0].Declarations) != 1 || components[0].Declarations[0].Binding.Origin != "crates.io" || components[0].Declarations[0].Binding.Integrity != cargoSHA {
		t.Fatalf("crates.io declaration = %+v", components[0].Declarations)
	}
	if len(components[1].Declarations) != 1 || components[1].Declarations[0].Binding.Origin != "github.com" || components[1].Declarations[0].Binding.Commit != gitSHA || components[1].Declarations[0].Binding.Repository != "acme/internal-git" {
		t.Fatalf("git declaration = %+v", components[1].Declarations)
	}
	if len(components[2].Declarations) != 0 {
		t.Fatalf("path package without checksum got declaration: %+v", components[2].Declarations)
	}
	if len(components[3].Declarations) != 2 {
		t.Fatalf("expected 2 distinct npm bindings for nested duplicate, got %+v", components[3].Declarations)
	}

	inv := &Inventory{
		Components: components,
	}
	cdx, err := ToCycloneDX(inv, "app", "test", time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatalf("ToCycloneDX: %v", err)
	}
	parsed, _, _, _, err := sbom.ParseCycloneDXJSONGraph(cdx)
	if err != nil {
		t.Fatalf("ParseCycloneDXJSONGraph: %v", err)
	}
	byPurl := map[string]sbom.ParsedComponent{}
	for _, c := range parsed {
		byPurl[c.PURL] = c
	}
	shared := byPurl["pkg:npm/shared@1.2.3"]
	if len(shared.LicenseClaims) != 2 {
		t.Fatalf("round-tripped npm claims = %d, want 2: %+v", len(shared.LicenseClaims), shared.LicenseClaims)
	}
	origins := []string{shared.LicenseClaims[0].Binding.Origin, shared.LicenseClaims[1].Binding.Origin}
	slices.Sort(origins)
	if !slices.Equal(origins, []string{"private", "registry.npmjs.org"}) {
		t.Fatalf("round-tripped npm origins = %v, want [private registry.npmjs.org]", origins)
	}
	serde := byPurl["pkg:cargo/serde@1.0.219"]
	if len(serde.LicenseClaims) != 1 || serde.LicenseClaims[0].Binding == nil || serde.LicenseClaims[0].Binding.Integrity != cargoSHA {
		t.Fatalf("round-tripped cargo claim = %+v", serde.LicenseClaims)
	}
}
