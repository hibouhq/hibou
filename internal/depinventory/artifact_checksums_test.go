package depinventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/licenseclassifier/v2/assets"

	"github.com/hibouhq/hibou/internal/sbom"
)

func TestArtifactChecksumsThroughInventory(t *testing.T) {
	sha := strings.Repeat("a", 64)
	sri := strings.Repeat("A", 86) + "=="
	for _, tc := range []struct{ file, content, origin, digest string }{
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-" + sri + "}\nsnapshots:\n  lodash@4.17.21: {}\n", "registry.npmjs.org", "sha512-" + sri},
		{"yarn.lock", "# yarn lockfile v1\n\nlodash@^4.17.21:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz\"\n  integrity sha512-" + sri + "\n", "registry.npmjs.org", "sha512-" + sri},
		{"uv.lock", `version = 1
[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
wheels = [{url="https://files.pythonhosted.org/example.whl", hash="sha256:` + sha + `"}]
`, "pypi", sha},
		{"poetry.lock", `[[package]]
name = "requests"
version = "2.32.3"
files = [{file="requests.whl", hash="sha256:` + sha + `"}]
[metadata]
lock-version = "2.0"
`, "pypi", sha},
		{"Pipfile.lock", `{"_meta":{"sources":[{"name":"pypi","url":"https://pypi.org/simple"}]},"default":{"requests":{"version":"==2.32.3","hashes":["sha256:` + sha + `"]}}}`, "pypi", sha},
		{"requirements.txt", "requests==2.32.3 --hash=sha256:" + sha + "\n", "pypi", sha},
		{"packages.lock.json", `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3","contentHash":"` + sri + `"}}}}`, "nuget", "sha512-" + sri},
		{"gradle/verification-metadata.xml", `<verification-metadata><components><component group="junit" name="junit" version="4.13.2"><artifact name="junit-4.13.2.jar"><sha256 value="` + sha + `"/></artifact></component></components></verification-metadata>`, "maven", sha},
		{"Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.2.1)\n\nCHECKSUMS\n  rake (13.2.1) sha256=" + sha + "\n", "rubygems", sha},
	} {
		t.Run(tc.file, func(t *testing.T) {
			if !IsManifestPath(tc.file) {
				t.Fatal("missing sparse checkout selector")
			}
			root := t.TempDir()
			file := filepath.Join(root, tc.file)
			if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			inv, err := Extract(t.Context(), root, Options{})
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
			for _, c := range comps {
				for _, claim := range c.LicenseClaims {
					if b := claim.Binding; b != nil && b.Origin == tc.origin && b.Integrity == tc.digest {
						return
					}
				}
			}
			t.Fatalf("missing digest, components=%+v errors=%v", inv.Components, inv.FileErrors)
		})
	}
}

func TestVendorLicenseRequiresExactModule(t *testing.T) {
	root := t.TempDir()
	text, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string]string{
		"go.mod":                         "module example.org/app\n\ngo 1.22\nrequire example.org/lib v1.2.3\n",
		"vendor/modules.txt":             "# example.org/lib v1.2.3\n## explicit\nexample.org/lib\n",
		"vendor/example.org/lib/LICENSE": string(text),
	} {
		if !IsExtractionPath(file) {
			t.Fatalf("missing checkout path %s", file)
		}
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	assertLicense := func(want bool) {
		t.Helper()
		inv, err := Extract(t.Context(), root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range inv.Components {
			if c.Name != "example.org/lib" {
				continue
			}
			if want && (len(c.Declarations) != 1 || c.Declarations[0].Binding.Origin != "local" || strings.Join(c.Declarations[0].Raw, ",") != "MIT") {
				t.Fatalf("declarations %+v", c)
			}
			if !want && len(c.Declarations) > 0 {
				t.Fatal("mismatched module")
			}
			return
		}
		t.Fatalf("no module %+v", inv.Components)
	}
	assertLicense(true)
	if err := os.WriteFile(filepath.Join(root, "vendor/modules.txt"), []byte("# example.org/lib v1.2.4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	assertLicense(false)
}

func TestScopedRegistryOverride(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".npmrc"), []byte("@internal:registry=https://packages.example.org\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	private := registryOverride(dir, "web/pnpm-lock.yaml")
	if !private("@internal/amber") || private("lodash") || private("@external/foo") {
		t.Fatal("incorrect registry scope")
	}
}
