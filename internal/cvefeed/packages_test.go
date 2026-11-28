package cvefeed

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hibouhq/hibou/internal/versioncmp"
)

func decodePackages(t *testing.T, entries string) Projection {
	t.Helper()
	doc := `{"cveMetadata":{"cveId":"CVE-2026-1","state":"PUBLISHED"},
		"containers":{"cna":{"affected":[` + entries + `]}}}`
	got, err := Decode([]byte(doc))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return got
}

func TestDecodeUndiciPackageBoundaries(t *testing.T) {
	got := decodePackages(t, `{"vendor":"nodejs","product":"undici","packageURL":"pkg:npm/undici",
		"defaultStatus":"unaffected","versions":[
		{"version":"7.0.0","lessThan":"7.30.2","versionType":"semver","status":"affected"},
		{"version":"8.0.0","lessThan":"8.12.4","versionType":"semver","status":"affected"},
		{"version":"7.30.2","status":"unaffected"},
		{"version":"8.12.4","status":"unaffected"}]}`)
	if len(got.Packages) != 1 || len(got.PackageErrors) != 0 {
		t.Fatalf("packages = %+v, errors = %v", got.Packages, got.PackageErrors)
	}
	pkg := got.Packages[0]
	want := AffectedPackage{
		Purl: "pkg:npm/undici", Ecosystem: "npm", Name: "undici",
		Ranges: []VersionRange{
			{Introduced: "7.0.0", Fixed: "7.30.2"},
			{Introduced: "8.0.0", Fixed: "8.12.4"},
		},
	}
	if !reflect.DeepEqual(pkg, want) {
		t.Fatalf("package = %+v, want %+v", pkg, want)
	}
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"6.99.0", false}, {"7.0.0", true}, {"7.30.1", true},
		{"7.30.2", false}, {"7.99.0", false}, {"8.0.0", true},
		{"8.12.3", true}, {"8.12.4", false}, {"9.0.0", false},
	} {
		t.Run(tc.version, func(t *testing.T) {
			found := false
			for _, r := range pkg.Ranges {
				matches, err := versioncmp.InRange(pkg.Ecosystem, tc.version, r.Introduced, r.Fixed, r.LastAffected)
				if err != nil {
					t.Fatal(err)
				}
				found = found || matches
			}
			if found != tc.want {
				t.Errorf("affected = %v, want %v", found, tc.want)
			}
		})
	}
}

func TestPackageCoordinatesKeepEntryRangesAndManualProducts(t *testing.T) {
	got := decodePackages(t, `{"product":"manual widget","versions":[
			{"version":"99.0","lessThan":"100.0","status":"affected"}]},
		{"product":"scoped widget","packageURL":"pkg:npm/%40acme/widget@2.0.0","versions":[
			{"version":"1.0.0","lessThanOrEqual":"1.9.0","versionType":"semver","status":"affected"}]},
		{"product":"grouped widget","packageURL":"pkg:maven/org.acme/widget@5.0","versions":[
			{"version":"5.0","status":"affected"}]}`)
	if len(got.Affected) != 3 || len(got.Packages) != 2 || len(got.PackageErrors) != 0 {
		t.Fatalf("projection = %+v", got)
	}
	want := []AffectedPackage{
		{
			Purl: "pkg:npm/%40acme/widget", Ecosystem: "npm", Name: "@acme/widget",
			Ranges: []VersionRange{{Introduced: "1.0.0", LastAffected: "1.9.0"}},
		},
		{
			Purl: "pkg:maven/org.acme/widget", Ecosystem: "maven", Name: "org.acme:widget",
			Ranges: []VersionRange{{Introduced: "5.0", LastAffected: "5.0"}},
		},
	}
	if !reflect.DeepEqual(got.Packages, want) {
		t.Fatalf("packages = %+v, want %+v", got.Packages, want)
	}
	for _, tc := range []struct {
		version string
		want    bool
	}{{"0.9.9", false}, {"1.0.0", true}, {"1.9.0", true}, {"1.9.1", false}} {
		r := got.Packages[0].Ranges[0]
		matches, err := versioncmp.InRange("npm", tc.version, r.Introduced, r.Fixed, r.LastAffected)
		if err != nil || matches != tc.want {
			t.Errorf("inclusive range at %s = %v, %v; want %v", tc.version, matches, err, tc.want)
		}
	}
}

func TestPackageEcosystemAndScopedNameMappings(t *testing.T) {
	for _, tc := range []struct {
		purl, ecosystem, name, version string
	}{
		{"pkg:golang/example.com/team/module@v1.0.0", "go", "example.com/team/module", "1.0.0"},
		{"pkg:pypi/Django@4.0", "pypi", "django", "4.0"},
		{"pkg:cargo/widget@1.0.0", "cargo", "widget", "1.0.0"},
	} {
		t.Run(tc.ecosystem, func(t *testing.T) {
			got := decodePackages(t, `{"packageURL":"`+tc.purl+`","versions":[
				{"version":"`+tc.version+`","status":"affected"}]}`)
			if len(got.Packages) != 1 {
				t.Fatalf("projection = %+v", got)
			}
			pkg := got.Packages[0]
			if pkg.Ecosystem != tc.ecosystem || pkg.Name != tc.name || pkg.Error != "" || len(pkg.Ranges) != 1 {
				t.Errorf("package = %+v", pkg)
			}
			if strings.HasSuffix(pkg.Purl, "@"+tc.version) {
				t.Errorf("version retained in %q", pkg.Purl)
			}
		})
	}
}

func TestMalformedPackageCoordinatesDoNotInventIdentity(t *testing.T) {
	got := decodePackages(t, `{"vendor":"npm","product":"undici","packageURL":"https://www.npmjs.com/package/undici",
			"versions":[{"version":"1.0.0","status":"affected"}]},
		{"product":"bad escape","packageURL":"pkg:npm/%ZZ","versions":[{"version":"2.0.0","status":"affected"}]},
		{"product":"missing name","packageURL":"pkg:npm/"},
		{"product":"empty coordinate","packageURL":""},
		{"product":"invalid decoded name","packageURL":"pkg:npm/one%2Ftwo"},
		{"product":"whitespace","packageURL":" "},
		{"vendor":"npm","product":"undici","versions":[{"version":"3.0.0","status":"affected"}]},
		{"packageURL":"pkg:npm/valid","versions":[{"version":"4.0.0","status":"affected"}]}`)
	if len(got.PackageErrors) != 6 || len(got.Packages) != 1 || got.Packages[0].Name != "valid" {
		t.Fatalf("packages = %+v, errors = %v", got.Packages, got.PackageErrors)
	}
	if len(got.Affected) != 3 {
		t.Fatalf("manual products changed: %+v", got.Affected)
	}
}

func TestPackageUnsupportedEcosystemRetainsCoordinate(t *testing.T) {
	got := decodePackages(t, `{"packageURL":"pkg:generic/widget","versions":[
		{"version":"1.0.0","status":"affected"}]}`)
	if len(got.Packages) != 1 || len(got.PackageErrors) != 0 {
		t.Fatalf("projection = %+v", got)
	}
	pkg := got.Packages[0]
	if pkg.Purl != "pkg:generic/widget" || pkg.Ecosystem != "generic" || pkg.Name != "widget" ||
		!strings.Contains(pkg.Error, "ecosystem") || len(pkg.Ranges) != 0 {
		t.Fatalf("unsupported package did not retain identity and fail closed: %+v", pkg)
	}
}

func TestPackageUnaffectedIntervalsDoNotExpandAffectedRanges(t *testing.T) {
	got := decodePackages(t, `{"packageURL":"pkg:npm/widget","versions":[
		{"version":"1.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected"},
		{"version":"2.0.0","lessThan":"3.0.0","versionType":"semver","status":"unaffected"}]}`)
	want := []VersionRange{{Introduced: "1.0.0", Fixed: "2.0.0"}}
	if len(got.Packages) != 1 || got.Packages[0].Error != "" || !reflect.DeepEqual(got.Packages[0].Ranges, want) {
		t.Fatalf("projection = %+v", got)
	}
}

func TestUnsupportedPackageSemanticsRetainIdentityWithError(t *testing.T) {
	for _, tc := range []struct {
		name, entry, errorContains string
	}{
		{"default affected", `"defaultStatus":"affected","versions":[{"version":"1.0.0","status":"unaffected"}]`, "defaultStatus"},
		{"changes", `"versions":[{"version":"1.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected","changes":[{"at":"1.5.0","status":"unaffected"}]}]`, "changes"},
		{"custom ordering", `"versions":[{"version":"1.0.0","lessThan":"2.0.0","versionType":"custom","status":"affected"}]`, "versionType"},
		{"missing ordering", `"versions":[{"version":"1.0.0","lessThan":"2.0.0","status":"affected"}]`, "versionType"},
		{"ordering mismatch", `"versions":[{"version":"1.0.0","lessThan":"2.0.0","versionType":"maven","status":"affected"}]`, "versionType"},
		{"unknown status", `"versions":[{"version":"1.0.0","status":"unknown"}]`, "status"},
		{"unaffected exception", `"versions":[{"version":"1.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected"},{"version":"1.5.0","status":"unaffected"}]`, "exception"},
		{"inclusive exception", `"versions":[{"version":"1.0.0","lessThanOrEqual":"2.0.0","versionType":"semver","status":"affected"},{"version":"2.0.0","status":"unaffected"}]`, "exception"},
		{"wildcard", `"versions":[{"version":"*","status":"affected"}]`, "version"},
		{"wildcard upper", `"versions":[{"version":"1.0.0","lessThan":"*","versionType":"semver","status":"affected"}]`, "version"},
		{"invalid version", `"versions":[{"version":">=1.0.0","status":"affected"}]`, "version"},
		{"missing version", `"versions":[{"version":"","status":"affected"}]`, "version"},
		{"reversed interval", `"versions":[{"version":"2.0.0","lessThan":"1.0.0","versionType":"semver","status":"affected"}]`, "interval"},
		{"empty interval", `"versions":[{"version":"1.0.0","lessThan":"1.0.0","versionType":"semver","status":"affected"}]`, "interval"},
		{"conflicting bounds", `"versions":[{"version":"1.0.0","lessThan":"2.0.0","lessThanOrEqual":"2.0.0","versionType":"semver","status":"affected"}]`, "bounds"},
		{"partial applicability", `"versions":[{"version":"1.0.0","status":"affected"},{"version":"2.0.0","versionType":"custom","status":"affected"}]`, "versionType"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := decodePackages(t, `{"product":"undici","packageURL":"pkg:npm/undici",`+tc.entry+`}`)
			if len(got.Packages) != 1 || len(got.PackageErrors) != 0 {
				t.Fatalf("projection = %+v", got)
			}

			pkg := got.Packages[0]
			if pkg.Purl != "pkg:npm/undici" || pkg.Name != "undici" || pkg.Ecosystem != "npm" {
				t.Errorf("identity lost: %+v", pkg)
			}
			if !strings.Contains(pkg.Error, tc.errorContains) || len(pkg.Ranges) != 0 {
				t.Errorf("package did not fail closed: %+v", pkg)
			}
		})
	}
}

func TestPackageConditionalAndUnknownApplicabilityFailsClosed(t *testing.T) {
	const versions = `"versions":[{"version":"1.0.0","status":"affected"}]`
	for _, tc := range []struct {
		name, purl, entry string
		wantError         bool
		wantProducts      int
	}{
		{"platforms", "pkg:npm/widget", `"platforms":["linux"],` + versions, true, 1},
		{"modules", "pkg:npm/widget", `"modules":["optional"],` + versions, true, 1},
		{"files", "pkg:npm/widget", `"programFiles":["widget.js"],` + versions, true, 1},
		{"routines", "pkg:npm/widget", `"programRoutines":[{"name":"parse"}],` + versions, true, 1},
		{"qualifier", "pkg:npm/widget?arch=x86_64", versions, true, 1},
		{"subpath", "pkg:npm/widget#lib/parser", versions, true, 1},
		{"empty conditions", "pkg:npm/widget", `"platforms":[],"modules":[],"programFiles":[],"programRoutines":[],` + versions, false, 1},
		{"unknown without ranges", "pkg:npm/widget", `"defaultStatus":"unknown","versions":[]`, true, 0},
		{"unspecified without ranges", "pkg:npm/widget", `"versions":[]`, true, 0},
		{"unknown with unaffected point", "pkg:npm/widget", `"defaultStatus":"unknown","versions":[{"version":"1.0.0","status":"unaffected"}]`, true, 0},
		{"explicitly unaffected", "pkg:npm/widget", `"defaultStatus":"unaffected","versions":[]`, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := decodePackages(t, `{"product":"widget","packageURL":"`+tc.purl+`",`+tc.entry+`}`)
			if len(got.Packages) != 1 || len(got.PackageErrors) != 0 || len(got.Affected) != tc.wantProducts {
				t.Fatalf("projection = %+v", got)
			}
			pkg := got.Packages[0]
			if pkg.Purl != tc.purl || pkg.Name != "widget" || pkg.Ecosystem != "npm" {
				t.Errorf("identity lost: %+v", pkg)
			}
			if (pkg.Error != "") != tc.wantError || (tc.wantError && len(pkg.Ranges) != 0) {
				t.Errorf("package applicability = %+v, want error %v", pkg, tc.wantError)
			}
		})
	}
}
