package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/advisory"
	"github.com/hibouhq/hibou/internal/store/dbgen"
	"github.com/hibouhq/hibou/internal/versioncmp"
)

// A repository-level record is stored as exact-version ranges. When the
// reviewed advisory for the same CVE arrives, it lands on the same advisory
// row and its range replaces the tag list.
func TestGitRangeAdvisoryIsReplacedByTheReviewedRecord(t *testing.T) {
	srv, _, _, _ := newDiscoveryTestServer(t)
	ctx := context.Background()
	ingester := advisory.NewIngester(srv.queries, srv.log)
	suffix := uuid.NewString()[:8]
	pkg := "undici-" + suffix
	cve := "CVE-2099-" + suffixDigits(suffix)
	ghsa := "GHSA-test-" + suffix

	exact := func(v string) advisory.AffectedRange {
		return advisory.AffectedRange{Ecosystem: "npm", PackageName: pkg, Introduced: v, LastAffected: v, Source: "osv"}
	}
	affected := func(version string) (bool, int) {
		t.Helper()
		ranges, err := srv.queries.ListAffectedRangesByPackage(ctx, dbgen.ListAffectedRangesByPackageParams{Ecosystem: "npm", PackageName: pkg})
		if err != nil {
			t.Fatalf("ListAffectedRangesByPackage: %v", err)
		}
		hit := false
		for _, r := range ranges {
			in, err := versioncmp.InRange("npm", version, r.Introduced, r.Fixed, r.LastAffected)
			if err != nil {
				t.Fatalf("InRange: %v", err)
			}
			hit = hit || in
		}
		return hit, len(ranges)
	}

	first, err := ingester.Ingest(ctx, "osv", []advisory.IngestResult{{
		ProviderID:     cve,
		Aliases:        []string{ghsa},
		Title:          "filed against the repository",
		RawData:        json.RawMessage(`{}`),
		AffectedRanges: []advisory.AffectedRange{exact("7.30.0"), exact("7.30.1"), exact("8.12.3")},
	}})
	if err != nil {
		t.Fatalf("ingest git-range record: %v", err)
	}
	t.Cleanup(func() {
		_, _ = srv.db.ExecContext(context.Background(), `DELETE FROM advisories WHERE id = $1`, first[cve])
	})
	for version, want := range map[string]bool{"7.30.1": true, "8.12.3": true, "7.30.2": false, "7.29.0": false, "6.29.1": false} {
		if got, _ := affected(version); got != want {
			t.Errorf("tag list: %s affected = %v, want %v", version, got, want)
		}
	}

	second, err := ingester.Ingest(ctx, "osv", []advisory.IngestResult{{
		ProviderID: ghsa,
		Aliases:    []string{cve},
		Title:      "reviewed",
		RawData:    json.RawMessage(`{}`),
		AffectedRanges: []advisory.AffectedRange{
			{Ecosystem: "npm", PackageName: pkg, Introduced: "7.0.0", Fixed: "7.30.2", Source: "osv"},
			{Ecosystem: "npm", PackageName: pkg, Introduced: "8.0.0", Fixed: "8.12.4", Source: "osv"},
		},
	}})
	if err != nil {
		t.Fatalf("ingest reviewed record: %v", err)
	}
	if second[ghsa] != first[cve] {
		t.Fatalf("reviewed record created advisory %s, want the git-range record's %s", second[ghsa], first[cve])
	}
	if _, count := affected("7.30.1"); count != 2 {
		t.Fatalf("ranges after review = %d, want the 2 reviewed ranges only", count)
	}
	for version, want := range map[string]bool{"7.30.1": true, "8.12.3": true, "7.29.0": true, "7.30.2": false, "6.29.1": false} {
		if got, _ := affected(version); got != want {
			t.Errorf("reviewed: %s affected = %v, want %v", version, got, want)
		}
	}
}

func suffixDigits(hex string) string {
	out := make([]byte, 0, len(hex))
	for i := 0; i < len(hex); i++ {
		out = append(out, '0'+hex[i]%10)
	}
	return string(out)
}
