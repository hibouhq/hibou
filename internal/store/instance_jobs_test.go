package store

import "testing"

func TestEnrichAdvisoryScanError(t *testing.T) {
	providers := []InstanceJobProviderRun{
		{Provider: "osv", Status: InstanceJobStatusComplete},
		{Provider: "trivy", Status: InstanceJobStatusComplete},
		{Provider: "cvelistv5", Status: InstanceJobStatusFailed, Error: "cvelistv5: feed is catching up (50441 records pending)"},
	}

	got := enrichAdvisoryScanError("1 of 3 providers failed", providers)
	want := "1 of 3 providers failed: cvelistv5: feed is catching up (50441 records pending)"
	if got != want {
		t.Fatalf("enrich generic count = %q, want %q", got, want)
	}

	allFailed := []InstanceJobProviderRun{
		{Provider: "osv", Status: InstanceJobStatusFailed, Error: "HTTP 503"},
		{Provider: "cvelistv5", Status: InstanceJobStatusFailed, Error: "cvelistv5: feed synchronization failed: context deadline exceeded"},
	}
	got = enrichAdvisoryScanError("all providers failed", allFailed)
	want = "all providers failed: osv: HTTP 503; cvelistv5: feed synchronization failed: context deadline exceeded"
	if got != want {
		t.Fatalf("enrich all failed = %q, want %q", got, want)
	}

	// Legacy cache-wrapped provider errors collapse to one provider prefix.
	legacyWrapped := []InstanceJobProviderRun{
		{Provider: "cvelistv5", Status: InstanceJobStatusFailed, Error: "cache: provider cvelistv5 unavailable: cvelistv5: feed is catching up (43020 records pending)"},
	}
	got = enrichAdvisoryScanError("1 of 3 providers failed", legacyWrapped)
	want = "1 of 3 providers failed: cvelistv5: feed is catching up (43020 records pending)"
	if got != want {
		t.Fatalf("enrich legacy wrapped = %q, want %q", got, want)
	}

	gotInit := stripRedundantProviderErrorWrapper("cvelistv5", "cache: provider cvelistv5 unavailable: provider is initializing: cvelistv5: package index has not finished its initial import")
	wantInit := "provider is initializing: package index has not finished its initial import"
	if gotInit != wantInit {
		t.Fatalf("strip legacy initializing wrapper = %q, want %q", gotInit, wantInit)
	}

	// Already-detailed errors stay untouched.
	detailed := "1 of 3 providers failed: cvelistv5: already present"
	if got := enrichAdvisoryScanError(detailed, providers); got != detailed {
		t.Fatalf("detailed error modified: got %q, want %q", got, detailed)
	}
}
