package notices

import (
	"strings"
	"testing"

	"github.com/google/licenseclassifier/v2/assets"

	"github.com/hibouhq/hibou/internal/license"
)

func TestBuildContextContaminationGateAndCommercialOverride(t *testing.T) {
	classifier, err := NewClassifier()
	if err != nil {
		t.Fatal(err)
	}
	gplBytes, err := assets.ReadLicenseFile("License/GPL-2.0/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	lgplBytes, err := assets.ReadLicenseFile("License/LGPL-2.1/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}

	gplComp := Component{
		Purl:      "pkg:golang/github.com/example/gpl-parser@v1.2.0",
		Name:      "gpl-parser",
		Version:   "v1.2.0",
		Ecosystem: "golang",
		Module:    "cmd/agent/go.mod",
	}
	gplEvidence := map[string]Evidence{
		gplComp.Purl: StoredEvidence("cache", []string{"GPL-2.0"}, []File{
			{Path: "LICENSE", Text: "Copyright (c) 2025 Example\n\n" + string(gplBytes)},
		}),
	}

	// Draft alone must NOT render contaminated output under proprietary-distributed.
	out, err := Build(Input{
		Draft:      true,
		Components: []Component{gplComp},
		Evidence:   gplEvidence,
		Policy: &PolicyInput{
			ProductID: "agent",
			Profile:   license.ProfileProprietaryDistributed,
		},
	}, classifier, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Contaminations) != 1 || out.Rendered != "" {
		t.Fatalf("expected fail-closed empty render on contamination, got contaminations=%+v rendered=%q", out.Contaminations, out.Rendered)
	}
	if len(out.Blocking) == 0 || !strings.Contains(out.Blocking[0], "contamination:") {
		t.Fatalf("expected contamination blocking line, got %v", out.Blocking)
	}

	// AllowContaminatedPreview emits mandatory warning header.
	preview, err := Build(Input{
		Components: []Component{gplComp},
		Evidence:   gplEvidence,
		Policy: &PolicyInput{
			ProductID:                "agent",
			Profile:                  license.ProfileProprietaryDistributed,
			AllowContaminatedPreview: true,
		},
	}, classifier, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(preview.Rendered, "<!-- DO NOT DISTRIBUTE: UNRESOLVED LICENSE CONTAMINATION -->\n\n") {
		t.Fatalf("missing forensic preview header: %q (blocking=%v)", preview.Rendered, preview.Blocking)
	}

	// LicenseRef-Commercial override clears contamination without copyleft source-offer text.
	cleared, err := Build(Input{
		Components: []Component{gplComp},
		Evidence:   gplEvidence,
		Overrides: []Override{{
			Purl:      gplComp.Purl,
			License:   "LicenseRef-Commercial",
			Copyright: "Copyright (c) 2026 Example Inc. Commercial Agreement #42",
			Reason:    "Signed commercial license #42",
		}},
		Policy: &PolicyInput{
			ProductID: "agent",
			Profile:   license.ProfileProprietaryDistributed,
		},
	}, classifier, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if len(cleared.Contaminations) != 0 || len(cleared.Blocking) != 0 || cleared.Rendered == "" {
		t.Fatalf("commercial override failed to clear: contaminations=%+v blocking=%v", cleared.Contaminations, cleared.Blocking)
	}
	if strings.Contains(cleared.Rendered, "Obligations beyond attribution") || strings.Contains(cleared.Rendered, "GNU GENERAL PUBLIC LICENSE") {
		t.Fatalf("commercial override should not emit copyleft text or obligations:\n%s", cleared.Rendered)
	}

	// proprietary-network allows backend GPL, blocks browser-bundled GPL.
	mitComp := Component{Purl: "pkg:npm/web-pkg@1.0.0", Name: "web-pkg", Version: "1.0.0", Ecosystem: "npm", Module: "site/package.json", BrowserBundle: true}
	netOut, err := Build(Input{
		Components: []Component{gplComp, mitComp},
		Evidence: map[string]Evidence{
			gplComp.Purl: gplEvidence[gplComp.Purl],
			mitComp.Purl: StoredEvidence("cache", []string{"GPL-2.0"}, []File{
				{Path: "LICENSE", Text: "Copyright (c) 2025 Web\n\n" + string(gplBytes)},
			}),
		},
		Policy: &PolicyInput{
			ProductID: "cloud",
			Profile:   license.ProfileProprietaryNetwork,
		},
	}, classifier, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if len(netOut.Contaminations) != 1 || netOut.Contaminations[0].Purl != mitComp.Purl {
		t.Fatalf("expected only browser-bundled GPL to fail proprietary-network, got %+v", netOut.Contaminations)
	}

	// Unknown linkage LGPL triggers review under proprietary-distributed.
	lgplComp := Component{Purl: "pkg:golang/example.com/lgpl@v1.0.0", Name: "lgpl", Version: "v1.0.0", Ecosystem: "golang"}
	lgplOut, err := Build(Input{
		Components: []Component{lgplComp},
		Evidence: map[string]Evidence{
			lgplComp.Purl: StoredEvidence("cache", []string{"LGPL-2.1"}, []File{
				{Path: "LICENSE", Text: "Copyright (c) 2025 LGPL\n\n" + string(lgplBytes)},
			}),
		},
		Policy: &PolicyInput{Profile: license.ProfileProprietaryDistributed},
	}, classifier, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if len(lgplOut.Contaminations) != 1 || lgplOut.Contaminations[0].Outcome != license.OutcomeReview {
		t.Fatalf("expected LGPL review contamination, got %+v", lgplOut.Contaminations)
	}

	// Default DenyUnknown org policy must still allow explicit LicenseRef-Commercial,
	// whereas compound LicenseRef-Commercial AND AGPL-3.0-only must fail closed.
	defaultOrgPolicy := &license.Policy{DenyCategories: []string{"unknown"}, DenyUnknown: true}
	orgCommercial, err := Build(Input{
		Components: []Component{gplComp},
		Evidence:   gplEvidence,
		Overrides: []Override{{
			Purl:      gplComp.Purl,
			License:   "LicenseRef-Commercial",
			Copyright: "Copyright (c) 2026 Example Inc.",
			Reason:    "Commercial agreement #42",
		}},
		Policy: &PolicyInput{
			ProductID: "agent",
			Profile:   license.ProfileProprietaryDistributed,
			OrgPolicy: defaultOrgPolicy,
		},
	}, classifier, FormatMarkdown)
	if err != nil || len(orgCommercial.Contaminations) != 0 {
		t.Fatalf("commercial override rejected under default org policy: contam=%+v err=%v", orgCommercial.Contaminations, err)
	}
	smuggled, err := Build(Input{
		Components: []Component{gplComp},
		Evidence:   gplEvidence,
		Overrides: []Override{{
			Purl:    gplComp.Purl,
			License: "LicenseRef-Commercial AND AGPL-3.0-only",
			Reason:  "Attempt compound bypass",
		}},
		Policy: &PolicyInput{
			ProductID: "agent",
			Profile:   license.ProfileProprietaryDistributed,
			OrgPolicy: defaultOrgPolicy,
		},
	}, classifier, FormatMarkdown)
	if err != nil || len(smuggled.Contaminations) != 1 {
		t.Fatalf("compound commercial expression bypassed evaluation: contam=%+v err=%v", smuggled.Contaminations, err)
	}

	// GPL-3.0-only OR AGPL-3.0-only must choose GPL-3.0-only and pass proprietary-network.
	dualComp := Component{Purl: "pkg:npm/dual-copyleft@1.0.0", Name: "dual-copyleft", Version: "1.0.0", Ecosystem: "npm"}
	dualOut, err := Build(Input{
		Components: []Component{dualComp},
		Evidence: map[string]Evidence{
			dualComp.Purl: StoredEvidence("cache", []string{"GPL-3.0-only OR AGPL-3.0-only"}, []File{
				{Path: "LICENSE", Text: "Copyright (c) 2025 Dual Authors\n\n" + string(gplBytes)},
			}),
		},
		Policy: &PolicyInput{ProductID: "cloud", Profile: license.ProfileProprietaryNetwork},
	}, classifier, FormatMarkdown)
	if err != nil || len(dualOut.Contaminations) != 0 {
		t.Fatalf("dual GPL OR AGPL should pass proprietary-network: contam=%+v err=%v", dualOut.Contaminations, err)
	}
}

func TestSanitizeDiagnostic(t *testing.T) {
	dirty := "bad\x1b[31mred\x1b[0m\x1b]0;title\x07\u202Ebidi\u2066\x00ctrl\nline"
	got := SanitizeDiagnostic(dirty)
	if got != "badredbidictrlline" {
		t.Fatalf("SanitizeDiagnostic = %q, want %q", got, "badredbidictrlline")
	}
}
