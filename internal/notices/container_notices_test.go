package notices

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func readRepoFile(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func TestContainerImagesBundleRequiredNotices(t *testing.T) {
	root := repoRoot(t)
	dockerfile := readRepoFile(t, root, "Dockerfile")
	workload := readRepoFile(t, root, "Dockerfile.workload")

	// Main runtime image must bundle Hibou LICENSE + THIRD_PARTY_NOTICES.md
	// and checksum-verified Fouine LICENSE + RULES_LICENSE + THIRD_PARTY_NOTICES.md.
	finalIdx := strings.LastIndex(dockerfile, "\nFROM runtime")
	if finalIdx < 0 {
		t.Fatalf("Dockerfile missing final `FROM runtime` stage")
	}
	finalStage := dockerfile[finalIdx:]
	for _, want := range []string{
		"COPY --chmod=0444 LICENSE THIRD_PARTY_NOTICES.md /usr/local/share/licenses/hibou/",
		"COPY --from=fouine /out/share/licenses/fouine/ /usr/local/share/licenses/fouine/",
	} {
		if !strings.Contains(finalStage, want) {
			t.Errorf("Dockerfile final stage missing %q", want)
		}
	}
	for _, want := range []string{
		"SHA256SUMS",
		"LICENSE",
		"RULES_LICENSE",
		"THIRD_PARTY_NOTICES.md",
		"sha256sum -c /tmp/fouine-notices.sums",
	} {
		if !strings.Contains(dockerfile[:finalIdx], want) {
			t.Errorf("Dockerfile fouine stage missing %q", want)
		}
	}

	// Workload image must bundle Hibou LICENSE + THIRD_PARTY_NOTICES.md.
	if !strings.Contains(workload, "COPY --chmod=0444 LICENSE THIRD_PARTY_NOTICES.md /usr/local/share/licenses/hibou/") {
		t.Errorf("Dockerfile.workload missing Hibou license/notice bundle copy")
	}
}

func TestThirdPartyNoticesConsistencyWithDockerfileAndManualNotices(t *testing.T) {
	root := repoRoot(t)
	dockerfile := readRepoFile(t, root, "Dockerfile")
	noticesDoc := readRepoFile(t, root, "THIRD_PARTY_NOTICES.md")
	manual := readRepoFile(t, root, "NOTICES.manual.md")

	if !strings.Contains(noticesDoc, "no gaps.") {
		t.Errorf("THIRD_PARTY_NOTICES.md must report zero gaps")
	}
	for _, want := range []string{
		"Kingfisher",
		"Apache-2.0",
		"osv-scalibr",
	} {
		if !strings.Contains(manual, want) {
			t.Errorf("NOTICES.manual.md missing mandatory notice term %q", want)
		}
		if !strings.Contains(noticesDoc, want) {
			t.Errorf("THIRD_PARTY_NOTICES.md missing mandatory notice term %q", want)
		}
	}

	// Verify pinned KINGFISHER_VERSION in Dockerfile matches NOTICES.manual.md.
	re := regexp.MustCompile(`ARG KINGFISHER_VERSION=([0-9]+\.[0-9]+\.[0-9]+)`)
	matches := re.FindStringSubmatch(dockerfile)
	if len(matches) != 2 {
		t.Fatalf("could not parse ARG KINGFISHER_VERSION in Dockerfile")
	}
	version := matches[1]
	if !strings.Contains(manual, "### Kingfisher "+version) {
		t.Errorf("NOTICES.manual.md does not match Dockerfile KINGFISHER_VERSION=%s", version)
	}
	if !strings.Contains(noticesDoc, "### Kingfisher "+version) {
		t.Errorf("THIRD_PARTY_NOTICES.md does not match Dockerfile KINGFISHER_VERSION=%s", version)
	}
}
