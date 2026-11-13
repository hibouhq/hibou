package workload

import (
	"strings"
	"testing"
)

func TestChartCatalogImageAllowlistOrderAndDeduplication(t *testing.T) {
	values := chartValues()
	managed := values["managedRemediation"].(map[string]any)
	profiles := managed["profiles"].([]any)
	extractImages := func() string {
		t.Helper()
		b, err := renderChart(t, values, "1.36.0")
		if err != nil {
			t.Fatalf("%v %s", err, b)
		}
		for _, object := range decodeChart(t, b) {
			if object["kind"] == "ConfigMap" && nested(object, "metadata", "name") == "security-test-hibou" {
				return nested(object, "data", "HIBOU_WORKLOAD_IMAGES").(string)
			}
		}
		t.Fatal("API ConfigMap absent")
		return ""
	}
	original := extractImages()
	managed["profiles"] = []any{profiles[1], profiles[0]}
	if extractImages() != original {
		t.Fatal("image allowlist depends on catalog order")
	}
	profiles[1].(map[string]any)["image"] = profiles[0].(map[string]any)["image"]
	images := extractImages()
	if strings.Count(images, "@sha256:") != 1 {
		t.Fatal("profiles sharing a digest produced duplicate generic approved images")
	}
}

func TestChartCatalogAllowsExactPrereleaseAndBuildVersions(t *testing.T) {
	values := chartValues()
	profile := values["managedRemediation"].(map[string]any)["profiles"].([]any)[0].(map[string]any)
	profile["npmVersion"] = "11.1.0-rc.1+build.2"
	profile["nodeVersion"] = "v22.1.0-rc.1+build.2"
	if b, err := lintChart(t, values); err != nil {
		t.Fatalf("exact prerelease/build versions rejected: %v %s", err, b)
	}
}

func TestChartCatalogDuplicateIDsRejectedWhileDisabled(t *testing.T) {
	values := chartValues()
	values["workload"].(map[string]any)["enabled"] = false
	managed := values["managedRemediation"].(map[string]any)
	managed["enabled"] = false
	profiles := managed["profiles"].([]any)
	profiles[1].(map[string]any)["id"] = profiles[0].(map[string]any)["id"]
	if b, err := renderChart(t, values, "1.36.0"); err == nil || !strings.Contains(string(b), "unique valid profile IDs") {
		t.Fatalf("invalid disabled catalog accepted: %v %s", err, b)
	}
}
