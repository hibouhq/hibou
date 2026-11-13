package workload

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestChartPublicProfileParityAndEnablement(t *testing.T) {
	for _, flags := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
		values := chartValues()
		values["workload"].(map[string]any)["enabled"] = flags[0]
		managed := values["managedRemediation"].(map[string]any)
		managed["enabled"] = flags[1]
		managed["maintenanceBranchAllowlist"] = []string{"release/*"}
		b, err := renderChart(t, values, "1.36.0")
		if err != nil {
			t.Fatalf("%v %s", err, b)
		}
		objects := decodeChart(t, b)
		var data map[string]any
		for _, o := range objects {
			if o["kind"] == "ConfigMap" && nested(o, "metadata", "name") == "security-test-hibou" {
				data = o["data"].(map[string]any)
			}
		}
		if data == nil {
			t.Fatal("API ConfigMap absent")
		}
		want := "false"
		if flags[0] && flags[1] {
			want = "true"
		}
		if data["HIBOU_REMEDIATION_ENABLED"] != want {
			t.Fatal("enablement requires both flags")
		}
		if data["HIBOU_REMEDIATION_MAINTENANCE_BRANCH_ALLOWLIST"] != "release/*" {
			t.Fatal("existing maintenance allowlist changed")
		}
		for _, secret := range []string{"HIBOU_REMEDIATION_REGISTRY_CA_FILE", "HIBOU_REMEDIATION_REGISTRY_TOKEN_FILE", "HIBOU_WORKLOAD_TLS_KEY_FILE", "HIBOU_WORKLOAD_NAMESPACE"} {
			if _, ok := data[secret]; ok {
				t.Fatalf("API received controller-only configuration %s", secret)
			}
		}
		keys := []string{"HIBOU_REMEDIATION_ENABLED", "HIBOU_WORKLOAD_IMAGES", "HIBOU_REMEDIATION_NPM_REGISTRY", "HIBOU_REMEDIATION_PROFILES"}
		for _, key := range keys {
			if _, ok := data[key]; !ok {
				t.Fatalf("missing public profile field %s", key)
			}
		}
		for _, retired := range []string{"HIBOU_WORKLOAD_IMAGE", "HIBOU_REMEDIATION_NPM_PATH", "HIBOU_REMEDIATION_NPM_VERSION", "HIBOU_REMEDIATION_NODE_PATH", "HIBOU_REMEDIATION_NODE_VERSION", "HIBOU_REMEDIATION_TOOL_PATH"} {
			if _, present := data[retired]; present || strings.Contains(string(b), "name: "+retired+"\n") {
				t.Fatalf("retired singular field %s rendered", retired)
			}
		}
		expected, _ := json.Marshal(managed["profiles"])
		if data["HIBOU_REMEDIATION_PROFILES"] != string(expected) {
			t.Fatal("catalog JSON differs from explicitly configured profiles")
		}
		var images []string
		if err := json.Unmarshal([]byte(data["HIBOU_WORKLOAD_IMAGES"].(string)), &images); err != nil || len(images) != 2 || images[0] == images[1] {
			t.Fatalf("invalid generic image allowlist: %v %v", images, err)
		}
		for _, o := range objects {
			if o["kind"] != "ValidatingAdmissionPolicy" {
				continue
			}
			validations := nested(o, "spec", "validations").([]any)
			var membership bool
			for _, item := range validations {
				expression := item.(map[string]any)["expression"].(string)
				if strings.Contains(expression, "variables.c.image in ") {
					membership = true
					for _, image := range images {
						if !strings.Contains(expression, `"`+image+`"`) {
							t.Fatalf("admission omitted approved image %s", image)
						}
					}
				}
			}
			if !membership {
				t.Fatal("Job/Pod admission lacks exact image allowlist membership")
			}
		}
		var controller bool
		for _, o := range objects {
			if o["kind"] != "Deployment" || nested(o, "metadata", "name") != "security-test-hibou-workload-controller" {
				continue
			}
			controller = true
			c := nested(o, "spec", "template", "spec", "containers").([]any)[0].(map[string]any)
			env := map[string]any{}
			for _, item := range c["env"].([]any) {
				e := item.(map[string]any)
				env[e["name"].(string)] = e["value"]
			}
			for _, key := range keys {
				if env[key] != data[key] {
					t.Fatalf("API/controller profile differs for %s", key)
				}
			}
		}
		if controller != (flags[0] && flags[1]) {
			t.Fatal("controller enablement differs")
		}
	}
}

func TestChartCatalogRequiredFieldsAndBounds(t *testing.T) {
	for _, field := range []string{"id", "image", "npmPath", "npmVersion", "nodePath", "nodeVersion", "toolPath"} {
		t.Run(field, func(t *testing.T) {
			values := chartValues()
			profiles := values["managedRemediation"].(map[string]any)["profiles"].([]any)
			delete(profiles[0].(map[string]any), field)
			if b, err := renderChart(t, values, "1.36.0"); err == nil {
				t.Fatalf("missing explicit profile field %s accepted: %s", field, b)
			}
			if b, err := lintChart(t, values); err == nil {
				t.Fatalf("lint accepted missing explicit profile field %s: %s", field, b)
			}
		})
	}
	values := chartValues()
	profile := values["managedRemediation"].(map[string]any)["profiles"].([]any)[0]
	profiles := make([]any, 33)
	for i := range profiles {
		profiles[i] = profile
	}
	values["managedRemediation"].(map[string]any)["profiles"] = profiles
	if b, err := renderChart(t, values, "1.36.0"); err == nil || !strings.Contains(string(b), "32") {
		t.Fatalf("oversized catalog not rejected: %v %s", err, b)
	}
}

func TestChartEmptyDisabledCatalog(t *testing.T) {
	for _, flags := range [][2]bool{{false, false}, {false, true}, {true, false}} {
		values := chartValues()
		values["workload"].(map[string]any)["enabled"] = flags[0]
		managed := values["managedRemediation"].(map[string]any)
		managed["enabled"] = flags[1]
		managed["profiles"] = []any{}
		if b, err := renderChart(t, values, "1.36.0"); err != nil {
			t.Fatalf("disabled execution required profiles: %v %s", err, b)
		}
	}
}
