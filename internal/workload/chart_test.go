package workload

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func chartValues() map[string]any {
	return map[string]any{
		"hibou": map[string]any{"baseURL": "https://hibou.internal"},
		"managedRemediation": map[string]any{
			"enabled":  true,
			"registry": map[string]any{"url": "https://mirror.internal/npm"},
			"profiles": []any{
				map[string]any{"id": "node22-npm11", "image": "mirror.internal/workload@sha256:" + strings.Repeat("a", 64), "npmVersion": "11.0.0", "nodeVersion": "v22.0.0", "npmPath": "/usr/local/bin/npm", "nodePath": "/usr/local/bin/node", "toolPath": "/usr/local/bin:/usr/bin:/bin"},
				map[string]any{"id": "node24-npm12", "image": "mirror.internal/workload@sha256:" + strings.Repeat("b", 64), "npmVersion": "12.0.0", "nodeVersion": "v24.0.0", "npmPath": "/opt/node/bin/npm", "nodePath": "/opt/node/bin/node", "toolPath": "/opt/node/bin:/usr/bin:/bin"},
			},
		},
		"workload": map[string]any{
			"admission":        map[string]any{"create": true},
			"runtimeValidated": true,
			"runtimeClassName": "sandbox",
			"caBundle":         "-----BEGIN CERTIFICATE-----\npublic-test-ca\n-----END CERTIFICATE-----",
			"tls":              map[string]any{"existingSecret": "operator-broker-tls"},
		},
	}
}

// chartDirForTest returns the Helm chart path, staging a temporary copy with
// stub subcharts when gitignored chart/hibou/charts/ has not been populated
// (e.g. on a clean CI checkout before `helm dependency build`).
func chartDirForTest(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "chart", "hibou")
	if entries, err := os.ReadDir(filepath.Join(src, "charts")); err == nil && len(entries) > 0 {
		return src
	}
	dst := filepath.Join(t.TempDir(), "hibou")
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatalf("copy chart for test: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dst, "Chart.yaml"))
	if err != nil {
		t.Fatalf("read Chart.yaml: %v", err)
	}
	var meta struct {
		Dependencies []struct {
			Name    string `yaml:"name"`
			Version string `yaml:"version"`
		} `yaml:"dependencies"`
	}
	if err := yaml.Unmarshal(raw, &meta); err != nil {
		t.Fatalf("parse Chart.yaml: %v", err)
	}
	for _, dep := range meta.Dependencies {
		depDir := filepath.Join(dst, "charts", dep.Name)
		if err := os.MkdirAll(depDir, 0o755); err != nil {
			t.Fatalf("mkdir stub subchart %s: %v", dep.Name, err)
		}
		stub := "apiVersion: v2\nname: " + dep.Name + "\nversion: " + dep.Version + "\n"
		if err := os.WriteFile(filepath.Join(depDir, "Chart.yaml"), []byte(stub), 0o600); err != nil {
			t.Fatalf("write stub subchart %s: %v", dep.Name, err)
		}
	}
	return dst
}

func renderChart(t *testing.T, values map[string]any, version string) ([]byte, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm unavailable")
	}
	data, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(helm, "template", "security-test", chartDirForTest(t), "--namespace", "application", "--kube-version", version, "--values", "-")
	cmd.Stdin = bytes.NewReader(data)
	return cmd.CombinedOutput()
}

func lintChart(t *testing.T, values map[string]any) ([]byte, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm unavailable")
	}
	data, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(helm, "lint", chartDirForTest(t), "--namespace", "application", "--kube-version", "1.37.0", "--values", "-")
	cmd.Stdin = bytes.NewReader(data)
	return cmd.CombinedOutput()
}

func decodeChart(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	d := yaml.NewDecoder(bytes.NewReader(data))
	var result []map[string]any
	for {
		var m map[string]any
		err := d.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(m) > 0 {
			result = append(result, m)
		}
	}
	return result
}

func nested(m map[string]any, keys ...string) any {
	var v any = m
	for _, k := range keys {
		n, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = n[k]
	}
	return v
}

func setChartValue(values map[string]any, path []string, value any) {
	var current any = values
	for _, key := range path[:len(path)-1] {
		if array, ok := current.([]any); ok {
			index, _ := strconv.Atoi(key)
			current = array[index]
			continue
		}
		object := current.(map[string]any)
		next, ok := object[key]
		if !ok {
			next = map[string]any{}
			object[key] = next
		}
		current = next
	}
	current.(map[string]any)[path[len(path)-1]] = value
}

func TestChartSecureDeploymentQuotaAndAdmission(t *testing.T) {
	b, err := renderChart(t, chartValues(), "1.37.0")
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	objects := decodeChart(t, b)
	counts := map[string]int{}
	for _, o := range objects {
		kind, _ := o["kind"].(string)
		name, _ := nested(o, "metadata", "name").(string)
		if !strings.Contains(name, "workload") && !strings.Contains(name, "remediation") {
			continue
		}
		counts[kind]++
		switch kind {
		case "Namespace":
			if name == "application" || nested(o, "metadata", "labels", "pod-security.kubernetes.io/enforce") != "restricted" {
				t.Fatal("missing separate PSA-restricted namespace")
			}
		case "ResourceQuota":
			hard := nested(o, "spec", "hard").(map[string]any)
			if hard["limits.cpu"] != "16" || hard["limits.memory"] != "16Gi" || hard["requests.cpu"] != "2000m" {
				t.Fatalf("unexpected quota calculation (expected scaled per-pod quota): %#v", hard)
			}
		case "Deployment":
			pod := nested(o, "spec", "template", "spec").(map[string]any)
			if nested(pod, "terminationGracePeriodSeconds") != 60 {
				t.Fatalf("expected terminationGracePeriodSeconds=60, got %v", nested(pod, "terminationGracePeriodSeconds"))
			}
			for _, ref := range pod["containers"].([]any)[0].(map[string]any)["envFrom"].([]any) {
				if secretName, _ := nested(ref.(map[string]any), "secretRef", "name").(string); strings.Contains(secretName, "session") {
					t.Fatal("controller mounted API session secret")
				}
			}
			for _, vol := range pod["volumes"].([]any) {
				if vol.(map[string]any)["name"] == "instance-admins" {
					t.Fatal("controller mounted instance-admins secret")
				}
			}
		case "ValidatingAdmissionPolicy":
			if nested(o, "spec", "failurePolicy") != "Fail" {
				t.Fatal("admission does not fail closed")
			}
			raw, _ := json.Marshal(o)
			for _, required := range []string{"hostUsers", "65532", "RuntimeDefault", "allowPrivilegeEscalation", "readOnlyRootFilesystem", "capabilities.drop", "sha256:", "HIBOU_WORKLOAD_TOKEN", "metadata.uid", "emptyDir", "oldObject.spec", "quantity(", "runtimeClassName", "serviceAccountName"} {
				if !strings.Contains(string(raw), required) {
					t.Fatalf("missing admission constraint %s", required)
				}
			}
		case "NetworkPolicy":
			if strings.HasSuffix(name, "-deny") && len(nested(o, "spec", "ingress").([]any)) != 0 {
				t.Fatal("execution namespace must deny all ingress by default")
			}
		}
	}
	for k, want := range map[string]int{"Namespace": 1, "ResourceQuota": 1, "Role": 1, "RoleBinding": 1, "Deployment": 1, "ValidatingAdmissionPolicy": 2, "ValidatingAdmissionPolicyBinding": 2, "ServiceAccount": 2} {
		if counts[k] != want {
			t.Fatalf("%s count %d want %d", k, counts[k], want)
		}
	}
}

func TestChartSingleSwitchEnablementAdmissionToggleAndParity(t *testing.T) {
	values := chartValues()
	values["managedRemediation"].(map[string]any)["enabled"] = false
	b, err := renderChart(t, values, "1.32.0")
	if err != nil {
		t.Fatalf("%s %v", b, err)
	}
	for _, o := range decodeChart(t, b) {
		name, _ := nested(o, "metadata", "name").(string)
		if strings.Contains(name, "workload-controller") {
			t.Fatal("disabled managedRemediation rendered controller")
		}
		if o["kind"] == "ConfigMap" && name == "security-test-hibou" {
			data := o["data"].(map[string]any)
			if data["HIBOU_REMEDIATION_ENABLED"] != "false" {
				t.Fatal("HIBOU_REMEDIATION_ENABLED should be false")
			}
			if _, ok := data["HIBOU_WORKLOAD_IMAGES"]; ok {
				t.Fatal("HIBOU_WORKLOAD_IMAGES must not be rendered")
			}
		}
	}

	values = chartValues()
	values["workload"].(map[string]any)["admission"] = map[string]any{"create": false}
	b, err = renderChart(t, values, "1.37.0")
	if err != nil {
		t.Fatalf("%s %v", b, err)
	}
	for _, o := range decodeChart(t, b) {
		if o["kind"] == "ValidatingAdmissionPolicy" || o["kind"] == "ValidatingAdmissionPolicyBinding" {
			t.Fatal("workload.admission.create=false still rendered admission policy")
		}
	}
}

func TestChartArtifactStoragePullSecretsAndDestinationPolicies(t *testing.T) {
	values := chartValues()
	values["seaweedfs"] = map[string]any{"enabled": false}
	values["artifact"] = map[string]any{"backend": "s3", "s3": map[string]any{"endpoint": "https://s3.internal", "bucket": "private", "existingSecret": "shared-artifact-creds"}}
	values["postgresql"] = map[string]any{"enabled": false}
	values["cnpg"] = map[string]any{"cluster": map[string]any{"enabled": true, "networkPolicy": map[string]any{"enabled": true, "operatorFrom": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "cloudnative-pg"}}}}}}}
	values["workload"].(map[string]any)["imagePullSecrets"] = []any{map[string]any{"name": "internal-oci-auth"}}
	registry := values["managedRemediation"].(map[string]any)["registry"].(map[string]any)
	registry["existingSecret"] = "mirror-auth"
	registry["tokenEnabled"] = true
	registry["caEnabled"] = true

	b, err := renderChart(t, values, "1.37.0")
	if err != nil {
		t.Fatalf("%v %s", err, b)
	}
	var saOK, npOK bool
	for _, o := range decodeChart(t, b) {
		name := nested(o, "metadata", "name")
		if o["kind"] == "ServiceAccount" && name == "security-test-hibou-remediation" {
			saOK = len(o["imagePullSecrets"].([]any)) == 1
		}
		if o["kind"] == "NetworkPolicy" && name == "security-test-hibou-workload-controller-database" {
			npOK = nested(o, "spec", "podSelector", "matchLabels", "cnpg.io/cluster") == "security-test-hibou-pg"
		}
	}
	if !saOK || !npOK {
		t.Fatalf("missing imagePullSecrets or CNPG policy: saOK=%v npOK=%v", saOK, npOK)
	}
}

func TestChartSchemaRejectsUnsafeValuesAndLegacyFlags(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		value      any
		version    string
	}{
		{"old-cluster", "", "", "1.32.0"},
		{"same-namespace", "workload.namespace.name", "application", "1.37.0"},
		{"unqualified-runtime", "workload.runtimeValidated", false, "1.37.0"},
		{"missing-ca", "workload.caBundle", "", "1.37.0"},
		{"tagged-image", "managedRemediation.profiles.0.image", "mirror/tool:latest", "1.37.0"},
		{"retired-workload-enabled", "workload.enabled", true, "1.37.0"},
		{"retired-workload-image", "workload.image", "mirror/tool@sha256:" + strings.Repeat("a", 64), "1.37.0"},
		{"missing-registry", "managedRemediation.registry.url", "", "1.37.0"},
		{"empty-catalog", "managedRemediation.profiles", []any{}, "1.37.0"},
		{"duplicate-profile-id", "managedRemediation.profiles.1.id", "node22-npm11", "1.37.0"},
		{"unknown-isolation", "workload.isolation", map[string]any{"mode": "none"}, "1.37.0"},
		{"unsandboxed-without-ack", "workload.isolation", map[string]any{"mode": "unsandboxed"}, "1.37.0"},
		{"unsandboxed-wrong-ack", "workload.isolation", map[string]any{"mode": "unsandboxed", "acceptRisk": "yes"}, "1.37.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := chartValues()
			if tc.path != "" {
				setChartValue(values, strings.Split(tc.path, "."), tc.value)
			}
			if _, err := renderChart(t, values, tc.version); err == nil {
				t.Fatalf("chart accepted invalid %s", tc.name)
			}
		})
	}
	values := chartValues()
	values["operatorUnrelatedSetting"] = map[string]any{"retained": true}
	if b, err := lintChart(t, values); err != nil {
		t.Fatalf("unrelated root rejected: %v %s", err, b)
	}
}

func TestChartIsolationModes(t *testing.T) {
	render := func(isolation map[string]any, runtimeClass string) (string, []map[string]any) {
		t.Helper()
		values := chartValues()
		setChartValue(values, []string{"workload", "isolation"}, isolation)
		setChartValue(values, []string{"workload", "runtimeClassName"}, runtimeClass)
		b, err := renderChart(t, values, "1.37.0")
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		return string(b), decodeChart(t, b)
	}
	controllerEnv := func(objects []map[string]any) map[string]string {
		env := map[string]string{}
		for _, o := range objects {
			if o["kind"] != "Deployment" || !strings.Contains(nested(o, "metadata", "name").(string), "workload") {
				continue
			}
			for _, e := range nested(o, "spec", "template", "spec").(map[string]any)["containers"].([]any)[0].(map[string]any)["env"].([]any) {
				m := e.(map[string]any)
				if v, ok := m["value"].(string); ok {
					env[m["name"].(string)] = v
				}
			}
		}
		return env
	}

	raw, objects := render(map[string]any{"mode": "userNamespace"}, "sandbox")
	if !strings.Contains(raw, "!variables.p.hostUsers") || strings.Contains(raw, "kind: ClusterRole\n") || controllerEnv(objects)["HIBOU_WORKLOAD_ISOLATION"] != "userNamespace" {
		t.Fatal("default isolation must require hostUsers:false without RuntimeClass read access")
	}

	raw, objects = render(map[string]any{"mode": "gvisor"}, "gvisor")
	if !strings.Contains(raw, "has(variables.p.hostUsers) && variables.p.hostUsers &&") || strings.Contains(raw, "!variables.p.hostUsers") {
		t.Fatal("gvisor admission must require hostUsers:true")
	}
	var clusterRole map[string]any
	for _, o := range objects {
		if o["kind"] == "ClusterRole" && strings.HasSuffix(nested(o, "metadata", "name").(string), "-runtimeclass") {
			clusterRole = o
		}
	}
	if clusterRole == nil {
		t.Fatal("gvisor mode must grant RuntimeClass read access")
	}
	rule := clusterRole["rules"].([]any)[0].(map[string]any)
	if fmt.Sprint(rule["resourceNames"]) != "[gvisor]" || fmt.Sprint(rule["verbs"]) != "[get]" {
		t.Fatalf("RuntimeClass access must be get-only on the configured class: %v", rule)
	}

	raw, objects = render(map[string]any{"mode": "unsandboxed", "acceptRisk": "jobs-share-host-kernel"}, "")
	env := controllerEnv(objects)
	if !strings.Contains(raw, "!variables.p.hostUsers") || !strings.Contains(raw, "!has(variables.p.runtimeClassName)") ||
		env["HIBOU_WORKLOAD_ISOLATION"] != "unsandboxed" || env["HIBOU_WORKLOAD_ISOLATION_ACCEPT_RISK"] != "jobs-share-host-kernel" {
		t.Fatal("unsandboxed mode must keep hostUsers:false, forbid RuntimeClass drift and pass the risk acknowledgement")
	}
}
