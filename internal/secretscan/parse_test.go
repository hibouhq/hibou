package secretscan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseKingfisherReport(t *testing.T) {
	content := []byte(`{
		"findings": [
			{
				"rule": {
					"id": "kingfisher.aws.1",
					"name": "aws-access-key",
					"title": "AWS Access Key",
					"description": "Uncovered AWS key"
				},
				"finding": {
					"snippet": "AKIAIOSFODNN7EXAMPLE",
					"fingerprint": "4344465328943262437",
					"confidence": "high",
					"entropy": "4.25",
					"validation": {
						"outcome": "active",
						"status": "Active Credential",
						"response": "sensitive response body AKIAIOSFODNN7EXAMPLE"
					},
					"language": "Go",
					"line": 14,
					"column_start": 9,
					"column_end": 29,
					"path": "/tmp/mirror.git",
					"git_metadata": {
						"commit": {
							"id": "abcdef1234567890abcdef1234567890abcdef12",
							"date": "2026-12-08",
							"author": { "name": "Dev", "email": "dev@example.com" }
						},
						"file": {
							"path": "config/prod.env",
							"git_command": "git show abcdef:config/prod.env"
						}
					},
					"validate_command": "kingfisher validate --rule 'kingfisher.aws.1' 'AKIAIOSFODNN7EXAMPLE'",
					"blast_radius_command": "kingfisher blast-radius --rule 'kingfisher.aws.1' 'AKIAIOSFODNN7EXAMPLE'"
				}
			}
		]
	}`)

	findings, err := ParseKingfisherReport(content, "")
	if err != nil {
		t.Fatalf("ParseKingfisherReport: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("len = %d, want 1", len(findings))
	}
	f := findings[0]
	if f.Tool != "kingfisher" || f.RuleID != "kingfisher.aws.1" || f.Severity != "critical" || !f.Verified {
		t.Fatalf("unexpected finding header: %+v", f)
	}
	if f.FilePath != "config/prod.env" || f.StartLine != 14 || f.CommitSHA != "abcdef1234567890abcdef1234567890abcdef12" || f.AuthorEmail != "dev@example.com" {
		t.Fatalf("unexpected location/commit: %+v", f)
	}
	if f.SecretHash != HashSecret("AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("SecretHash = %q, want HashSecret(snippet)", f.SecretHash)
	}
	rawMeta, _ := json.Marshal(f.Metadata)
	if strings.Contains(string(rawMeta), "AKIAIOSFODNN7EXAMPLE") || strings.Contains(string(rawMeta), "validate_command") || strings.Contains(string(rawMeta), "blast_radius_command") {
		t.Fatalf("raw secret material leaked into Metadata: %s", rawMeta)
	}
	for k := range f.Metadata {
		if !safeMetadataKeys[k] {
			t.Fatalf("non-allowlisted metadata key %q", k)
		}
	}
}

func TestParseKingfisherReportSeverityStatesAndEmpty(t *testing.T) {
	if got, err := ParseKingfisherReport([]byte(""), ""); err != nil || len(got) != 0 {
		t.Fatalf("empty input = %v, %v", got, err)
	}
	if _, err := ParseKingfisherReport([]byte("{"), ""); err == nil {
		t.Fatal("expected invalid JSON to return error")
	}

	content := []byte(`{"findings":[
		{"rule":{"id":"r1","name":"r1"},"finding":{"snippet":"","path":"a","line":1}},
		{"rule":{"id":"r2","name":"r2"},"finding":{"snippet":"revoked_tok","path":"/tmp/dir/a.txt","line":2,"confidence":"high","validation":{"outcome":"inactive"}}},
		{"rule":{"id":"r3","name":"r3"},"finding":{"snippet":"med_tok","path":"/tmp/dir/b.txt","line":3,"confidence":"medium","validation":{"outcome":"not_attempted"}}}
	]}`)
	findings, err := ParseKingfisherReport(content, "/tmp/dir/")
	if err != nil {
		t.Fatalf("ParseKingfisherReport: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("len = %d, want 2 (empty skipped)", len(findings))
	}
	if findings[0].Severity != "low" || findings[0].Verified || findings[0].FilePath != "a.txt" {
		t.Fatalf("revoked/inactive secret should demote to low: %+v", findings[0])
	}
	if findings[1].Severity != "medium" || findings[1].FilePath != "b.txt" {
		t.Fatalf("unattempted medium confidence should stay medium: %+v", findings[1])
	}
}

func TestNormalizeSeverityAllValues(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "critical", want: "critical"},
		{in: "CRITICAL", want: "critical"},
		{in: "high", want: "high"},
		{in: "HIGH", want: "high"},
		{in: "medium", want: "medium"},
		{in: "moderate", want: "medium"},
		{in: "low", want: "low"},
		{in: "  Low  ", want: "low"},
		{in: "unknown", want: "high"},
		{in: "", want: "high"},
	}

	for _, tc := range cases {
		if got := NormalizeSeverity(tc.in); got != tc.want {
			t.Fatalf("NormalizeSeverity(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHashSecretIsKeyedNotPlainSHA256(t *testing.T) {
	plain := sha256.Sum256([]byte("AKIAIOSFODNN7EXAMPLE"))
	if HashSecret("AKIAIOSFODNN7EXAMPLE") == hex.EncodeToString(plain[:]) {
		t.Fatal("HashSecret is an unsalted SHA-256")
	}
	first, again := HashSecret("a"), HashSecret("a")
	if first != again || first == HashSecret("b") {
		t.Fatal("HashSecret must be deterministic and value-dependent")
	}
	if derivePepper("one") == nil || hex.EncodeToString(derivePepper("one")) == hex.EncodeToString(derivePepper("two")) {
		t.Fatal("the pepper must depend on its source secret")
	}
}

func TestHashSecretPrefersDedicatedKey(t *testing.T) {
	t.Cleanup(func() {
		pepperMu.Lock()
		hashKey, hashKeySet, sessionSecret, sessionSecretSet, pepperValue = "", false, "", false, nil
		pepperMu.Unlock()
	})
	SetHashKey("")
	SetHashPepperSource("session-one")
	sessionOne := HashSecret("AKIAIOSFODNN7EXAMPLE")
	SetHashPepperSource("session-two")
	if HashSecret("AKIAIOSFODNN7EXAMPLE") == sessionOne {
		t.Fatal("without a dedicated key the session secret must key the hash")
	}

	SetHashKey("dedicated-key")
	withKey := HashSecret("AKIAIOSFODNN7EXAMPLE")
	SetHashPepperSource("session-three")
	if HashSecret("AKIAIOSFODNN7EXAMPLE") != withKey {
		t.Fatal("rotating the session secret changed the hash despite a dedicated key")
	}
	if withKey == sessionOne {
		t.Fatal("dedicated key ignored")
	}
	SetHashKey("session-one")
	if HashSecret("AKIAIOSFODNN7EXAMPLE") != sessionOne {
		t.Fatal("a dedicated key equal to the old session secret must keep the old hashes")
	}

	pepperMu.Lock()
	hashKey, hashKeySet, pepperValue = "", false, nil
	pepperMu.Unlock()
	t.Setenv(SecretHashKeyEnv, "dedicated-key")
	if HashSecret("AKIAIOSFODNN7EXAMPLE") != withKey {
		t.Fatal(SecretHashKeyEnv + " not used as the pepper source")
	}
}
