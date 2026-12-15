package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/licenseclassifier/v2/assets"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/depinventory"
	"github.com/hibouhq/hibou/internal/publicsnapshot"
)

func TestNoticesSignedSnapshot(t *testing.T) {
	resetNoticesFlags(t)
	root := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		file := filepath.Join(root, name)
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	signing := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})
	public, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	trust := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})
	now := time.Now().UTC()
	m := publicsnapshot.Manifest{ID: uuid.New(), Generated: now, Expires: now.Add(time.Hour)}
	integrity := "sha512-" + strings.Repeat("A", 86) + "=="
	text, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	m.Datasets.Licenses = []publicsnapshot.Record{{
		Identity: publicsnapshot.Identity{PURL: "pkg:npm/example@1.2.3", Origin: "registry.npmjs.org", Integrity: integrity},
		Declared: []string{"MIT"}, Files: []publicsnapshot.Text{{Path: "LICENSE", Text: "Copyright (c) 2025 Example Authors\n\n" + string(text)}},
	}}
	signed, err := m.Sign(signing, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publicsnapshot.Verify(signed, trust, m.Expires); err == nil {
		t.Fatal("expired snapshot accepted")
	}
	if _, err := publicsnapshot.Verify(signed, trust, now.Add(-time.Hour)); err == nil {
		t.Fatal("future snapshot accepted")
	}
	if _, err := publicsnapshot.Verify(signed, signing, now); err == nil {
		t.Fatal("invalid trust key accepted")
	}
	statement, envelope, err := depinventory.ParseAttestation(signed)
	if err != nil {
		t.Fatal(err)
	}
	envelope.Signatures[0].Sig = "AAAA"
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publicsnapshot.Verify(tampered, trust, now); err == nil {
		t.Fatal("tampered signature accepted")
	}
	statement.Subject[0].Digest["sha256"] = strings.Repeat("0", 64)
	badDigest, err := depinventory.SignStatement(*statement, signing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publicsnapshot.Verify(badDigest, trust, now); err == nil {
		t.Fatal("wrong content digest accepted")
	}
	m.Datasets.Licenses[0].Files[0].Path = "../LICENSE"
	if _, err := m.Sign(signing, now); err == nil {
		t.Fatal("unsafe path accepted")
	}
	write("package.json", []byte(`{"name":"fixture","version":"1.0.0"}`))
	lock := `{"name":"fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0"},"node_modules/example":{"version":"1.2.3","resolved":"https://registry.npmjs.org/example/-/example-1.2.3.tgz","integrity":"` + integrity + `","license":"MIT"}}}`
	write("package-lock.json", []byte(lock))
	noticesWrite = filepath.Join(root, "out.md")
	assertExitCode(t, runDepsNotices(t.Context(), []string{root}), 1)
	oldFile, oldTrust := noticesSnapshot, noticesTrustKey
	t.Cleanup(func() { noticesSnapshot, noticesTrustKey = oldFile, oldTrust })
	noticesSnapshot = write("signed.json", signed)
	noticesTrustKey = write("trust.pem", trust)
	verify := newSnapshotCommand()
	verify.SetArgs([]string{"verify", noticesSnapshot, "--trust-key", noticesTrustKey})
	if err := verify.Execute(); err != nil {
		t.Fatal(err)
	}
	if err := runDepsNotices(t.Context(), []string{root}); err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(noticesWrite)
	if err != nil || !strings.Contains(string(doc), "Example Authors") {
		t.Fatalf("no matching license text: %v", err)
	}
	noticesCheck, noticesWrite = noticesWrite, ""
	if err := runDepsNotices(t.Context(), []string{root}); err != nil {
		t.Fatal(err)
	}
	write("package-lock.json", []byte(strings.Replace(lock, integrity, "sha512-B"+strings.Repeat("A", 85)+"==", 1)))
	assertExitCode(t, runDepsNotices(t.Context(), []string{root}), 1)
	write("signed.json", []byte("{}"))
	assertExitCode(t, runDepsNotices(t.Context(), []string{root}), 2)
}
