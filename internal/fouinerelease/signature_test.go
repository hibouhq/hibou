package fouinerelease

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestVerifySignature(t *testing.T) {
	manifest, err := os.ReadFile("testdata/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile("testdata/SHA256SUMS.sigstore.json")
	if err != nil {
		t.Fatal(err)
	}
	mutateBundle := func(fn func(map[string]any)) []byte {
		t.Helper()
		var obj map[string]any
		if err := json.Unmarshal(sig, &obj); err != nil {
			t.Fatal(err)
		}
		fn(obj)
		out, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	noLog := mutateBundle(func(obj map[string]any) {
		delete(obj["verificationMaterial"].(map[string]any), "tlogEntries")
	})
	badCheckpoint := mutateBundle(func(obj map[string]any) {
		entry := obj["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
		cp := entry["inclusionProof"].(map[string]any)["checkpoint"].(map[string]any)
		env := cp["envelope"].(string)
		// Flip a character inside the base64 checkpoint signature.
		idx := strings.LastIndex(env, "==")
		cp["envelope"] = env[:idx-1] + "A" + env[idx:]
	})
	badMerkle := mutateBundle(func(obj map[string]any) {
		entry := obj["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
		hashes := entry["inclusionProof"].(map[string]any)["hashes"].([]any)
		raw, err := base64.StdEncoding.DecodeString(hashes[0].(string))
		if err != nil {
			t.Fatal(err)
		}
		raw[0] ^= 0xff
		hashes[0] = base64.StdEncoding.EncodeToString(raw)
	})

	tests := []struct {
		name, version string
		manifest, sig []byte
		valid         bool
	}{
		{"published release", "0.5.0", manifest, sig, true},
		{"wrong release tag", "0.5.1", manifest, sig, false},
		{"altered checksums", "0.5.0", bytes.Replace(manifest, []byte("LICENSE"), []byte("licenses"), 1), sig, false},
		{"invalid bundle", "0.5.0", manifest, []byte("{}"), false},
		{"missing transparency log", "0.5.0", manifest, noLog, false},
		{"tampered checkpoint signature", "0.5.0", manifest, badCheckpoint, false},
		{"tampered Merkle proof hash", "0.5.0", manifest, badMerkle, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verifySignature(tt.version, tt.manifest, tt.sig)
			if (err == nil) != tt.valid {
				t.Fatalf("verifySignature returned %v, want valid=%v", err, tt.valid)
			}
		})
	}

	// Untrusted CT log and untrusted Fulcio CA must both fail closed.
	t.Run("untrusted CT log", func(t *testing.T) {
		tr, err := parseTrustRoot(trustedRootJSON)
		if err != nil {
			t.Fatal(err)
		}
		tr.ctlogs = make(map[[sha256.Size]byte]parsedLog)
		if err := verifySignatureWithRoot(tr, "0.5.0", manifest, sig); err == nil {
			t.Fatal("accepted bundle with no trusted CT logs")
		}
	})
	t.Run("untrusted Fulcio CA", func(t *testing.T) {
		tr, err := parseTrustRoot(trustedRootJSON)
		if err != nil {
			t.Fatal(err)
		}
		tr.cas = nil
		if err := verifySignatureWithRoot(tr, "0.5.0", manifest, sig); err == nil {
			t.Fatal("accepted bundle with no trusted Fulcio CAs")
		}
	})
}
