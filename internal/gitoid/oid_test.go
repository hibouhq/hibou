package gitoid

import (
	"strings"
	"testing"
)

func TestValidators(t *testing.T) {
	sha1Lower := strings.Repeat("a", SHA1HexLen)
	sha1Upper := strings.Repeat("A", SHA1HexLen)
	sha256Lower := strings.Repeat("f", SHA256HexLen)
	sha256Mixed := strings.Repeat("aB09", 16)
	zeroSHA1 := strings.Repeat("0", SHA1HexLen)
	zeroSHA256 := strings.Repeat("0", SHA256HexLen)

	for _, valid := range []string{sha1Lower, sha256Lower, zeroSHA1, zeroSHA256} {
		if !IsLower(valid) {
			t.Errorf("IsLower(%q) = false, want true", valid)
		}
		if !IsFull(valid) {
			t.Errorf("IsFull(%q) = false, want true", valid)
		}
		if got, ok := Normalize(valid); !ok || got != valid {
			t.Errorf("Normalize(%q) = (%q, %v), want (%q, true)", valid, got, ok, valid)
		}
	}

	for _, mixed := range []string{sha1Upper, sha256Mixed} {
		if IsLower(mixed) {
			t.Errorf("IsLower(%q) = true, want false", mixed)
		}
		if !IsFull(mixed) {
			t.Errorf("IsFull(%q) = false, want true", mixed)
		}
		if got, ok := Normalize(mixed); !ok || got != strings.ToLower(mixed) {
			t.Errorf("Normalize(%q) = (%q, %v), want (%q, true)", mixed, got, ok, strings.ToLower(mixed))
		}
	}

	invalid := []string{
		"",
		"abcdef1",
		strings.Repeat("a", 39),
		strings.Repeat("a", 41),
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("g", 40),
		strings.Repeat("g", 64),
		"--upload-pack=sh",
		"HEAD~1",
		" " + sha1Lower,
		sha1Lower + "\n",
	}
	for _, value := range invalid {
		if IsFull(value) {
			t.Errorf("IsFull(%q) = true, want false", value)
		}
		if IsLower(value) {
			t.Errorf("IsLower(%q) = true, want false", value)
		}
		if _, ok := Normalize(value); ok {
			t.Errorf("Normalize(%q) ok = true, want false", value)
		}
	}

	if !IsZero(zeroSHA1) || !IsZero(zeroSHA256) {
		t.Fatal("IsZero must accept 40- and 64-zero sentinel IDs")
	}
	for _, nonZero := range []string{"", "0", strings.Repeat("0", 39), strings.Repeat("0", 41), strings.Repeat("0", 63), strings.Repeat("0", 65), sha1Lower, sha256Lower} {
		if IsZero(nonZero) {
			t.Errorf("IsZero(%q) = true, want false", nonZero)
		}
	}
}
