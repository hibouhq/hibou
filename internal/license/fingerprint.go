package license

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Fingerprint identifies one license violation stably enough to hang a waiver
// on. It is deliberately (purl, license) and NOT (purl, version, license):
// including the version would revoke the waiver on every patch bump, so a
// dependency someone reviewed and accepted would re-break the gate on an
// unrelated upgrade. The trade is that a package whose license CHANGES between
// versions keeps its waiver — acceptable because the license atom is part of the
// key, so a change to a different denied license produces a different
// fingerprint and re-fires the gate.
//
// The "license:" prefix namespaces these against SAST and secret fingerprints
// sharing the finding_acceptances table.
func Fingerprint(purl, licenseID string) string {
	return fingerprintID(purl, NormalizeID(licenseID))
}

// ProductFingerprint returns a version-independent fingerprint scoped to a
// product stream. For the implicit "default" product (or empty productID), it
// preserves Fingerprint(basePURL, licenseID) for compatibility with existing
// ADR-029 waivers.
func ProductFingerprint(productID, purl, licenseID string) string {
	base := stripPURLVersion(purl)
	pid := strings.ToLower(strings.TrimSpace(productID))
	if pid == "" || pid == "default" {
		return Fingerprint(base, licenseID)
	}
	id := NormalizeID(licenseID)
	sum := sha256.Sum256([]byte("license:" + pid + ":" + strings.ToLower(base) + ":" + strings.ToLower(id)))
	return hex.EncodeToString(sum[:])
}

func stripPURLVersion(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.IndexAny(trimmed, "?#"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	slash := strings.LastIndex(trimmed, "/")
	if at := strings.LastIndex(trimmed, "@"); at > slash {
		return trimmed[:at]
	}
	return trimmed
}

func fingerprintID(purl, id string) string {
	sum := sha256.Sum256([]byte("license:" + strings.ToLower(strings.TrimSpace(purl)) + ":" + strings.ToLower(id)))
	return hex.EncodeToString(sum[:])
}

// HasWaiver also checks the digest written before deprecated IDs were
// canonicalized. Never drop a WITH clause or cross version-only/later terms.
func HasWaiver(waived map[string]struct{}, purl, id string) bool {
	if len(waived) == 0 {
		return false
	}
	id = NormalizeID(id)
	if _, ok := waived[fingerprintID(purl, id)]; ok {
		return true
	}
	legacy := legacySpelling(id)
	if legacy == "" {
		return false
	}
	_, ok := waived[fingerprintID(purl, legacy)]
	return ok
}
