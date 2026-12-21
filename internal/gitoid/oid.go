// Package gitoid validates full SHA-1 and SHA-256 Git object IDs without
// spawning Git or importing os/exec.
package gitoid

import "strings"

const (
	// SHA1HexLen is the hex length of a full SHA-1 Git object ID.
	SHA1HexLen = 40
	// SHA256HexLen is the hex length of a full SHA-256 Git object ID.
	SHA256HexLen = 64
)

// IsFull reports whether value is a full 40-character SHA-1 or 64-character
// SHA-256 hexadecimal Git object ID (case-insensitive).
func IsFull(value string) bool {
	if len(value) != SHA1HexLen && len(value) != SHA256HexLen {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// IsLower reports whether value is a full 40-character SHA-1 or 64-character
// SHA-256 lowercase hexadecimal Git object ID.
func IsLower(value string) bool {
	if len(value) != SHA1HexLen && len(value) != SHA256HexLen {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Normalize validates that value is a full SHA-1 or SHA-256 Git object ID and
// returns its lowercase form.
func Normalize(value string) (string, bool) {
	if !IsFull(value) {
		return "", false
	}
	return strings.ToLower(value), true
}

// IsZero reports whether value is the all-zero sentinel Git object ID
// (40 zeros for SHA-1, 64 zeros for SHA-256) used in ref creation/deletion.
func IsZero(value string) bool {
	if len(value) != SHA1HexLen && len(value) != SHA256HexLen {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] != '0' {
			return false
		}
	}
	return true
}
