package secretscan

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// HashSecret is the dedup digest stored as secret_hash: HMAC-SHA256 under an
// instance pepper, so a leaked hash cannot be brute-forced offline against
// candidate secrets.
func HashSecret(value string) string {
	mac := hmac.New(sha256.New, hashPepper())
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

const secretHashPepperLabel = "hibou/secret-hash/v1"
const defaultPepperSource = "hibou-development-secret-hash-pepper"

// SecretHashKeyEnv names the dedicated secret-hash key.
const SecretHashKeyEnv = "HIBOU_SECRET_HASH_KEY" // #nosec G101 -- env var name

var (
	pepperMu         sync.RWMutex
	pepperValue      []byte
	hashKey          string
	hashKeySet       bool
	sessionSecret    string
	sessionSecretSet bool
)

func SetHashKey(key string) {
	pepperMu.Lock()
	hashKey, hashKeySet = strings.TrimSpace(key), true
	pepperValue = nil
	pepperMu.Unlock()
}

func SetHashPepperSource(secret string) {
	pepperMu.Lock()
	sessionSecret, sessionSecretSet = secret, true
	pepperValue = nil
	pepperMu.Unlock()
}

func hashPepper() []byte {
	pepperMu.RLock()
	value := pepperValue
	pepperMu.RUnlock()
	if value != nil {
		return value
	}
	pepperMu.Lock()
	defer pepperMu.Unlock()
	if pepperValue == nil {
		pepperValue = derivePepper(pepperSourceLocked())
	}
	return pepperValue
}

func pepperSourceLocked() string {
	key := hashKey
	if !hashKeySet {
		key = strings.TrimSpace(os.Getenv(SecretHashKeyEnv))
	}
	if key != "" {
		return key
	}
	if sessionSecretSet {
		return sessionSecret
	}
	return os.Getenv("HIBOU_SESSION_SECRET")
}

func derivePepper(secret string) []byte {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		secret = defaultPepperSource
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(secretHashPepperLabel))
	return mac.Sum(nil)
}

// safeMetadataKeys is the closed allowlist of scanner metadata persisted in PG
// (ADR-010 / ADR-063). Raw values (`snippet`, `validate_command`,
// `blast_radius_command`, `validation.response`, `git_command`) are NEVER
// allowed into database rows.
var safeMetadataKeys = map[string]bool{
	"rule_id":            true,
	"rule_name":          true,
	"confidence":         true,
	"entropy":            true,
	"language":           true,
	"validation_outcome": true,
	"validation_status":  true,
	"commit":             true,
	"date":               true,
	"fingerprint":        true,
	"line":               true,
	"column_start":       true,
	"column_end":         true,
	"file":               true,
	"blast_radius":       true,
	"revocation_status":  true,
}

// SafeMetadata keeps only allowlisted report fields.
func SafeMetadata(raw map[string]any) map[string]any {
	safe := make(map[string]any, len(raw))
	for key, value := range raw {
		if safeMetadataKeys[key] {
			safe[key] = value
		}
	}
	return safe
}

func ComputeFingerprint(filePath string, startLine int32, secretHash string) string {
	filePath = strings.TrimSpace(filePath)
	if startLine > 0 {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", filePath, startLine)))
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s", filePath, strings.TrimSpace(secretHash))))
	return hex.EncodeToString(sum[:])
}

func NormalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	default:
		return "high"
	}
}

type kingfisherReport struct {
	Findings []kingfisherEntry `json:"findings"`
}

type kingfisherEntry struct {
	Rule struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Title       string `json:"title"`
		Description string `json:"description"`
	} `json:"rule"`
	Finding struct {
		Snippet     string `json:"snippet"`
		Fingerprint string `json:"fingerprint"`
		Confidence  string `json:"confidence"`
		Entropy     string `json:"entropy"`
		Validation  struct {
			Outcome string `json:"outcome"`
			Status  string `json:"status"`
		} `json:"validation"`
		Language    string `json:"language"`
		Line        int32  `json:"line"`
		ColumnStart int32  `json:"column_start"`
		ColumnEnd   int32  `json:"column_end"`
		Path        string `json:"path"`
		GitMetadata *struct {
			Commit struct {
				ID     string `json:"id"`
				Date   string `json:"date"`
				Author struct {
					Email string `json:"email"`
				} `json:"author"`
			} `json:"commit"`
			File struct {
				Path string `json:"path"`
			} `json:"file"`
		} `json:"git_metadata"`
	} `json:"finding"`
}

// ParseKingfisherReport parses Kingfisher's `--format json` output, hashes
// matched secrets in-memory, and discards raw secret snippets so zero plaintext
// credentials reach PostgreSQL or event logs.
func ParseKingfisherReport(content []byte, stripPrefix string) ([]SecretFinding, error) {
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var report kingfisherReport
	if err := json.Unmarshal(trimmed, &report); err != nil {
		return nil, fmt.Errorf("decode kingfisher report: %w", err)
	}

	findings := make([]SecretFinding, 0, len(report.Findings))
	for _, entry := range report.Findings {
		match := strings.TrimSpace(entry.Finding.Snippet)
		if match == "" {
			continue
		}
		ruleID := strings.TrimSpace(entry.Rule.ID)
		if ruleID == "" {
			ruleID = strings.TrimSpace(entry.Rule.Name)
		}
		filePath := ""
		commitSHA := ""
		commitDate := ""
		authorEmail := ""
		if entry.Finding.GitMetadata != nil {
			filePath = strings.TrimSpace(entry.Finding.GitMetadata.File.Path)
			commitSHA = strings.TrimSpace(entry.Finding.GitMetadata.Commit.ID)
			commitDate = strings.TrimSpace(entry.Finding.GitMetadata.Commit.Date)
			authorEmail = strings.TrimSpace(entry.Finding.GitMetadata.Commit.Author.Email)
		}
		if filePath == "" {
			filePath = strings.TrimSpace(entry.Finding.Path)
		}
		if stripPrefix != "" {
			filePath = strings.TrimPrefix(filePath, stripPrefix)
		}
		filePath = filepath.ToSlash(filePath)

		secretHash := HashSecret(match)
		outcome := strings.ToLower(strings.TrimSpace(entry.Finding.Validation.Outcome))
		verified := outcome == "active" || outcome == "valid"

		severity := mapKingfisherSeverity(outcome, entry.Finding.Confidence)
		startLine := entry.Finding.Line
		desc := strings.TrimSpace(entry.Rule.Description)
		if desc == "" {
			desc = strings.TrimSpace(entry.Rule.Title)
		}
		if desc == "" {
			desc = ruleID
		}
		secretType := strings.TrimSpace(entry.Rule.Name)
		if secretType == "" {
			secretType = ruleID
		}

		rawMeta := map[string]any{
			"rule_id":            ruleID,
			"rule_name":          entry.Rule.Name,
			"confidence":         entry.Finding.Confidence,
			"entropy":            entry.Finding.Entropy,
			"language":           entry.Finding.Language,
			"validation_outcome": entry.Finding.Validation.Outcome,
			"validation_status":  entry.Finding.Validation.Status,
			"commit":             commitSHA,
			"date":               commitDate,
			"fingerprint":        entry.Finding.Fingerprint,
			"line":               startLine,
			"column_start":       entry.Finding.ColumnStart,
			"column_end":         entry.Finding.ColumnEnd,
			"file":               filePath,
		}

		f := SecretFinding{
			Tool:        "kingfisher",
			RuleID:      ruleID,
			Description: desc,
			Severity:    severity,
			FilePath:    filePath,
			StartLine:   startLine,
			EndLine:     startLine,
			SecretType:  secretType,
			SecretHash:  secretHash,
			CommitSHA:   commitSHA,
			AuthorEmail: authorEmail,
			Verified:    verified,
			Metadata:    SafeMetadata(rawMeta),
		}
		f.Fingerprint = ComputeFingerprint(f.FilePath, f.StartLine, f.SecretHash)
		findings = append(findings, f)
	}
	if len(findings) == 0 {
		return nil, nil
	}
	return findings, nil
}

func mapKingfisherSeverity(outcome, confidence string) string {
	switch outcome {
	case "active", "valid":
		return "critical"
	case "inactive", "invalid", "revoked":
		return "low"
	}
	switch strings.ToLower(strings.TrimSpace(confidence)) {
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "high"
	}
}
