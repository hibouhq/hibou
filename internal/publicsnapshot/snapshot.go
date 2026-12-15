// Package publicsnapshot implements ADR-060 public dataset snapshots.
// The signed in-toto predicate carries typed datasets. It never grants
// permission to contact a registry or to look up a package by name.
package publicsnapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/depinventory"
	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
)

const (
	predicateType = "https://hibou.dev/public-snapshot/v1"
	statementType = "https://in-toto.io/Statement/v1"
	maxData       = 32 << 20
	maxRecords    = 20000
	maxAge        = 30 * 24 * time.Hour
)

const archiveTransform = "Verified registry archive files and normalized declarations. Classify locally on replay."

type Manifest struct {
	Transformation string    `json:"transformation"`
	ID             uuid.UUID `json:"id"`
	Generated      time.Time `json:"generated"`
	Expires        time.Time `json:"expires"`
	Datasets       struct {
		Licenses []Record `json:"licenses,omitempty"`
	} `json:"datasets"`
	Unresolved []Identity `json:"unresolved,omitempty"`
}

type Identity struct {
	PURL      string `json:"purl"`
	Origin    string `json:"origin"`
	Integrity string `json:"integrity"`
}

type Record struct {
	Identity
	Declared []string `json:"archive_declarations,omitempty"`
	Files    []Text   `json:"files"`
}

type Text struct {
	Path string `json:"path"`
	Text string `json:"text"`
}

func (id Identity) valid() bool {
	k, canonical, ok := depsdev.ParsePurl(id.PURL)
	if !ok || len(id.PURL) > 1024 || strings.Replace(id.PURL, "pkg:npm/@", "pkg:npm/%40", 1) != strings.Replace(canonical, "pkg:npm/@", "pkg:npm/%40", 1) {
		return false
	}
	if _, _, ok := depsdev.ArtifactHash(k.System, id.Integrity); !ok {
		return false
	}
	_, reason := licenseresolve.Eligible(license.Binding{Origin: id.Origin, Integrity: id.Integrity}, id.PURL, nil, licenseresolve.Routes{NPM: true, Cargo: true, PyPI: true, Maven: true, NuGet: true, RubyGems: true})
	return reason == ""
}

func (m *Manifest) validate(now time.Time) error {
	if m.Transformation != archiveTransform {
		return errors.New("unknown snapshot transformation")
	}
	if m.ID == uuid.Nil || m.Generated.IsZero() || m.Generated.After(now) || !m.Expires.After(now) || m.Expires.Sub(m.Generated) > maxAge {
		return errors.New("invalid or expired public snapshot")
	}
	if len(m.Datasets.Licenses) == 0 || len(m.Datasets.Licenses)+len(m.Unresolved) > maxRecords {
		return errors.New("empty or oversized public snapshot")
	}
	seen := map[Identity]bool{}
	for _, id := range m.Unresolved {
		if !id.valid() || seen[id] {
			return errors.New("invalid or duplicate unresolved identity")
		}
		seen[id] = true
	}
	for _, r := range m.Datasets.Licenses {
		if !r.valid() || seen[r.Identity] || len(r.Files) == 0 || len(r.Files) > 24 || len(r.Declared) > 32 {
			return errors.New("invalid or duplicate package evidence")
		}
		seen[r.Identity] = true
		for _, d := range r.Declared {
			if len(d) > 4096 || !license.ListedExpression(d) {
				return errors.New("invalid archive declaration")
			}
		}
		paths := map[string]bool{}
		total := 0
		for _, f := range r.Files {
			total += len(f.Text)
			if paths[f.Path] || !fs.ValidPath(f.Path) || len(f.Path) > 1024 || strings.ContainsAny(f.Path, "\\\x00\r\n") || !notices.IsEvidenceFile(path.Base(f.Path)) || len(f.Text) > 1<<20 || total > 4<<20 || strings.ContainsRune(f.Text, 0) || strings.TrimSpace(f.Text) == "" {
				return errors.New("invalid package text")
			}
			paths[f.Path] = true
		}
	}
	return nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (m Manifest) Sign(key []byte, now time.Time) ([]byte, error) {
	m.Transformation = archiveTransform
	if err := m.validate(now); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxData {
		return nil, errors.New("snapshot exceeds 32 MiB")
	}
	return depinventory.SignStatement(depinventory.Statement{Type: statementType, PredicateType: predicateType, Subject: []depinventory.Subject{{Name: "snapshot.json", Digest: map[string]string{"sha256": digest(raw)}}}, Predicate: raw}, key)
}

func Verify(data, key []byte, now time.Time) (*Manifest, error) {
	if len(data) > 2*maxData {
		return nil, errors.New("snapshot envelope too large")
	}
	st, env, err := depinventory.ParseAttestation(data)
	if err != nil {
		return nil, err
	}
	if env == nil || env.PayloadType != "application/vnd.in-toto+json" || len(env.Signatures) != 1 || len(st.Predicate) > maxData {
		return nil, errors.New("expected signed snapshot")
	}
	if err := depinventory.VerifyEnvelope(env, key); err != nil {
		return nil, err
	}
	if st.Type != statementType || st.PredicateType != predicateType || len(st.Subject) != 1 || st.Subject[0].Name != "snapshot.json" || st.Subject[0].Digest["sha256"] != digest(st.Predicate) {
		return nil, errors.New("invalid snapshot schema or digest")
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(st.Predicate))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if err := m.validate(now); err != nil {
		return nil, err
	}
	return &m, nil
}

func readBounded(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s exceeds size limit", name)
	}
	return b, err
}

func Load(name, trust string) (*Manifest, error) {
	key, err := readBounded(trust, 64<<10)
	if err != nil {
		return nil, err
	}
	data, err := readBounded(name, 2*maxData)
	if err != nil {
		return nil, err
	}
	return Verify(data, key, time.Now())
}
