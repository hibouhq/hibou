package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// InventoryLicenseAssertion keeps one declaration before package deduplication.
// Occurrence identifies the package within the source, e.g. its CycloneDX
// bom-ref. Separate claims do not imply an AND or OR relationship.
type InventoryLicenseAssertion struct {
	ComponentID  uuid.UUID `json:"component_id"`
	SourceKind   string    `json:"source_kind"`
	Occurrence   string    `json:"occurrence"`
	Relationship string    `json:"relationship"`
	Licenses     []string  `json:"licenses"`
	Raw          []string  `json:"licenses_raw"`
}

type assertionEntry struct {
	InventoryLicenseAssertion
	Digest       string `json:"digest"`
	encodedBytes int
}

// Hash each occurrence separately so input order and repeated identical
// declarations do not change the set. Keep conflicting declarations intact.
func assertionEntries(doc InventoryDocument) ([]assertionEntry, []byte, error) {
	members := make(map[uuid.UUID]struct{}, len(doc.Rows))
	for _, row := range doc.Rows {
		members[row.ComponentID] = struct{}{}
	}
	entries := make([]assertionEntry, 0, len(doc.LicenseAssertions))
	for _, claim := range doc.LicenseAssertions {
		if _, ok := members[claim.ComponentID]; !ok {
			return nil, nil, errors.New("license assertion outside source inventory")
		}
		if len(claim.Licenses) == 0 || len(claim.Raw) == 0 || claim.SourceKind == "" || (claim.Relationship != "expression" && claim.Relationship != "unspecified") {
			return nil, nil, errors.New("invalid license assertion")
		}
		data, err := json.Marshal(claim)
		if err != nil {
			return nil, nil, err
		}
		digest := sha256.Sum256(data)
		entries = append(entries, assertionEntry{claim, hex.EncodeToString(digest[:]), len(data) + 80})
	}
	slices.SortFunc(entries, func(a, b assertionEntry) int { return strings.Compare(a.Digest, b.Digest) })
	entries = slices.CompactFunc(entries, func(a, b assertionEntry) bool { return a.Digest == b.Digest })
	h := sha256.New()
	for i := range entries {
		h.Write([]byte(entries[i].Digest))
	}
	return entries, h.Sum(nil), nil
}

// Called inside the source transaction. A concurrent insert waits for the
// winner to finish its entries. A cache hit never rewrites the header.
func (q *Queries) storeLicenseAssertions(ctx context.Context, orgID uuid.UUID, doc InventoryDocument) (*int64, error) {
	if len(doc.LicenseAssertions) == 0 {
		return nil, nil
	}
	entries, digest, err := assertionEntries(doc)
	if err != nil {
		return nil, err
	}
	var id int64
	err = q.tx.QueryRowContext(ctx, `INSERT INTO license_assertion_sets(org_id,digest) VALUES($1,$2)
		ON CONFLICT (org_id,digest) DO NOTHING RETURNING id`, orgID, digest).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = q.tx.QueryRowContext(ctx, `SELECT id FROM license_assertion_sets WHERE org_id=$1 AND digest=$2 FOR KEY SHARE`, orgID, digest).Scan(&id)
		return &id, err
	}
	if err != nil {
		return nil, err
	}
	for len(entries) > 0 {
		// Keep both row count and encoded size bounded. A single oversized
		// declaration travels alone, subject to the artifact upload limit.
		n, size := 1, entries[0].encodedBytes
		for n < min(inventoryStageBatch, len(entries)) && size+entries[n].encodedBytes <= 1<<20 {
			size += entries[n].encodedBytes
			n++
		}
		data, err := json.Marshal(entries[:n])
		if err != nil {
			return nil, err
		}
		if _, err = q.tx.ExecContext(ctx, `INSERT INTO license_assertion_set_entries
			(license_set_id,component_id,binding_digest,source_kind,occurrence,relationship,licenses,licenses_raw)
			SELECT $1,component_id,decode(digest,'hex'),source_kind,occurrence,relationship,licenses,licenses_raw
			FROM jsonb_to_recordset($2::jsonb) AS e(component_id uuid,digest text,source_kind text,
				occurrence text,relationship text,licenses text[],licenses_raw text[])`, id, string(data)); err != nil {
			return nil, fmt.Errorf("insert license assertions: %w", err)
		}
		entries = entries[n:]
	}
	return &id, nil
}

// ClearSourceLicenseAssertions drops stale evidence without treating an empty
// SBOM as proof that all dependencies disappeared.
func (q *Queries) ClearSourceLicenseAssertions(ctx context.Context, snapshotID uuid.UUID, label string) error {
	_, err := q.execer().ExecContext(ctx, `UPDATE inventory_sources
		SET license_set_id=NULL,license_origin_artifact_id=NULL
		WHERE snapshot_id=$1 AND label=$2 AND license_set_id IS NOT NULL`, snapshotID, label)
	return err
}

type SourceLicenseAssertion struct {
	InventoryLicenseAssertion
	SourceID int64
	Label    string
}

// ListSourceLicenseAssertions reads active, source-local evidence for one
// snapshot. Reused claims remain tied to the original artifact's lifecycle.
func (q *Queries) ListSourceLicenseAssertions(ctx context.Context, orgID, snapshotID uuid.UUID) ([]SourceLicenseAssertion, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
		SELECT src.id,src.label,e.component_id,e.source_kind,e.occurrence,e.relationship,e.licenses,e.licenses_raw
		FROM snapshots s
		JOIN inventory_sources src ON src.snapshot_id=s.id
		JOIN license_assertion_sets ls ON ls.id=src.license_set_id AND ls.org_id=s.org_id
		JOIN license_assertion_set_entries e ON e.license_set_id=ls.id
		JOIN inventory_set_components c ON c.set_id=src.set_id AND c.component_id=e.component_id
		LEFT JOIN snapshot_artifacts a ON a.id=src.artifact_id
		WHERE s.id=$1 AND s.org_id=$2 AND a.revoked_at IS NULL
		AND (src.license_origin_artifact_id IS NULL OR EXISTS (
			SELECT FROM snapshot_artifacts original JOIN snapshots os ON os.id=original.snapshot_id
			WHERE original.id=src.license_origin_artifact_id AND os.org_id=s.org_id AND original.revoked_at IS NULL))
		ORDER BY src.id,e.component_id,e.binding_digest`, snapshotID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SourceLicenseAssertion
	for rows.Next() {
		var a SourceLicenseAssertion
		if err := rows.Scan(&a.SourceID, &a.Label, &a.ComponentID, &a.SourceKind, &a.Occurrence, &a.Relationship, pq.Array(&a.Licenses), pq.Array(&a.Raw)); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
