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

	"github.com/hibouhq/hibou/internal/license"
)

// InventoryLicenseAssertion keeps one declaration before package deduplication.
// Occurrence identifies the package within the source, e.g. its CycloneDX
// bom-ref. Separate claims do not imply an AND or OR relationship.
type InventoryLicenseAssertion struct {
	Binding      *license.Binding `json:"binding,omitempty"`
	ComponentID  uuid.UUID        `json:"component_id"`
	SourceKind   string           `json:"source_kind"`
	Occurrence   string           `json:"occurrence"`
	Relationship string           `json:"relationship"`
	Licenses     []string         `json:"licenses"`
	Raw          []string         `json:"licenses_raw"`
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
		if (claim.Binding == nil && (len(claim.Licenses) == 0 || len(claim.Raw) == 0)) || claim.SourceKind == "" || (claim.Relationship != "expression" && claim.Relationship != "unspecified") {
			return nil, nil, errors.New("invalid license assertion")
		}
		if claim.Licenses == nil {
			claim.Licenses = []string{}
		}
		if claim.Raw == nil {
			claim.Raw = []string{}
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
			(license_set_id,component_id,binding_digest,source_kind,occurrence,relationship,licenses,licenses_raw,binding)
			SELECT $1,component_id,decode(digest,'hex'),source_kind,occurrence,relationship,COALESCE(licenses,'{}'),COALESCE(licenses_raw,'{}'),COALESCE(binding,'{}')
			FROM jsonb_to_recordset($2::jsonb) AS e(component_id uuid,digest text,source_kind text,
				occurrence text,relationship text,licenses text[],licenses_raw text[],binding jsonb)`, id, string(data)); err != nil {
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
		SELECT source_id,label,component_id,source_kind,occurrence,relationship,licenses,licenses_raw,binding
		FROM active_license_assertions WHERE snapshot_id=$1 AND org_id=$2
		ORDER BY source_id,component_id,binding_digest`, snapshotID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SourceLicenseAssertion
	for rows.Next() {
		var a SourceLicenseAssertion
		var binding []byte
		if err := rows.Scan(&a.SourceID, &a.Label, &a.ComponentID, &a.SourceKind, &a.Occurrence, &a.Relationship, pq.Array(&a.Licenses), pq.Array(&a.Raw), &binding); err != nil {
			return nil, err
		}
		if string(binding) != "{}" {
			if err := json.Unmarshal(binding, &a.Binding); err != nil {
				return nil, err
			}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

type LicenseProviderMetadataRow struct {
	Purl     string   `json:"purl"`
	Provider string   `json:"provider"`
	Licenses []string `json:"licenses"`
}

// UpsertLicenseProviderMetadata stores normalized public provider license
// declarations keyed by (purl, provider). Entries without licenses are skipped.
func (q *Queries) UpsertLicenseProviderMetadata(ctx context.Context, rows []LicenseProviderMetadataRow) error {
	if len(rows) == 0 {
		return nil
	}
	type key struct{ purl, provider string }
	dedup := make(map[key]LicenseProviderMetadataRow, len(rows))
	order := make([]key, 0, len(rows))
	for _, row := range rows {
		if row.Purl == "" || row.Provider == "" || len(row.Licenses) == 0 {
			continue
		}
		k := key{row.Purl, row.Provider}
		if _, ok := dedup[k]; !ok {
			order = append(order, k)
		}
		dedup[k] = row
	}
	if len(order) == 0 {
		return nil
	}
	batch := make([]LicenseProviderMetadataRow, 0, len(order))
	for _, k := range order {
		batch = append(batch, dedup[k])
	}
	for len(batch) > 0 {
		n := min(inventoryStageBatch, len(batch))
		data, err := json.Marshal(batch[:n])
		if err != nil {
			return err
		}
		if _, err := q.execer().ExecContext(ctx, `
			INSERT INTO license_provider_metadata (purl, provider, licenses, fetched_at)
			SELECT e.purl, e.provider, e.licenses, now()
			FROM jsonb_to_recordset($1::jsonb) AS e(purl text, provider text, licenses text[])
			ON CONFLICT (purl, provider) DO UPDATE SET
				licenses = EXCLUDED.licenses,
				fetched_at = now()`, string(data)); err != nil {
			return fmt.Errorf("upsert license provider metadata: %w", err)
		}
		batch = batch[n:]
	}
	return nil
}

// PurgeLicenseProviderMetadata removes stored Tier 4 metadata for one provider.
func (q *Queries) PurgeLicenseProviderMetadata(ctx context.Context, provider string) error {
	_, err := q.execer().ExecContext(ctx, `WITH cleared AS (DELETE FROM license_hash_checks WHERE $1='depsdev') DELETE FROM license_provider_metadata WHERE provider = $1`, provider)
	return err
}
