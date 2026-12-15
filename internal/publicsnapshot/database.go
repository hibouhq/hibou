package publicsnapshot

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/licenserecovery"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
)

// Read the persisted restrictions in the same transaction as the inventory.
func privateNamespaces(ctx context.Context, tx *sql.Tx, id uuid.UUID, installation []string) ([]string, error) {
	var org, repo pq.StringArray
	err := tx.QueryRowContext(ctx, `SELECT
 ARRAY(SELECT jsonb_array_elements_text(NULLIF(o.settings->'dependency_private_namespaces','null'::jsonb))),
 ARRAY(SELECT jsonb_array_elements_text(NULLIF(c.config#>'{dependencies,private_namespaces}','null'::jsonb)))
 FROM snapshots s JOIN organizations o ON o.id=s.org_id
 LEFT JOIN repo_incident_config c ON c.repo_id=s.repo_id
 WHERE s.id=$1 AND s.status<>'purged' AND s.inventory_set_id IS NOT NULL`, id).Scan(&org, &repo)
	if err != nil {
		return nil, err
	}
	return append(append(org, repo...), installation...), nil
}

// Export includes only registry packages with live exact public checksum
// matches. A lookup grant by itself never permits sharing. Private paths,
// local declarations, provider responses and project identifiers stay local.
func Export(ctx context.Context, db *sql.DB, inventory uuid.UUID, ttl time.Duration, installation ...string) (*Manifest, error) {
	if ttl <= 0 || ttl > maxAge {
		return nil, errors.New("validity must be positive and at most 720h")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	m := &Manifest{Transformation: archiveTransform, ID: uuid.New(), Generated: now, Expires: now.Add(ttl)}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	private, err := privateNamespaces(ctx, tx, inventory, installation)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
 WITH eligible AS (
 SELECT DISTINCT a.purl,h.origin,h.integrity,h.expires_at,a.repo_id,a.component_id,a.binding_digest
 FROM license_lookup_occurrences a
 JOIN snapshots s ON s.id=a.snapshot_id AND s.status<>'purged'
 JOIN license_hash_checks h ON h.org_id=a.org_id AND h.repo_id=a.repo_id AND h.component_id=a.component_id
 AND h.origin=a.binding->>'origin' AND h.integrity=a.binding->>'integrity'
 AND h.outcome='matched' AND h.expires_at>now()
 WHERE a.snapshot_id=$1 AND COALESCE(a.binding->>'repository','')='' AND COALESCE(a.binding->>'commit','')=''
 ), chosen AS (
 SELECT DISTINCT ON (a.purl,a.origin,a.integrity) a.purl,a.origin,a.integrity,a.repo_id,a.component_id,a.binding_digest,
 LEAST(a.expires_at,r.expires_at) AS until,r.provider IS NOT NULL AS found
 FROM eligible a
 LEFT JOIN license_resolutions r ON r.repo_id=a.repo_id AND r.component_id=a.component_id
 AND r.binding_digest=a.binding_digest AND r.expires_at>now() AND r.provider=a.origin
 AND r.evidence->>'integrity'=a.integrity AND r.evidence->>'reason' IS DISTINCT FROM 'integrity_mismatch'
 AND jsonb_typeof(r.evidence->'files')='array'
 ORDER BY a.purl,a.origin,a.integrity,found DESC,a.binding_digest
 LIMIT $2
 )
 SELECT a.purl,a.origin,a.integrity,a.until,r.evidence->'archive_declarations',r.evidence->'files'
 FROM chosen a LEFT JOIN license_resolutions r ON a.found AND r.repo_id=a.repo_id
 AND r.component_id=a.component_id AND r.binding_digest=a.binding_digest
 ORDER BY a.purl,a.origin,a.integrity`, inventory, maxRecords+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	size := 0
	for count := 0; rows.Next(); count++ {
		if count >= maxRecords {
			return nil, errors.New("too many public records for one snapshot")
		}
		var rec Record
		var expires time.Time
		var declarations, files []byte
		if err := rows.Scan(&rec.PURL, &rec.Origin, &rec.Integrity, &expires, &declarations, &files); err != nil {
			return nil, err
		}
		if depsdev.IsPrivate(rec.PURL, private) {
			continue
		}
		if !rec.valid() {
			return nil, errors.New("invalid public package identity")
		}
		if expires.Before(m.Expires) {
			m.Expires = expires
		}
		size += len(files) + len(declarations) + len(rec.PURL)
		if size > maxData {
			return nil, errors.New("snapshot exceeds 32 MiB")
		}
		if len(files) == 0 {
			m.Unresolved = append(m.Unresolved, rec.Identity)
			continue
		}
		if err := json.Unmarshal(files, &rec.Files); err != nil {
			return nil, err
		}
		if len(declarations) > 0 {
			if err := json.Unmarshal(declarations, &rec.Declared); err != nil {
				return nil, err
			}
		}
		m.Datasets.Licenses = append(m.Datasets.Licenses, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return m, m.validate(time.Now())
}

type classified struct {
	Identity
	Licenses []string       `json:"licenses"`
	Evidence map[string]any `json:"evidence"`
}

// Import verifies and classifies before acquiring locks. Replace only this
// inventory's activation, in one transaction. No public grants are created.
func Import(ctx context.Context, db *sql.DB, inventory uuid.UUID, file, trust string, installation ...string) (int64, error) {
	m, err := Load(file, trust)
	if err != nil {
		return 0, err
	}
	records := make([]classified, 0, len(m.Datasets.Licenses))
	for _, r := range m.Datasets.Licenses {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		files := make(map[string][]byte, len(r.Files))
		for _, f := range r.Files {
			files[f.Path] = []byte(f.Text)
		}
		result := licenserecovery.ClassifyArchive(r.Origin, r.Integrity, r.Declared, files)
		records = append(records, classified{r.Identity, result.Licenses, result.Evidence})
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var target uuid.UUID
	if err := tx.QueryRowContext(ctx, `SELECT id FROM snapshots WHERE id=$1 AND status!='purged' AND inventory_set_id IS NOT NULL FOR UPDATE`, inventory).Scan(&target); err != nil {
		return 0, fmt.Errorf("target inventory: %w", err)
	}
	private, err := privateNamespaces(ctx, tx, target, installation)
	if err != nil {
		return 0, err
	}
	eligible := records[:0]
	for _, record := range records {
		if !depsdev.IsPrivate(record.PURL, private) {
			eligible = append(eligible, record)
		}
	}
	raw, err := json.Marshal(eligible)
	if err != nil {
		return 0, err
	}
	var prior uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT manifest_id FROM public_snapshot_imports WHERE snapshot_id=$1 AND generated_at >= $2`, target, m.Generated).Scan(&prior)
	if err == nil && prior != m.ID {
		return 0, errors.New("refusing to roll back a newer public snapshot")
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM public_snapshot_imports WHERE snapshot_id=$1", target); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public_snapshot_imports(snapshot_id,manifest_id,generated_at,expires_at)
 VALUES($1,$2,$3,$4)`, target, m.ID, m.Generated, m.Expires); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, `
 WITH matches AS (
 SELECT DISTINCT a.component_id,a.binding_digest,a.purl,a.binding->>'origin' AS origin,a.binding->>'integrity' AS integrity
 FROM license_lookup_occurrences a WHERE a.snapshot_id=$1
 AND COALESCE(a.binding->>'repository','')='' AND COALESCE(a.binding->>'commit','')=''
 ), records AS MATERIALIZED (
 SELECT * FROM jsonb_to_recordset($2::jsonb) AS x(purl text,origin text,integrity text,licenses text[],evidence jsonb)
 ), bound AS MATERIALIZED (
 SELECT a.*,pg_column_size(x.evidence) AS bytes FROM matches a JOIN records x USING(purl,origin,integrity)
 )
 INSERT INTO offline_license_files(snapshot_id,component_id,binding_digest,licenses,evidence)
 SELECT $1,a.component_id,a.binding_digest,COALESCE(x.licenses,'{}'),x.evidence
 FROM bound a JOIN records x USING(purl,origin,integrity)
 WHERE (SELECT sum(bytes) FROM bound)<=67108864`, target, raw)
	if err != nil {
		return 0, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, errors.New("no eligible matches or expanded evidence exceeds 64 MiB, previous snapshot retained")
	}
	if !m.Expires.After(time.Now()) {
		return 0, errors.New("snapshot expired during import")
	}
	return n, tx.Commit()
}

func Revoke(ctx context.Context, db *sql.DB, inventory uuid.UUID) error {
	_, err := db.ExecContext(ctx, "DELETE FROM public_snapshot_imports WHERE snapshot_id=$1", inventory)
	return err
}
