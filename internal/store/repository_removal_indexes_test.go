package store

import (
	"context"
	"strings"
	"testing"
)

// TestRepositoryRemovalForeignKeysAreIndexed fails when a foreign key that
// repository removal cascades through has no index starting with its columns.
// Each such key makes PostgreSQL scan the whole child table once per deleted
// parent row, which pushed the removal of large repositories past the 60s
// request and statement timeouts (migration 00085).
// An IS NOT NULL index covers FK lookups; other partial indexes may not.
func TestRepositoryRemovalForeignKeysAreIndexed(t *testing.T) {
	db := openSecretScanTestDB(t)
	rows, err := db.QueryContext(context.Background(), `
WITH RECURSIVE removed(rel) AS (
	SELECT 'repositories'::regclass
	UNION
	SELECT c.conrelid::regclass
	FROM pg_constraint c JOIN removed r ON c.confrelid = r.rel
	WHERE c.contype = 'f' AND c.confdeltype = 'c'
)
SELECT c.conrelid::regclass::text || '(' ||
	(SELECT string_agg(a.attname, ',' ORDER BY k.ord)
	 FROM unnest(c.conkey) WITH ORDINALITY k(attnum, ord)
	 JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum) || ') -> ' ||
	c.confrelid::regclass::text
FROM pg_constraint c
WHERE c.contype = 'f'
  AND c.confrelid IN (SELECT rel FROM removed)
  AND NOT EXISTS (
	SELECT 1 FROM pg_index i
	WHERE i.indrelid = c.conrelid
	  AND i.indisvalid AND i.indisready
	  AND (i.indpred IS NULL OR
		(array_length(c.conkey, 1) = 1 AND
		 pg_get_expr(i.indpred, i.indrelid) = (
			SELECT '(' || quote_ident(a.attname) || ' IS NOT NULL)'
			FROM pg_attribute a
			WHERE a.attrelid = c.conrelid AND a.attnum = c.conkey[1])))
	  AND i.indnkeyatts >= array_length(c.conkey, 1)
	  AND (i.indkey::int2[])[0:array_length(c.conkey, 1) - 1] @> c.conkey
	  AND (i.indkey::int2[])[0:array_length(c.conkey, 1) - 1] <@ c.conkey)
ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var missing []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			t.Fatal(err)
		}
		missing = append(missing, key)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(missing) > 0 {
		t.Fatalf("foreign keys reached by repository removal have no index (add one in a migration):\n%s", strings.Join(missing, "\n"))
	}
}
