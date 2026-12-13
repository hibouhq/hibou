package advisory

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/store"
)

// Use a disposable PostgreSQL database. The warm case repeats one version,
// the batch case adds 100 distinct versions per transaction, and parallel
// writers contend on the same parent advisory.
func BenchmarkRangePersistence(b *testing.B) {
	url := os.Getenv("HIBOU_DATABASE_URL")
	if url == "" {
		b.Skip("requires HIBOU_DATABASE_URL")
	}
	db, err := store.New(url)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if err := store.Migrate(db); err != nil {
		b.Fatal(err)
	}
	ing := NewIngester(store.NewQueries(db), zerolog.Nop())
	for _, kind := range []string{"Warm", "Batch100", "Contended"} {
		b.Run(kind, func(b *testing.B) {
			name := "range-bench-" + uuid.NewString()
			ctx := b.Context()
			b.Cleanup(func() {
				if _, err := db.ExecContext(context.Background(), "DELETE FROM advisories WHERE canonical_id=$1", name); err != nil {
					b.Error(err)
				}
			})
			makeRows := func(start, n int) []AffectedRange {
				rows := make([]AffectedRange, n)
				for i := range rows {
					rows[i] = AffectedRange{Ecosystem: "npm", PackageName: name, Introduced: "1." + strconv.Itoa(start+i), Fixed: "2.0"}
				}
				return rows
			}
			write := func(rows []AffectedRange) error {
				_, err := ing.Ingest(ctx, "trivy", []IngestResult{{ProviderID: name, Title: name, RawData: json.RawMessage(`{}`), AffectedRanges: rows}})
				return err
			}
			warm := makeRows(0, 1)
			if err := write(warm); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			if kind == "Contended" {
				b.SetParallelism(3)
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						if err := write(warm); err != nil {
							b.Error(err)
							return
						}
					}
				})
				return
			}
			for i := range b.N {
				rows := warm
				if kind == "Batch100" {
					rows = makeRows(1+i*100, 100)
				}
				if err := write(rows); err != nil {
					b.Fatalf("batch %d: %v", i, err)
				}
			}
		})
	}
}
