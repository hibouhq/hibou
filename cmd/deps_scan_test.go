package cmd

import (
	"slices"
	"strings"
	"testing"
)

func TestScanCoverageAndIndex(t *testing.T) {
	rows := make([]scanRow, 3)
	for i := range rows {
		rows[i].Purl = "pkg:npm/example@1.0.0"
	}
	rows[0].Version = "1.0.0"
	rows[2].Version = "1.0.0"
	keys, idx := indexScanRows(rows)
	if len(keys) != 1 || !slices.Equal(idx[keys[0]], []int{0, 2}) {
		t.Fatalf("index %v %v", keys, idx)
	}
	for _, matched := range []bool{false, true} {
		r := &scanReport{Rows: rows, Matched: matched, UncheckedTotal: 5}
		r.Summary = summarize(r)
		var out strings.Builder
		if err := writeScanTable(&out, r); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "✓") || strings.Contains(out.String(), "0 vulnerable") || !strings.Contains(out.String(), "3 unchecked") || !strings.Contains(out.String(), "2 unchecked hidden") {
			t.Error(out.String())
		}
	}
}
