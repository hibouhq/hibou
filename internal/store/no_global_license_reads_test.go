package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestNoGlobalLicenseReadsInGeneratedQueries(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join("dbgen", "*.sql.go"))
	if err != nil {
		t.Fatalf("glob dbgen: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("expected dbgen/*.sql.go files")
	}
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`\bc\.licenses\b`),
		regexp.MustCompile(`,\s*licenses\s+FROM\s+components\b`),
		regexp.MustCompile(`(?i)\bSELECT\s+(?:DISTINCT\s+)?(?:c\.)?\*\s+FROM\s+components\b`),
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		text := string(data)
		for _, re := range patterns {
			if loc := re.FindStringIndex(text); loc != nil {
				line := strings.Count(text[:loc[0]], "\n") + 1
				t.Errorf("%s:%d still reads global components.licenses (%s)", file, line, re.String())
			}
		}
	}
}
