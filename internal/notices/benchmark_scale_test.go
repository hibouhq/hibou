package notices

import (
	"context"
	"fmt"
	"testing"
)

// BenchmarkNoticesBuildContext20000Components measures notice assembly and
// Markdown rendering across 20,000 preclassified MIT components (20 distinct
// notice texts) with worker classifications matching the current classifier.
func BenchmarkNoticesBuildContext20000Components(b *testing.B) {
	const total = 20000
	classifier := fakeClassifier{}
	version := classifier.Version()

	texts := make([]string, 20)
	for i := range texts {
		texts[i] = fmt.Sprintf("MIT License\n\nCopyright (c) 2026 Vendor %02d\n\nPermission is hereby granted, free of charge...\n", i)
	}

	components := make([]Component, total)
	evidence := make(map[string]Evidence, total)
	for i := range components {
		purl := fmt.Sprintf("pkg:npm/scale-pkg-%05d@1.0.%d", i, i%10)
		components[i] = Component{
			Purl:      purl,
			Name:      fmt.Sprintf("scale-pkg-%05d", i),
			Version:   fmt.Sprintf("1.0.%d", i%10),
			Ecosystem: "npm",
		}
		evidence[purl] = Evidence{
			Found:    true,
			Declared: "MIT",
			Files: []File{{
				Path:         "LICENSE",
				Text:         texts[i%len(texts)],
				License:      "MIT",
				Confidence:   1,
				ClassifiedBy: version,
			}},
		}
	}

	in := Input{
		Components: components,
		Evidence:   evidence,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		out, err := BuildContext(context.Background(), in, classifier, FormatMarkdown)
		if err != nil {
			b.Fatal(err)
		}
		if len(out.Blocking) != 0 || out.Rendered == "" {
			b.Fatalf("unexpected blocking=%d rendered_len=%d", len(out.Blocking), len(out.Rendered))
		}
	}
}
