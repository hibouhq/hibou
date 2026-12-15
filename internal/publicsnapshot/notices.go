package publicsnapshot

import (
	"strings"

	"github.com/hibouhq/hibou/internal/depinventory"
	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
)

// Fill gaps only when every occurrence identifies the same public artifact.
// A bare SBOM coordinate cannot borrow a different build's files.
func (m *Manifest) Fill(all []depinventory.Component, shipped []notices.Component, private []string, evidence map[string]notices.Evidence) {
	records := map[Identity]Record{}
	for _, r := range m.Datasets.Licenses {
		records[r.Identity] = r
	}
	byPURL := map[string][]depinventory.Component{}
	for _, c := range all {
		byPURL[c.Purl] = append(byPURL[c.Purl], c)
	}
packages:
	for _, c := range shipped {
		old := evidence[c.Purl]
		if len(old.Files) > 0 || depsdev.IsPrivate(c.Purl, private) {
			continue
		}
		var match Identity
		var declared []string
		for _, occ := range byPURL[c.Purl] {
			if occ.Registry == "private" || len(occ.Declarations) == 0 {
				continue packages
			}
			for _, d := range occ.Declarations {
				id := Identity{c.Purl, d.Binding.Origin, d.Binding.Integrity}
				if _, ok := records[id]; !ok || match.PURL != "" && match != id || d.Binding.Repository != "" || d.Binding.Commit != "" {
					continue packages
				}
				match = id
				declared = append(declared, license.NormalizeSourceLicenses(d.Source, c.Ecosystem, d.Raw)...)
			}
		}
		r, ok := records[match]
		if !ok {
			continue
		}
		if old.Declared != "" {
			declared = append(declared, old.Declared)
		}
		if len(declared) == 0 {
			declared = r.Declared
		}
		var files []notices.File
		for _, f := range r.Files {
			files = append(files, notices.File{Path: f.Path, Text: f.Text})
		}
		e := notices.StoredEvidence("recovered evidence", declared, files)
		e.Issues = append(e.Issues, old.Issues...)
		if old.Notice != "" && strings.TrimSpace(e.Notice) != strings.TrimSpace(old.Notice) {
			e.Notice = strings.TrimSpace(strings.Join([]string{old.Notice, e.Notice}, "\n\n"))
		}
		evidence[c.Purl] = e
	}
}
