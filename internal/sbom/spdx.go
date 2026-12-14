package sbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/hibouhq/hibou/internal/license"
)

type spdxDocument struct {
	SPDXVersion string        `json:"spdxVersion"`
	DocumentNS  string        `json:"documentNamespace"`
	Packages    []spdxPackage `json:"packages"`
}

type spdxPackage struct {
	SPDXID           string            `json:"SPDXID"`
	Name             string            `json:"name"`
	VersionInfo      string            `json:"versionInfo"`
	LicenseConcluded string            `json:"licenseConcluded"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs"`
}

type spdxExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceLocator  string `json:"referenceLocator"`
	ReferenceType     string `json:"referenceType"`
}

func ParseSPDXJSON(data []byte) ([]ParsedComponent, error) {
	var doc spdxDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode spdx json: %w", err)
	}
	if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(doc.SPDXVersion)), "SPDX-") {
		return nil, errors.New("sbom is not an SPDX JSON document")
	}

	components := make([]ParsedComponent, 0, len(doc.Packages))
	documentNamePrefix := strings.TrimSpace(doc.DocumentNS)
	if documentNamePrefix != "" && !strings.HasSuffix(documentNamePrefix, "#") {
		documentNamePrefix += "#"
	}
	for _, pkg := range doc.Packages {
		if shouldSkipSPDXPackage(pkg, documentNamePrefix) {
			continue
		}

		version := strings.TrimSpace(pkg.VersionInfo)
		purl := spdxPackagePURL(pkg.ExternalRefs)
		name := canonicalComponentName(purl, "", pkg.Name)
		ecosystem := ecosystemFromPURL(purl)
		var claims []LicenseClaim
		for _, field := range []struct{ kind, raw string }{{"spdx-concluded", pkg.LicenseConcluded}, {"spdx-declared", pkg.LicenseDeclared}} {
			if field.raw == "" {
				continue
			}
			raw := []string{field.raw}
			if normalized := license.NormalizeSourceLicenses("spdx", ecosystem, raw); len(normalized) > 0 {
				claims = append(claims, LicenseClaim{SourceKind: field.kind, Occurrence: pkg.SPDXID, Relationship: "expression", Raw: raw, Licenses: normalized})
			}
		}
		components = append(components, ParsedComponent{
			LicenseClaims: claims,
			PURL:          purl,
			Name:          name,
			Version:       version,
			Ecosystem:     ecosystem,
			Licenses:      license.NormalizeSourceLicenses("spdx", ecosystem, []string{pkg.LicenseConcluded, pkg.LicenseDeclared}),
		})
	}

	return components, nil
}

func shouldSkipSPDXPackage(pkg spdxPackage, documentNamePrefix string) bool {
	if strings.EqualFold(strings.TrimSpace(pkg.SPDXID), "SPDXRef-DOCUMENT") {
		return true
	}
	if documentNamePrefix == "" {
		return false
	}
	name := strings.TrimSpace(pkg.Name)
	if name == "" {
		return false
	}
	return strings.HasPrefix(name, documentNamePrefix)
}

func spdxPackagePURL(refs []spdxExternalRef) string {
	for _, ref := range refs {
		referenceType := strings.TrimSpace(ref.ReferenceType)
		referenceCategory := strings.TrimSpace(ref.ReferenceCategory)
		if !strings.EqualFold(referenceType, "purl") && !strings.EqualFold(referenceCategory, "PACKAGE-MANAGER") {
			continue
		}
		purl := strings.TrimSpace(ref.ReferenceLocator)
		if strings.HasPrefix(purl, "pkg:") {
			return purl
		}
	}
	return ""
}
