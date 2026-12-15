package sbom

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/hibouhq/hibou/internal/license"
)

// LicenseClaim retains declaration provenance even when the inventory
// collapses several package occurrences into one component.
type LicenseClaim struct {
	Binding      *license.Binding
	SourceKind   string
	Occurrence   string
	Relationship string
	Raw          []string
	Licenses     []string
}

type ParsedComponent struct {
	LicenseClaims []LicenseClaim `json:"-"`
	PURL          string
	Name          string
	Version       string
	Ecosystem     string
	Licenses      []string
	BomRefs       []string
	// Properties are the CycloneDX component properties, by name; a name
	// may repeat (one "hibou:scope" per scope). The built-in extractor
	// carries relationship, scope, module and registry this way
	// (ADR-045 §5).
	Properties map[string][]string
}

type ParsedDependency struct {
	Ref       string
	DependsOn []string
}

type cycloneDXDocument struct {
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Component *cycloneDXComponent `json:"component"`
	} `json:"metadata"`
	Components   []cycloneDXComponent  `json:"components"`
	Dependencies []cycloneDXDependency `json:"dependencies"`
}

type cycloneDXHash struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

type cycloneDXComponent struct {
	Type   string          `json:"type"`
	Hashes []cycloneDXHash `json:"hashes"`
	// Group carries the namespace CycloneDX splits off the name (npm scope,
	// Maven groupId); dropping it made hibou query advisories under the bare
	// name — see canonicalComponentName.
	Group      string               `json:"group"`
	Name       string               `json:"name"`
	Version    string               `json:"version"`
	PURL       string               `json:"purl"`
	BomRef     string               `json:"bom-ref"`
	Licenses   []cycloneDXLicense   `json:"licenses"`
	Components []cycloneDXComponent `json:"components"`
	Properties []cycloneDXProperty  `json:"properties"`
}

type cycloneDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func componentProperties(entries []cycloneDXProperty) map[string][]string {
	if len(entries) == 0 {
		return nil
	}
	out := make(map[string][]string, len(entries))
	for _, entry := range entries {
		name := strings.TrimSpace(entry.Name)
		value := strings.TrimSpace(entry.Value)
		if name == "" || value == "" {
			continue
		}
		out[name] = append(out[name], value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

type cycloneDXLicense struct {
	Expression string `json:"expression"`
	License    struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
}

func cycloneDXClaim(ecosystem, ref string, entries []cycloneDXLicense) LicenseClaim {
	if len(entries) == 0 {
		return LicenseClaim{}
	}
	raw := make([]string, 0, len(entries))
	for _, entry := range entries {
		value := entry.License.ID
		if strings.TrimSpace(value) == "" {
			value = entry.Expression
		}
		if strings.TrimSpace(value) == "" {
			value = entry.License.Name
		}
		raw = append(raw, value)
	}
	claim := LicenseClaim{SourceKind: "cyclonedx", Occurrence: ref, Relationship: "unspecified", Raw: raw,
		Licenses: license.NormalizeSourceLicenses("cyclonedx", ecosystem, raw)}
	if len(entries) == 1 && strings.TrimSpace(entries[0].Expression) != "" && strings.TrimSpace(entries[0].License.ID) == "" {
		claim.Relationship = "expression"
	}
	return claim
}

type cycloneDXDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type parsedCycloneDXGraph struct {
	Components           []ParsedComponent
	Dependencies         []ParsedDependency
	RootBomRef           string
	BomRefComponentIndex map[string]int
}

func ParseCycloneDXJSON(data []byte) ([]ParsedComponent, error) {
	parsed, err := parseCycloneDXJSONGraph(data)
	if err != nil {
		return nil, err
	}
	return parsed.Components, nil
}

func ParseCycloneDXJSONGraph(data []byte) ([]ParsedComponent, []ParsedDependency, string, map[string]int, error) {
	parsed, err := parseCycloneDXJSONGraph(data)
	if err != nil {
		return nil, nil, "", nil, err
	}
	return parsed.Components, parsed.Dependencies, parsed.RootBomRef, parsed.BomRefComponentIndex, nil
}

func parseCycloneDXJSONGraph(data []byte) (parsedCycloneDXGraph, error) {
	var doc cycloneDXDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return parsedCycloneDXGraph{}, fmt.Errorf("decode cyclonedx json: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(doc.BOMFormat), "CycloneDX") {
		return parsedCycloneDXGraph{}, errors.New("sbom is not a CycloneDX JSON document")
	}

	parsed := parsedCycloneDXGraph{
		Components:           make([]ParsedComponent, 0),
		Dependencies:         make([]ParsedDependency, 0, len(doc.Dependencies)),
		RootBomRef:           strings.TrimSpace(componentBomRef(doc.Metadata.Component)),
		BomRefComponentIndex: make(map[string]int),
	}
	seen := map[string]int{}
	if doc.Metadata.Component != nil {
		collectCycloneDXComponent(*doc.Metadata.Component, seen, &parsed)
	}
	for _, component := range doc.Components {
		collectCycloneDXComponent(component, seen, &parsed)
	}
	for _, dependency := range doc.Dependencies {
		ref := strings.TrimSpace(dependency.Ref)
		if ref == "" {
			continue
		}
		dependsOn := make([]string, 0, len(dependency.DependsOn))
		seenDepends := make(map[string]struct{}, len(dependency.DependsOn))
		for _, candidate := range dependency.DependsOn {
			trimmed := strings.TrimSpace(candidate)
			if trimmed == "" {
				continue
			}
			if _, ok := seenDepends[trimmed]; ok {
				continue
			}
			seenDepends[trimmed] = struct{}{}
			dependsOn = append(dependsOn, trimmed)
		}
		parsed.Dependencies = append(parsed.Dependencies, ParsedDependency{Ref: ref, DependsOn: dependsOn})
	}

	return parsed, nil
}

// Use a single strong artifact checksum when the producer explicitly
// labels a Maven or NuGet library public. Conflicting digests stay local.
func archiveClaim(c cycloneDXComponent, ecosystem string) *LicenseClaim {
	if c.Type != "library" || (ecosystem != "nuget" && ecosystem != "maven") || len(c.Hashes) == 0 {
		return nil
	}
	public := false
	for _, p := range c.Properties {
		switch p.Name {
		case "hibou:license-binding":
			return nil
		case "hibou:registry":
			if p.Value != "public" {
				return nil
			}
			public = true
		}
	}
	if !public {
		return nil
	}
	sums := map[string]string{}
	for _, h := range c.Hashes {
		var value string
		switch h.Algorithm {
		case "SHA-256", "SHA-512":
			digest, err := hex.DecodeString(h.Content)
			if err != nil {
				return nil
			}
			if h.Algorithm == "SHA-512" {
				if len(digest) != 64 {
					return nil
				}
				value = "sha512-" + base64.StdEncoding.EncodeToString(digest)
			} else {
				if len(digest) != 32 {
					return nil
				}
				value = strings.ToLower(h.Content)
			}
		default:
			continue
		}
		if prior := sums[h.Algorithm]; prior != "" && prior != value {
			return nil
		}
		sums[h.Algorithm] = value
	}
	integrity := sums["SHA-512"]
	if integrity == "" {
		integrity = sums["SHA-256"]
	}
	if integrity == "" {
		return nil
	}
	return &LicenseClaim{SourceKind: "inventory:cyclonedx", Occurrence: c.BomRef, Relationship: "unspecified", Binding: &license.Binding{Origin: ecosystem, Integrity: integrity}}
}

func collectCycloneDXComponent(component cycloneDXComponent, seen map[string]int, parsed *parsedCycloneDXGraph) {
	purl := strings.TrimSpace(component.PURL)
	version := strings.TrimSpace(component.Version)
	name := canonicalComponentName(purl, component.Group, component.Name)
	bomRef := strings.TrimSpace(component.BomRef)
	if purl != "" && version != "" {
		ecosystem := ecosystemFromPURL(purl)
		if ecosystem != "" {
			key := purl + "@" + version
			claim := cycloneDXClaim(ecosystem, bomRef, component.Licenses)
			index, ok := seen[key]
			if !ok {
				index = len(parsed.Components)
				seen[key] = index
				parsed.Components = append(parsed.Components, ParsedComponent{
					PURL:       purl,
					Name:       name,
					Version:    version,
					Ecosystem:  ecosystem,
					Licenses:   claim.Licenses,
					BomRefs:    nil,
					Properties: componentProperties(component.Properties),
				})
			}
			appendComponentBomRef(parsed, index, bomRef)
			c := &parsed.Components[index]
			if hash := archiveClaim(component, ecosystem); hash != nil {
				c.LicenseClaims = append(c.LicenseClaims, *hash)
			}
			if len(claim.Licenses) > 0 {
				c.LicenseClaims = append(c.LicenseClaims, claim)
			}
			for _, prop := range component.Properties {
				if prop.Name != "hibou:license-binding" {
					continue
				}
				var decl license.Declaration
				if json.Unmarshal([]byte(prop.Value), &decl) != nil || decl.Binding.Origin == "" {
					continue
				}
				c.LicenseClaims = append(c.LicenseClaims, LicenseClaim{SourceKind: "inventory:" + decl.Source, Occurrence: bomRef, Binding: &decl.Binding,
					Raw: decl.Raw, Licenses: license.NormalizeSourceLicenses(decl.Source, ecosystem, decl.Raw), Relationship: "unspecified"})
			}
		}
	}
	for _, nested := range component.Components {
		collectCycloneDXComponent(nested, seen, parsed)
	}
}

func appendComponentBomRef(parsed *parsedCycloneDXGraph, index int, bomRef string) {
	bomRef = strings.TrimSpace(bomRef)
	if bomRef == "" {
		return
	}
	component := &parsed.Components[index]
	for _, existing := range component.BomRefs {
		if existing == bomRef {
			parsed.BomRefComponentIndex[bomRef] = index
			return
		}
	}
	component.BomRefs = append(component.BomRefs, bomRef)
	parsed.BomRefComponentIndex[bomRef] = index
}

func componentBomRef(component *cycloneDXComponent) string {
	if component == nil {
		return ""
	}
	return component.BomRef
}

func ecosystemFromPURL(purl string) string {
	trimmed := strings.TrimSpace(purl)
	if !strings.HasPrefix(trimmed, "pkg:") {
		return ""
	}
	remainder := strings.TrimPrefix(trimmed, "pkg:")
	stop := len(remainder)
	for _, separator := range []string{"/", "@", "?", "#"} {
		if idx := strings.Index(remainder, separator); idx >= 0 && idx < stop {
			stop = idx
		}
	}
	typeName := strings.ToLower(strings.TrimSpace(remainder[:stop]))
	switch typeName {
	case "gomod", "golang":
		return "go"
	case "nodejs":
		return "npm"
	case "gem", "gems":
		return "rubygems"
	case "composer":
		return "packagist"
	default:
		return typeName
	}
}
