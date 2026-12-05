package remediation

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"

	"deps.dev/util/semver"
)

func readFileInRoot(root, relPath string) ([]byte, error) {
	fsRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer fsRoot.Close()
	return fsRoot.ReadFile(relPath)
}

var allowedNPMManifestMutationKeys = map[string]bool{
	"dependencies":         true,
	"devDependencies":      true,
	"optionalDependencies": true,
	"peerDependencies":     true,
	"overrides":            true,
}

// verifyNPMManifestMutationOnlyDeps ensures a candidate package.json only
// mutates dependency version sections and cannot add, remove, or modify
// scripts, hooks, packageManager, or any other manifest fields.
func verifyNPMManifestMutationOnlyDeps(beforeRaw, afterRaw []byte) error {
	var before, after map[string]json.RawMessage
	if err := json.Unmarshal(beforeRaw, &before); err != nil {
		return fmt.Errorf("parse baseline package.json: %w", err)
	}
	if err := json.Unmarshal(afterRaw, &after); err != nil {
		return fmt.Errorf("parse candidate package.json: %w", err)
	}
	for key, beforeVal := range before {
		if allowedNPMManifestMutationKeys[key] {
			continue
		}
		afterVal, ok := after[key]
		if !ok {
			return fmt.Errorf("candidate package.json removed non-dependency field %q", key)
		}
		eq, err := jsonRawEqual(beforeVal, afterVal)
		if err != nil {
			return fmt.Errorf("compare package.json field %q: %w", key, err)
		}
		if !eq {
			return fmt.Errorf("candidate package.json modified non-dependency field %q", key)
		}
	}
	for key := range after {
		if allowedNPMManifestMutationKeys[key] {
			continue
		}
		if _, ok := before[key]; !ok {
			return fmt.Errorf("candidate package.json added non-dependency field %q", key)
		}
	}
	return nil
}

func jsonRawEqual(a, b json.RawMessage) (bool, error) {
	var av, bv any
	if err := json.Unmarshal(a, &av); err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, &bv); err != nil {
		return false, err
	}
	return reflect.DeepEqual(av, bv), nil
}

type xmlNode struct {
	Name     xml.Name
	Attrs    []xml.Attr
	Text     string
	Children []xmlNode
}

var allowedMavenProjectMutationSections = map[string]bool{
	"dependencies":         true,
	"dependencyManagement": true,
	"properties":           true,
}

// verifyMavenManifestMutationOnlyDeps ensures a candidate pom.xml only
// mutates <dependencies>, <dependencyManagement>, or <properties> under
// <project>, rejecting any changes to <build>, <plugins>, <repositories>,
// <profiles>, DTD directives, or other sections.
func verifyMavenManifestMutationOnlyDeps(beforeRaw, afterRaw []byte) error {
	beforeRoot, err := parseStrictXMLTree(beforeRaw)
	if err != nil {
		return fmt.Errorf("parse baseline pom.xml: %w", err)
	}
	afterRoot, err := parseStrictXMLTree(afterRaw)
	if err != nil {
		return fmt.Errorf("parse candidate pom.xml: %w", err)
	}
	if beforeRoot.Name != afterRoot.Name || !reflect.DeepEqual(beforeRoot.Attrs, afterRoot.Attrs) || beforeRoot.Text != afterRoot.Text {
		return errors.New("candidate pom.xml modified root project element")
	}
	beforeLocked := filterMavenLockedChildren(beforeRoot.Children)
	afterLocked := filterMavenLockedChildren(afterRoot.Children)
	if !reflect.DeepEqual(beforeLocked, afterLocked) {
		return errors.New("candidate pom.xml modified non-dependency sections")
	}
	for _, child := range afterRoot.Children {
		if !allowedMavenProjectMutationSections[child.Name.Local] {
			continue
		}
		if err := validateMavenAllowedSection(child); err != nil {
			return err
		}
	}
	return nil
}

func filterMavenLockedChildren(children []xmlNode) []xmlNode {
	locked := make([]xmlNode, 0, len(children))
	for _, child := range children {
		if allowedMavenProjectMutationSections[child.Name.Local] {
			continue
		}
		locked = append(locked, child)
	}
	return locked
}

func validateMavenAllowedSection(section xmlNode) error {
	switch section.Name.Local {
	case "dependencies":
		for _, c := range section.Children {
			if c.Name.Local != "dependency" {
				return fmt.Errorf("candidate pom.xml contains unexpected element <%s> inside <dependencies>", c.Name.Local)
			}
		}
	case "dependencyManagement":
		for _, c := range section.Children {
			if c.Name.Local != "dependencies" {
				return fmt.Errorf("candidate pom.xml contains unexpected element <%s> inside <dependencyManagement>", c.Name.Local)
			}
			if err := validateMavenAllowedSection(c); err != nil {
				return err
			}
		}
	case "properties":
		for _, c := range section.Children {
			if len(c.Children) > 0 {
				return fmt.Errorf("candidate pom.xml contains nested element inside <properties><%s>", c.Name.Local)
			}
		}
	}
	return nil
}

func parseStrictXMLTree(data []byte) (xmlNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	var stack []xmlNode
	var root *xmlNode
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return xmlNode{}, err
		}
		switch t := tok.(type) {
		case xml.Directive:
			return xmlNode{}, errors.New("XML directives are forbidden in pom.xml")
		case xml.ProcInst:
			if strings.ToLower(t.Target) != "xml" {
				return xmlNode{}, fmt.Errorf("XML processing instruction %q is forbidden in pom.xml", t.Target)
			}
		case xml.StartElement:
			attrs := make([]xml.Attr, len(t.Attr))
			copy(attrs, t.Attr)
			stack = append(stack, xmlNode{Name: t.Name, Attrs: attrs})
		case xml.CharData:
			trimmed := strings.TrimSpace(string(t))
			if trimmed != "" && len(stack) > 0 {
				stack[len(stack)-1].Text += trimmed
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return xmlNode{}, errors.New("unexpected closing XML element")
			}
			completed := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				if root != nil {
					return xmlNode{}, errors.New("multiple root XML elements")
				}
				nodeCopy := completed
				root = &nodeCopy
			} else {
				stack[len(stack)-1].Children = append(stack[len(stack)-1].Children, completed)
			}
		}
	}
	if root == nil || len(stack) != 0 {
		return xmlNode{}, errors.New("incomplete XML document")
	}
	return *root, nil
}

// verifyPythonManifestMutationOnlyDeps ensures a candidate requirements*.txt
// only updates pinned requirement versions and does not add, remove, or alter
// pip flags (--index-url, -r, -e, etc.), URLs, markers, or other lines.
func verifyPythonManifestMutationOnlyDeps(beforeRaw, afterRaw []byte) error {
	beforeLines := strings.Split(strings.ReplaceAll(string(beforeRaw), "\r\n", "\n"), "\n")
	afterLines := strings.Split(strings.ReplaceAll(string(afterRaw), "\r\n", "\n"), "\n")
	if len(beforeLines) != len(afterLines) {
		return errors.New("candidate requirements file changed line structure")
	}
	for i := range beforeLines {
		bLine := beforeLines[i]
		aLine := afterLines[i]
		if bLine == aLine {
			continue
		}
		bm := pyLineRE.FindStringSubmatch(strings.TrimSpace(bLine))
		am := pyLineRE.FindStringSubmatch(strings.TrimSpace(aLine))
		if len(bm) != 6 || len(am) != 6 {
			return fmt.Errorf("candidate requirements file modified non-dependency line %d", i+1)
		}
		if normalizePyPIName(bm[1]) != normalizePyPIName(am[1]) ||
			bm[2] != am[2] ||
			bm[3] != am[3] ||
			strings.TrimSpace(bm[5]) != strings.TrimSpace(am[5]) {
			return fmt.Errorf("candidate requirements file modified non-version fields on line %d", i+1)
		}
		if _, err := semver.PyPI.Parse(am[4]); err != nil {
			return fmt.Errorf("candidate requirements file has invalid version %q on line %d", am[4], i+1)
		}
	}
	return nil
}
