package v2

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ParsedRule holds basic metadata extracted from a Wazuh <rule> XML element.
type ParsedRule struct {
	ID          string
	Level       int
	Description string
	Groups      []string
}

// ResolvedFixture holds the final filename and raw bytes for a fixture.
type ResolvedFixture struct {
	Name    string
	Content []byte
	Source  string
}

// ResolveFixture loads fixture bytes (either inline or relative to baseDir) and
// chooses a clean remote filename.
func ResolveFixture(f Fixture, baseDir, fallbackName string) (ResolvedFixture, error) {
	if err := f.Validate(); err != nil {
		return ResolvedFixture{}, err
	}
	if strings.TrimSpace(f.File) != "" {
		p := f.File
		if !filepath.IsAbs(p) && baseDir != "" {
			p = filepath.Join(baseDir, p)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return ResolvedFixture{}, fmt.Errorf("reading fixture file %s: %w", p, err)
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return ResolvedFixture{}, fmt.Errorf("fixture file %s is empty", p)
		}
		name := f.Name
		if name == "" {
			name = filepath.Base(p)
		}
		return ResolvedFixture{Name: name, Content: data, Source: p}, nil
	}
	name := f.Name
	if name == "" {
		name = fallbackName
	}
	return ResolvedFixture{Name: name, Content: []byte(f.Content), Source: "inline"}, nil
}

// ValidateFixtures verifies that every rule, decoder, and CDB list fixture in
// the suite resolves cleanly and passes offline syntax checks.
func ValidateFixtures(suite *RuleTestSuite, baseDir string) error {
	for i, f := range suite.Rules {
		rf, err := ResolveFixture(f, baseDir, fmt.Sprintf("rule_%d.xml", i))
		if err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		if _, err := ParseWazuhRuleXML(rf.Content); err != nil {
			return fmt.Errorf("rules[%d] (%s): %w", i, rf.Source, err)
		}
	}
	for i, f := range suite.Decoders {
		rf, err := ResolveFixture(f, baseDir, fmt.Sprintf("decoder_%d.xml", i))
		if err != nil {
			return fmt.Errorf("decoders[%d]: %w", i, err)
		}
		if _, err := ParseWazuhDecoderXML(rf.Content); err != nil {
			return fmt.Errorf("decoders[%d] (%s): %w", i, rf.Source, err)
		}
	}
	for i, f := range suite.Lists {
		rf, err := ResolveFixture(f, baseDir, fmt.Sprintf("list_%d", i))
		if err != nil {
			return fmt.Errorf("lists[%d]: %w", i, err)
		}
		if err := ValidateCDBList(rf.Content); err != nil {
			return fmt.Errorf("lists[%d] (%s): %w", i, rf.Source, err)
		}
	}
	return nil
}

// ParseWazuhRuleXML validates Wazuh rule XML (supporting multiple top-level
// <group> elements) and returns metadata for every <rule> found.
func ParseWazuhRuleXML(data []byte) ([]ParsedRule, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("rule XML is empty")
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	var (
		rules           []ParsedRule
		groupDepth      int
		currentGroups   []string
		inRule          bool
		currentRule     ParsedRule
		captureTag      string
		captureBuf      strings.Builder
		foundAnyElement bool
	)

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid XML: %w", err)
		}

		switch t := tok.(type) {
		case xml.StartElement:
			foundAnyElement = true
			switch t.Name.Local {
			case "group":
				if inRule {
					captureTag = "rule_group"
					captureBuf.Reset()
				} else {
					groupDepth++
					if name := attrVal(t.Attr, "name"); name != "" {
						currentGroups = splitWazuhGroups(name)
					} else {
						currentGroups = nil
					}
				}
			case "rule":
				if groupDepth == 0 {
					return nil, fmt.Errorf("<rule> element must be wrapped inside a <group name=\"...\"> element")
				}
				id := attrVal(t.Attr, "id")
				if id == "" {
					return nil, fmt.Errorf("<rule> is missing required id attribute")
				}
				if _, err := strconv.Atoi(id); err != nil {
					return nil, fmt.Errorf("<rule id=%q>: id must be an integer", id)
				}
				lvlStr := attrVal(t.Attr, "level")
				if lvlStr == "" {
					return nil, fmt.Errorf("<rule id=%q>: missing required level attribute", id)
				}
				lvl, err := strconv.Atoi(lvlStr)
				if err != nil || lvl < 0 || lvl > 16 {
					return nil, fmt.Errorf("<rule id=%q>: level %q must be an integer between 0 and 16", id, lvlStr)
				}
				inRule = true
				currentRule = ParsedRule{
					ID:     id,
					Level:  lvl,
					Groups: append([]string(nil), currentGroups...),
				}
			case "description":
				if inRule {
					captureTag = "description"
					captureBuf.Reset()
				}
			}

		case xml.CharData:
			if captureTag != "" {
				captureBuf.Write(t)
			}

		case xml.EndElement:
			switch t.Name.Local {
			case "group":
				if inRule && captureTag == "rule_group" {
					currentRule.Groups = appendUnique(currentRule.Groups, splitWazuhGroups(captureBuf.String())...)
					captureTag = ""
				} else if groupDepth > 0 {
					groupDepth--
					if groupDepth == 0 {
						currentGroups = nil
					}
				}
			case "rule":
				if inRule {
					rules = append(rules, currentRule)
					inRule = false
					captureTag = ""
				}
			case "description":
				if inRule && captureTag == "description" {
					currentRule.Description = strings.TrimSpace(captureBuf.String())
					captureTag = ""
				}
			}
		}
	}

	if !foundAnyElement {
		return nil, fmt.Errorf("rule XML contains no XML elements")
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("rule XML contains no <rule> definitions")
	}
	return rules, nil
}

// ParseWazuhDecoderXML validates Wazuh decoder XML (supporting multiple
// top-level <decoder> elements) and returns the declared decoder names.
func ParseWazuhDecoderXML(data []byte) ([]string, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("decoder XML is empty")
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	var names []string

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid XML: %w", err)
		}
		if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "decoder" {
			name := attrVal(start.Attr, "name")
			if name == "" {
				return nil, fmt.Errorf("<decoder> is missing required name attribute")
			}
			names = append(names, name)
		}
	}

	if len(names) == 0 {
		return nil, fmt.Errorf("decoder XML contains no <decoder> definitions")
	}
	return names, nil
}

// ValidateCDBList checks that a Wazuh CDB list file contains valid key:value
// entries (ignoring blank lines and # comments).
func ValidateCDBList(data []byte) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return fmt.Errorf("CDB list is empty")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	lineNum := 0
	entries := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			return fmt.Errorf("line %d: expected 'key:value' format (got %q)", lineNum, line)
		}
		entries++
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if entries == 0 {
		return fmt.Errorf("CDB list contains no key:value entries")
	}
	return nil
}

func attrVal(attrs []xml.Attr, name string) string {
	for _, a := range attrs {
		if a.Name.Local == name {
			return strings.TrimSpace(a.Value)
		}
	}
	return ""
}

func splitWazuhGroups(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func appendUnique(dst []string, items ...string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, x := range dst {
		seen[x] = struct{}{}
	}
	for _, it := range items {
		if _, ok := seen[it]; !ok {
			dst = append(dst, it)
			seen[it] = struct{}{}
		}
	}
	return dst
}
