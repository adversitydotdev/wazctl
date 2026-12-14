package v2

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const sampleV2YAML = `schemaVersion: 2
name: ssh_custom_test
author: Security Team
description: Tests custom SSH detection
rules:
  - name: custom_ssh.xml
    content: |
      <group name="local,sshd,">
        <rule id="100100" level="5">
          <if_sid>5710</if_sid>
          <description>Custom invalid SSH user from $(srcip)</description>
          <group>custom_auth,</group>
        </rule>
      </group>
defaults:
  logFormat: syslog
  location: /var/log/auth.log
cases:
  - name: single_invalid_user
    events:
      - "Dec 13 10:00:00 host sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2"
    expect:
      alert: true
      decoder:
        name: sshd
      rule:
        id: "100100"
        level: 5
        groupsContains:
          - local
          - sshd
      data:
        srcip: "203.0.113.10"
      dataRegex:
        dstuser: "^adm.*"
  - name: five_failures_correlation
    stateful: true
    events:
      - repeat: 5
        event: "Dec 13 10:00:00 host sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2"
    expect:
      alert: true
      rule:
        minLevel: 10
        minFiredTimes: 1
`

func TestParseV2YAMLAndRoundTrip(t *testing.T) {
	suite, err := ParseYAML([]byte(sampleV2YAML))
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if suite.SchemaVersion != 2 || suite.Name != "ssh_custom_test" {
		t.Fatalf("unexpected suite header: %+v", suite)
	}
	if len(suite.Cases) != 2 {
		t.Fatalf("cases = %d, want 2", len(suite.Cases))
	}
	if suite.Cases[0].Events[0].Repeat != 0 || suite.Cases[1].Events[0].Repeat != 5 {
		t.Fatalf("unexpected events: %+v / %+v", suite.Cases[0].Events, suite.Cases[1].Events)
	}

	// Round-trip through YAML and JSON
	yBytes, err := yaml.Marshal(suite)
	if err != nil {
		t.Fatalf("yaml.Marshal failed: %v", err)
	}
	if _, err := ParseYAML(yBytes); err != nil {
		t.Fatalf("round-trip ParseYAML failed: %v\n%s", err, yBytes)
	}

	jBytes, err := json.Marshal(suite)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if _, err := ParseJSON(jBytes); err != nil {
		t.Fatalf("round-trip ParseJSON failed: %v\n%s", err, jBytes)
	}
}

func TestParseV2RejectsLegacyV1WithHint(t *testing.T) {
	legacy := `ruleId: rule_001
ruleName: Old
description: d
edges:
  - title: t
    description: d
    command:
      type: bash
      value: echo hi
    expectedOutcome: alert
`
	_, err := ParseYAML([]byte(legacy))
	if err == nil || !strings.Contains(err.Error(), "legacy v1") {
		t.Fatalf("expected legacy v1 hint error, got: %v", err)
	}
}

func TestParseV2ValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"wrong version", "schemaVersion: 1\nname: x\ncases:\n  - name: c\n    events: [e]\n    expect:\n      alert: true\n"},
		{"unknown field", "schemaVersion: 2\nname: x\nbogus: 1\ncases:\n  - name: c\n    events: [e]\n    expect:\n      alert: true\n"},
		{"duplicate case names", "schemaVersion: 2\nname: x\ncases:\n  - name: c\n    events: [e]\n    expect:\n      alert: true\n  - name: c\n    events: [e]\n    expect:\n      alert: false\n"},
		{"empty expect", "schemaVersion: 2\nname: x\ncases:\n  - name: c\n    events: [e]\n    expect: {}\n"},
		{"invalid logFormat", "schemaVersion: 2\nname: x\ndefaults:\n  logFormat: magic\ncases:\n  - name: c\n    events: [e]\n    expect:\n      alert: true\n"},
		{"bad regex", "schemaVersion: 2\nname: x\ncases:\n  - name: c\n    events: [e]\n    expect:\n      dataRegex:\n        srcip: '[unclosed'\n"},
		{"id equals notId", "schemaVersion: 2\nname: x\ncases:\n  - name: c\n    events: [e]\n    expect:\n      rule:\n        id: '100'\n        notId: '100'\n"},
		{"minLevel > maxLevel", "schemaVersion: 2\nname: x\ncases:\n  - name: c\n    events: [e]\n    expect:\n      rule:\n        minLevel: 12\n        maxLevel: 5\n"},
		{"fixture both file and content", "schemaVersion: 2\nname: x\nrules:\n  - file: a.xml\n    content: '<group></group>'\ncases:\n  - name: c\n    events: [e]\n    expect:\n      alert: true\n"},
		{"fixture path traversal name", "schemaVersion: 2\nname: x\nrules:\n  - name: ../evil.xml\n    content: '<group></group>'\ncases:\n  - name: c\n    events: [e]\n    expect:\n      alert: true\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseYAML([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateFixturesAndXMLParsing(t *testing.T) {
	dir := t.TempDir()
	ruleFile := filepath.Join(dir, "100100.xml")
	ruleXML := `
<group name="local,sshd,">
  <rule id="100100" level="5">
    <if_sid>5710</if_sid>
    <description>First rule</description>
    <group>extra_grp,</group>
  </rule>
</group>
<group name="local,">
  <rule id="100101" level="10">
    <if_matched_sid>100100</if_matched_sid>
    <description>Second rule</description>
  </rule>
</group>
`
	if err := os.WriteFile(ruleFile, []byte(ruleXML), 0o600); err != nil {
		t.Fatal(err)
	}
	decFile := filepath.Join(dir, "dec.xml")
	decXML := `<decoder name="my_app"><prematch>^myapp:</prematch></decoder>
<decoder name="my_app_child"><parent>my_app</parent></decoder>`
	if err := os.WriteFile(decFile, []byte(decXML), 0o600); err != nil {
		t.Fatal(err)
	}
	listFile := filepath.Join(dir, "blocklist")
	if err := os.WriteFile(listFile, []byte("# comment\n192.0.2.1:blocked\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rules, err := ParseWazuhRuleXML([]byte(ruleXML))
	if err != nil {
		t.Fatalf("ParseWazuhRuleXML failed: %v", err)
	}
	if len(rules) != 2 || rules[0].ID != "100100" || rules[0].Level != 5 || rules[1].ID != "100101" {
		t.Fatalf("unexpected parsed rules: %+v", rules)
	}
	if len(rules[0].Groups) != 3 || rules[0].Groups[2] != "extra_grp" {
		t.Fatalf("expected inner <group> merged, got %+v", rules[0].Groups)
	}

	suite := &RuleTestSuite{
		SchemaVersion: 2,
		Name:          "fixture_test",
		Rules:         []Fixture{{File: "100100.xml"}},
		Decoders:      []Fixture{{File: "dec.xml"}},
		Lists:         []Fixture{{File: "blocklist"}},
		Cases: []TestCase{{
			Name:   "c1",
			Events: []EventInput{{Event: "hello"}},
			Expect: Expectations{Alert: ptrBool(true)},
		}},
	}
	if err := ValidateFixtures(suite, dir); err != nil {
		t.Fatalf("ValidateFixtures failed: %v", err)
	}

	// Bare <rule> without <group> must fail
	if _, err := ParseWazuhRuleXML([]byte(`<rule id="100100" level="5"><description>bad</description></rule>`)); err == nil {
		t.Fatal("expected bare <rule> without <group> to fail")
	}

	// Bad CDB list must fail
	if err := ValidateCDBList([]byte("missing_colon\n")); err == nil {
		t.Fatal("expected invalid CDB list to fail")
	}
}

func TestEmbeddedSchemaValidJSON(t *testing.T) {
	if !json.Valid(SchemaBytes) {
		t.Fatal("embedded v2 schema.json is not valid JSON")
	}
}

func ptrBool(b bool) *bool { return &b }
