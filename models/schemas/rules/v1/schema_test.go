package v1

import (
	"encoding/json"
	"testing"

	"gopkg.in/yaml.v3"
)

const validRule = `{
  "ruleId": "100234",
  "ruleName": "FIM limit",
  "description": "d",
  "edges": [{
    "title": "t",
    "description": "d",
    "command": {"type": "bash", "value": "echo hi"},
    "expectedOutcome": "alert"
  }]
}`

const validRuleYAML = `ruleId: "100234"
ruleName: FIM limit
description: d
edges:
  - title: t
    description: d
    command:
      type: bash
      value: echo hi
    expectedOutcome: alert
`

func TestUnmarshalCamelCase(t *testing.T) {
	var s SchemaJson
	if err := json.Unmarshal([]byte(validRule), &s); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	if s.RuleId != "100234" || s.Edges[0].ExpectedOutcome != "alert" {
		t.Fatalf("fields not populated: %+v", s)
	}
}

func TestUnmarshalRejectsMissingRequired(t *testing.T) {
	var s SchemaJson
	if err := json.Unmarshal([]byte(`{"ruleName":"x","description":"d","edges":[]}`), &s); err == nil {
		t.Fatal("expected error for missing ruleId")
	}
}

func TestUnmarshalJSONStrictChecks(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"null edges", `{"ruleId":"1","ruleName":"n","description":"d","edges":null}`},
		{"empty edges", `{"ruleId":"1","ruleName":"n","description":"d","edges":[]}`},
		{"unknown top-level field", `{"ruleId":"1","ruleName":"n","description":"d","extra":1,"edges":[{"title":"t","description":"d","command":{"type":"bash","value":"echo"},"expectedOutcome":"ok"}]}`},
		{"unknown edge field", `{"ruleId":"1","ruleName":"n","description":"d","edges":[{"title":"t","description":"d","command":{"type":"bash","value":"echo"},"expectedOutcome":"ok","bogus":true}]}`},
		{"invalid command type", `{"ruleId":"1","ruleName":"n","description":"d","edges":[{"title":"t","description":"d","command":{"type":"python","value":"print(1)"},"expectedOutcome":"ok"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var s SchemaJson
			if err := json.Unmarshal([]byte(tc.raw), &s); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestUnmarshalYAMLStrictChecks(t *testing.T) {
	var ok SchemaJson
	if err := yaml.Unmarshal([]byte(validRuleYAML), &ok); err != nil {
		t.Fatalf("valid YAML rejected: %v", err)
	}

	invalidCases := []struct {
		name string
		raw  string
	}{
		{"invalid command enum", "ruleId: '1'\nruleName: n\ndescription: d\nedges:\n  - title: t\n    description: d\n    command:\n      type: python\n      value: echo\n    expectedOutcome: ok\n"},
		{"unknown key", "ruleId: '1'\nruleName: n\ndescription: d\nrule_id: typo\nedges:\n  - title: t\n    description: d\n    command:\n      type: bash\n      value: echo\n    expectedOutcome: ok\n"},
		{"empty edges", "ruleId: '1'\nruleName: n\ndescription: d\nedges: []\n"},
		{"missing ruleName", "ruleId: '1'\ndescription: d\nedges:\n  - title: t\n    description: d\n    command:\n      type: bash\n      value: echo\n    expectedOutcome: ok\n"},
		{"empty ruleAuthor", "ruleId: '1'\nruleName: n\nruleAuthor: ''\ndescription: d\nedges:\n  - title: t\n    description: d\n    command:\n      type: bash\n      value: echo\n    expectedOutcome: ok\n"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			var s SchemaJson
			if err := yaml.Unmarshal([]byte(tc.raw), &s); err == nil {
				t.Fatalf("expected YAML error for %s, got nil", tc.name)
			}
		})
	}
}

func TestEmbeddedSchemaValidJSON(t *testing.T) {
	if !json.Valid(SchemaBytes) {
		t.Fatal("embedded v1 schema.json is not valid JSON")
	}
}
