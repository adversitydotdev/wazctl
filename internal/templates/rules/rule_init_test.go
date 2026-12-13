package rules

import (
	"testing"

	v1 "github.com/adversitydotdev/wazctl/models/schemas/rules/v1"
	"gopkg.in/yaml.v3"
)

func TestScaffoldRoundTrips(t *testing.T) {
	buf := ScaffoldFromTempl()

	var got v1.SchemaJson
	if err := yaml.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("scaffold is not valid YAML: %v\n%s", err, buf.String())
	}

	want := exampleData()
	if got.RuleId != want.RuleId || got.RuleName != want.RuleName ||
		got.RuleAuthor != want.RuleAuthor || got.Description != want.Description {
		t.Errorf("header fields mismatch: got %+v", got)
	}
	if got.RuleContent != want.RuleContent {
		t.Errorf("ruleContent mismatch:\ngot:\n%q\nwant:\n%q", got.RuleContent, want.RuleContent)
	}
	if len(got.Edges) != len(want.Edges) {
		t.Fatalf("edges: got %d want %d", len(got.Edges), len(want.Edges))
	}
	if got.Edges[0] != want.Edges[0] {
		t.Errorf("edge mismatch:\ngot  %+v\nwant %+v", got.Edges[0], want.Edges[0])
	}
}

func TestScaffoldMultilineCommand(t *testing.T) {
	d := exampleData()
	d.RuleContent = "<rule id=\"1\">\n<group>x</group>\n</rule>"
	d.Edges[0].Command.Value = "echo one\necho two"

	buf := render(d)

	var got v1.SchemaJson
	if err := yaml.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("invalid YAML: %v\n%s", err, buf.String())
	}
	if got.RuleContent != d.RuleContent {
		t.Errorf("ruleContent: got %q want %q", got.RuleContent, d.RuleContent)
	}
	if got.Edges[0].Command.Value != d.Edges[0].Command.Value {
		t.Errorf("command: got %q want %q", got.Edges[0].Command.Value, d.Edges[0].Command.Value)
	}
}
