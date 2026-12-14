package rules

import (
	"strings"
	"testing"

	v2 "github.com/adversitydotdev/wazctl/models/schemas/rules/v2"
)

func TestScaffoldAllTemplatesValidAndFixturesParse(t *testing.T) {
	for _, tmpl := range AvailableTemplates {
		t.Run(tmpl, func(t *testing.T) {
			raw, err := Scaffold(Options{
				Name:     "my_custom: test #with special chars",
				Template: tmpl,
				Author:   "Jane: Security",
			})
			if err != nil {
				t.Fatalf("Scaffold(%s) error: %v", tmpl, err)
			}
			if !strings.HasPrefix(string(raw), "# yaml-language-server: $schema=") {
				t.Fatalf("missing yaml-language-server schema hint:\n%s", raw)
			}
			suite, err := v2.ParseYAML(raw)
			if err != nil {
				t.Fatalf("Scaffold(%s) produced invalid v2 YAML: %v\n%s", tmpl, err, raw)
			}
			if suite.Name != "my_custom: test #with special chars" {
				t.Errorf("name = %q, want preserved special chars", suite.Name)
			}
			if suite.Author != "Jane: Security" {
				t.Errorf("author = %q, want preserved special chars", suite.Author)
			}
			if err := v2.ValidateFixtures(suite, ""); err != nil {
				t.Fatalf("Scaffold(%s) fixtures invalid: %v\n%s", tmpl, err, raw)
			}
		})
	}
}

func TestScaffoldFromTemplDefault(t *testing.T) {
	raw := ScaffoldFromTempl()
	suite, err := v2.ParseYAML(raw)
	if err != nil {
		t.Fatalf("ScaffoldFromTempl invalid: %v\n%s", err, raw)
	}
	if err := v2.ValidateFixtures(suite, ""); err != nil {
		t.Fatalf("default fixtures invalid: %v", err)
	}
	if len(suite.Cases) < 2 {
		t.Fatalf("expected positive + negative starter cases, got %d", len(suite.Cases))
	}
}

func TestScaffoldFromMetadata(t *testing.T) {
	raw, err := Scaffold(Options{
		Name:     "from_xml_test",
		RuleFile: "./rules/custom.xml",
		ParsedRules: []v2.ParsedRule{
			{ID: "100555", Level: 8, Description: "Custom match", Groups: []string{"local", "web"}},
		},
	})
	if err != nil {
		t.Fatalf("Scaffold from metadata error: %v", err)
	}
	suite, err := v2.ParseYAML(raw)
	if err != nil {
		t.Fatalf("invalid v2 YAML: %v\n%s", err, raw)
	}
	if len(suite.Rules) != 1 || suite.Rules[0].File != "./rules/custom.xml" {
		t.Fatalf("unexpected rules fixture: %+v", suite.Rules)
	}
	if len(suite.Cases) != 2 || suite.Cases[0].Expect.Rule.ID != "100555" || suite.Cases[1].Expect.Rule.NotID != "100555" {
		t.Fatalf("unexpected generated cases: %+v", suite.Cases)
	}
}

func TestScaffoldRejectsUnknownTemplateAndNonNumericRuleID(t *testing.T) {
	if _, err := Scaffold(Options{Template: "nope"}); err == nil {
		t.Fatal("expected error for unknown template")
	}
	if _, err := Scaffold(Options{RuleID: "rule_001"}); err == nil {
		t.Fatal("expected error for non-numeric rule ID")
	}
}
