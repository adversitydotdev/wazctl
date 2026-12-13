package v1

import (
	"encoding/json"
	"testing"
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
