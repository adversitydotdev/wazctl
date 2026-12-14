package v1

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"

	"gopkg.in/yaml.v3"
)

// SchemaBytes holds the raw v1 JSON Schema document.
//
//go:embed schema.json
var SchemaBytes []byte

// SchemaJson defines Wazuh rule test cases using edge cases with executable
// commands (schema v1).
type SchemaJson struct {
	// Description of the rule and its purpose
	Description string `json:"description" yaml:"description" mapstructure:"description"`

	// List of edge cases to test the rule
	Edges []SchemaJsonEdgesElem `json:"edges" yaml:"edges" mapstructure:"edges"`

	// Author of the rule
	RuleAuthor string `json:"ruleAuthor,omitempty" yaml:"ruleAuthor,omitempty" mapstructure:"ruleAuthor,omitempty"`

	// Unique identifier for the Wazuh rule
	RuleId string `json:"ruleId" yaml:"ruleId" mapstructure:"ruleId"`

	// Human-readable name of the rule
	RuleName string `json:"ruleName" yaml:"ruleName" mapstructure:"ruleName"`

	// XML Rule content
	RuleContent string `json:"ruleContent,omitempty" yaml:"ruleContent,omitempty" mapstructure:"ruleContent,omitempty"`
}

type SchemaJsonEdgesElem struct {
	// Command to execute to trigger the rule
	Command SchemaJsonEdgesElemCommand `json:"command" yaml:"command" mapstructure:"command"`

	// Description of the edge case and expected behavior
	Description string `json:"description" yaml:"description" mapstructure:"description"`

	// Expected outcome when the command is executed (e.g., rule triggered or not)
	ExpectedOutcome string `json:"expectedOutcome" yaml:"expectedOutcome" mapstructure:"expectedOutcome"`

	// Title of the edge case
	Title string `json:"title" yaml:"title" mapstructure:"title"`
}

// Command to execute to trigger the rule
type SchemaJsonEdgesElemCommand struct {
	// Type of command
	Type SchemaJsonEdgesElemCommandType `json:"type" yaml:"type" mapstructure:"type"`

	// The command to execute
	Value string `json:"value" yaml:"value" mapstructure:"value"`
}

type SchemaJsonEdgesElemCommandType string

const SchemaJsonEdgesElemCommandTypeBash SchemaJsonEdgesElemCommandType = "bash"
const SchemaJsonEdgesElemCommandTypePowershell SchemaJsonEdgesElemCommandType = "powershell"

var enumValues_SchemaJsonEdgesElemCommandType = []SchemaJsonEdgesElemCommandType{
	SchemaJsonEdgesElemCommandTypeBash,
	SchemaJsonEdgesElemCommandTypePowershell,
}

// Validate checks that the command type is a valid v1 enum value.
func (j SchemaJsonEdgesElemCommandType) Validate() error {
	for _, expected := range enumValues_SchemaJsonEdgesElemCommandType {
		if j == expected {
			return nil
		}
	}
	return fmt.Errorf("invalid value (expected one of %#v): %#v", enumValues_SchemaJsonEdgesElemCommandType, string(j))
}

// Validate checks all v1 schema constraints on the command.
func (j SchemaJsonEdgesElemCommand) Validate() error {
	if j.Type == "" {
		return fmt.Errorf("field type in SchemaJsonEdgesElemCommand: required")
	}
	if err := j.Type.Validate(); err != nil {
		return err
	}
	if len(j.Value) < 1 {
		return fmt.Errorf("field value length: must be >= 1")
	}
	return nil
}

// Validate checks all v1 schema constraints on an edge case.
func (j SchemaJsonEdgesElem) Validate() error {
	if len(j.Title) < 1 {
		return fmt.Errorf("field title length: must be >= 1")
	}
	if len(j.Description) < 1 {
		return fmt.Errorf("field description length: must be >= 1")
	}
	if len(j.ExpectedOutcome) < 1 {
		return fmt.Errorf("field expectedOutcome length: must be >= 1")
	}
	return j.Command.Validate()
}

// Validate checks all v1 schema constraints on the rule test document.
func (j SchemaJson) Validate() error {
	if len(j.RuleId) < 1 {
		return fmt.Errorf("field ruleId length: must be >= 1")
	}
	if len(j.RuleName) < 1 {
		return fmt.Errorf("field ruleName length: must be >= 1")
	}
	if len(j.Description) < 1 {
		return fmt.Errorf("field description length: must be >= 1")
	}
	if len(j.Edges) < 1 {
		return fmt.Errorf("field edges length: must be >= 1")
	}
	for i, edge := range j.Edges {
		if err := edge.Validate(); err != nil {
			return fmt.Errorf("edges[%d]: %w", i, err)
		}
	}
	return nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func decodeStrictYAML(node *yaml.Node, dst any) error {
	raw, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	return dec.Decode(dst)
}

// UnmarshalJSON implements json.Unmarshaler.
func (j *SchemaJsonEdgesElemCommandType) UnmarshalJSON(value []byte) error {
	var v string
	if err := json.Unmarshal(value, &v); err != nil {
		return err
	}
	ct := SchemaJsonEdgesElemCommandType(v)
	if err := ct.Validate(); err != nil {
		return err
	}
	*j = ct
	return nil
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (j *SchemaJsonEdgesElemCommandType) UnmarshalYAML(value *yaml.Node) error {
	var v string
	if err := value.Decode(&v); err != nil {
		return err
	}
	ct := SchemaJsonEdgesElemCommandType(v)
	if err := ct.Validate(); err != nil {
		return err
	}
	*j = ct
	return nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (j *SchemaJsonEdgesElemCommand) UnmarshalJSON(value []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(value, &raw); err != nil {
		return err
	}
	if raw == nil {
		return fmt.Errorf("SchemaJsonEdgesElemCommand cannot be null")
	}
	if _, ok := raw["type"]; !ok {
		return fmt.Errorf("field type in SchemaJsonEdgesElemCommand: required")
	}
	if _, ok := raw["value"]; !ok {
		return fmt.Errorf("field value in SchemaJsonEdgesElemCommand: required")
	}
	type Plain SchemaJsonEdgesElemCommand
	var plain Plain
	if err := decodeStrictJSON(value, &plain); err != nil {
		return err
	}
	out := SchemaJsonEdgesElemCommand(plain)
	if err := out.Validate(); err != nil {
		return err
	}
	*j = out
	return nil
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (j *SchemaJsonEdgesElemCommand) UnmarshalYAML(value *yaml.Node) error {
	type Plain SchemaJsonEdgesElemCommand
	var plain Plain
	if err := decodeStrictYAML(value, &plain); err != nil {
		return err
	}
	out := SchemaJsonEdgesElemCommand(plain)
	if err := out.Validate(); err != nil {
		return err
	}
	*j = out
	return nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (j *SchemaJsonEdgesElem) UnmarshalJSON(value []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(value, &raw); err != nil {
		return err
	}
	if raw == nil {
		return fmt.Errorf("SchemaJsonEdgesElem cannot be null")
	}
	for _, req := range []string{"command", "description", "expectedOutcome", "title"} {
		if _, ok := raw[req]; !ok {
			return fmt.Errorf("field %s in SchemaJsonEdgesElem: required", req)
		}
	}
	type Plain SchemaJsonEdgesElem
	var plain Plain
	if err := decodeStrictJSON(value, &plain); err != nil {
		return err
	}
	out := SchemaJsonEdgesElem(plain)
	if err := out.Validate(); err != nil {
		return err
	}
	*j = out
	return nil
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (j *SchemaJsonEdgesElem) UnmarshalYAML(value *yaml.Node) error {
	type Plain SchemaJsonEdgesElem
	var plain Plain
	if err := decodeStrictYAML(value, &plain); err != nil {
		return err
	}
	out := SchemaJsonEdgesElem(plain)
	if err := out.Validate(); err != nil {
		return err
	}
	*j = out
	return nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (j *SchemaJson) UnmarshalJSON(value []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(value, &raw); err != nil {
		return err
	}
	if raw == nil {
		return fmt.Errorf("SchemaJson cannot be null")
	}
	for _, req := range []string{"description", "edges", "ruleId", "ruleName"} {
		if _, ok := raw[req]; !ok {
			return fmt.Errorf("field %s in SchemaJson: required", req)
		}
	}
	type Plain SchemaJson
	var plain Plain
	if err := decodeStrictJSON(value, &plain); err != nil {
		return err
	}
	if _, ok := raw["ruleAuthor"]; ok && len(plain.RuleAuthor) < 1 {
		return fmt.Errorf("field ruleAuthor length: must be >= 1")
	}
	out := SchemaJson(plain)
	if err := out.Validate(); err != nil {
		return err
	}
	*j = out
	return nil
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (j *SchemaJson) UnmarshalYAML(value *yaml.Node) error {
	var raw map[string]any
	if err := value.Decode(&raw); err != nil {
		return err
	}
	type Plain SchemaJson
	var plain Plain
	if err := decodeStrictYAML(value, &plain); err != nil {
		return err
	}
	if _, ok := raw["ruleAuthor"]; ok && len(plain.RuleAuthor) < 1 {
		return fmt.Errorf("field ruleAuthor length: must be >= 1")
	}
	out := SchemaJson(plain)
	if err := out.Validate(); err != nil {
		return err
	}
	*j = out
	return nil
}
