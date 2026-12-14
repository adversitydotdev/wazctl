package v2

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// SchemaVersion is the current schema version supported by this package.
const SchemaVersion = 2

// SchemaURL is the canonical raw URL used in yaml-language-server hints.
const SchemaURL = "https://raw.githubusercontent.com/adversitydotdev/wazctl/master/models/schemas/rules/v2/schema.json"

// SchemaBytes holds the embedded v2 JSON Schema document.
//
//go:embed schema.json
var SchemaBytes []byte

// AllowedLogFormats enumerates the log_format values accepted by Wazuh's PUT /logtest API.
var AllowedLogFormats = []string{
	"syslog",
	"json",
	"snort-full",
	"squid",
	"eventlog",
	"eventchannel",
	"audit",
	"mysql_log",
	"postgresql_log",
	"nmapg",
	"iis",
	"command",
	"full_command",
	"djb-multilog",
	"multi-line",
}

var allowedLogFormatSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(AllowedLogFormats))
	for _, f := range AllowedLogFormats {
		m[f] = struct{}{}
	}
	return m
}()

// RuleTestSuite defines a v2 Wazuh rule test suite.
type RuleTestSuite struct {
	SchemaVersion int            `json:"schemaVersion" yaml:"schemaVersion"`
	Name          string         `json:"name" yaml:"name"`
	Author        string         `json:"author,omitempty" yaml:"author,omitempty"`
	Description   string         `json:"description,omitempty" yaml:"description,omitempty"`
	Rules         []Fixture      `json:"rules,omitempty" yaml:"rules,omitempty"`
	Decoders      []Fixture      `json:"decoders,omitempty" yaml:"decoders,omitempty"`
	Lists         []Fixture      `json:"lists,omitempty" yaml:"lists,omitempty"`
	Defaults      *EventDefaults `json:"defaults,omitempty" yaml:"defaults,omitempty"`
	Cases         []TestCase     `json:"cases" yaml:"cases"`
}

// Fixture references a rule XML, decoder XML, or CDB list either on disk or inline.
type Fixture struct {
	Name    string `json:"name,omitempty" yaml:"name,omitempty"`
	File    string `json:"file,omitempty" yaml:"file,omitempty"`
	Content string `json:"content,omitempty" yaml:"content,omitempty"`
}

// EventDefaults sets default logtest parameters for cases in a suite.
type EventDefaults struct {
	LogFormat string `json:"logFormat,omitempty" yaml:"logFormat,omitempty"`
	Location  string `json:"location,omitempty" yaml:"location,omitempty"`
}

// TestCase defines one logtest scenario and its structured assertions.
type TestCase struct {
	Name        string       `json:"name" yaml:"name"`
	Description string       `json:"description,omitempty" yaml:"description,omitempty"`
	Skip        bool         `json:"skip,omitempty" yaml:"skip,omitempty"`
	Stateful    bool         `json:"stateful,omitempty" yaml:"stateful,omitempty"`
	LogFormat   string       `json:"logFormat,omitempty" yaml:"logFormat,omitempty"`
	Location    string       `json:"location,omitempty" yaml:"location,omitempty"`
	Events      []EventInput `json:"events" yaml:"events"`
	Expect      Expectations `json:"expect" yaml:"expect"`
}

// EventInput represents a single log line or a repeated/customized event entry.
// In YAML and JSON it can be written as a plain string or an object.
type EventInput struct {
	Event     string `json:"event" yaml:"event"`
	Repeat    int    `json:"repeat,omitempty" yaml:"repeat,omitempty"`
	LogFormat string `json:"logFormat,omitempty" yaml:"logFormat,omitempty"`
	Location  string `json:"location,omitempty" yaml:"location,omitempty"`
}

// UnmarshalYAML allows EventInput to be either a scalar string or a mapping.
func (e *EventInput) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var s string
		if err := value.Decode(&s); err != nil {
			return err
		}
		*e = EventInput{Event: s}
		return nil
	}
	type plain EventInput
	var p plain
	if err := decodeStrictYAMLNode(value, &p); err != nil {
		return err
	}
	*e = EventInput(p)
	return nil
}

// MarshalYAML emits a compact scalar string when only Event is set.
func (e EventInput) MarshalYAML() (any, error) {
	if e.Repeat == 0 && e.LogFormat == "" && e.Location == "" {
		return e.Event, nil
	}
	type plain EventInput
	return plain(e), nil
}

// UnmarshalJSON allows EventInput to be either a JSON string or an object.
func (e *EventInput) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*e = EventInput{Event: s}
		return nil
	}
	type plain EventInput
	var p plain
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return err
	}
	*e = EventInput(p)
	return nil
}

// MarshalJSON emits a compact string when only Event is set.
func (e EventInput) MarshalJSON() ([]byte, error) {
	if e.Repeat == 0 && e.LogFormat == "" && e.Location == "" {
		return json.Marshal(e.Event)
	}
	type plain EventInput
	return json.Marshal(plain(e))
}

// Expectations holds all machine-checkable assertions for a test case.
type Expectations struct {
	Alert     *bool             `json:"alert,omitempty" yaml:"alert,omitempty"`
	Decoder   *DecoderExpect    `json:"decoder,omitempty" yaml:"decoder,omitempty"`
	Rule      *RuleExpect       `json:"rule,omitempty" yaml:"rule,omitempty"`
	Data      map[string]string `json:"data,omitempty" yaml:"data,omitempty"`
	DataRegex map[string]string `json:"dataRegex,omitempty" yaml:"dataRegex,omitempty"`
}

// DecoderExpect asserts fields on wazuh-logtest's output.decoder object.
type DecoderExpect struct {
	Name   string `json:"name,omitempty" yaml:"name,omitempty"`
	Parent string `json:"parent,omitempty" yaml:"parent,omitempty"`
}

// RuleExpect asserts fields on wazuh-logtest's output.rule object.
type RuleExpect struct {
	ID                  string   `json:"id,omitempty" yaml:"id,omitempty"`
	NotID               string   `json:"notId,omitempty" yaml:"notId,omitempty"`
	Level               *int     `json:"level,omitempty" yaml:"level,omitempty"`
	MinLevel            *int     `json:"minLevel,omitempty" yaml:"minLevel,omitempty"`
	MaxLevel            *int     `json:"maxLevel,omitempty" yaml:"maxLevel,omitempty"`
	GroupsContains      []string `json:"groupsContains,omitempty" yaml:"groupsContains,omitempty"`
	MitreContains       []string `json:"mitreContains,omitempty" yaml:"mitreContains,omitempty"`
	DescriptionContains string   `json:"descriptionContains,omitempty" yaml:"descriptionContains,omitempty"`
	DescriptionRegex    string   `json:"descriptionRegex,omitempty" yaml:"descriptionRegex,omitempty"`
	FiredTimes          *int     `json:"firedTimes,omitempty" yaml:"firedTimes,omitempty"`
	MinFiredTimes       *int     `json:"minFiredTimes,omitempty" yaml:"minFiredTimes,omitempty"`
}

func decodeStrictYAMLNode(node *yaml.Node, dst any) error {
	raw, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	return dec.Decode(dst)
}

// ParseYAML strictly parses and validates a v2 RuleTestSuite from YAML bytes.
func ParseYAML(data []byte) (*RuleTestSuite, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("rule test file is empty")
	}

	// Detect legacy v1 schema documents early to give a helpful migration hint.
	var probe map[string]any
	if err := yaml.Unmarshal(data, &probe); err == nil && probe != nil {
		if _, hasVer := probe["schemaVersion"]; !hasVer {
			_, hasRuleID := probe["ruleId"]
			_, hasEdges := probe["edges"]
			if hasRuleID && hasEdges {
				return nil, fmt.Errorf("detected legacy v1 rule test format (ruleId/edges without schemaVersion); v2 requires schemaVersion: 2 with logtest cases — run 'wazctl init rule' to see the v2 format")
			}
		}
	}

	var suite RuleTestSuite
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&suite); err != nil {
		return nil, fmt.Errorf("parsing rule test YAML: %w", err)
	}
	if err := suite.Validate(); err != nil {
		return nil, err
	}
	return &suite, nil
}

// ParseJSON strictly parses and validates a v2 RuleTestSuite from JSON bytes.
func ParseJSON(data []byte) (*RuleTestSuite, error) {
	var suite RuleTestSuite
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&suite); err != nil {
		return nil, fmt.Errorf("parsing rule test JSON: %w", err)
	}
	if err := suite.Validate(); err != nil {
		return nil, err
	}
	return &suite, nil
}

// LoadFile reads, parses, and validates a v2 rule test file from disk.
func LoadFile(path string) (*RuleTestSuite, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var suite *RuleTestSuite
	if strings.EqualFold(filepath.Ext(path), ".json") {
		suite, err = ParseJSON(data)
	} else {
		suite, err = ParseYAML(data)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return suite, nil
}

// Validate checks all structural and semantic constraints of a v2 RuleTestSuite.
func (s *RuleTestSuite) Validate() error {
	if s.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schemaVersion must be %d (got %d)", SchemaVersion, s.SchemaVersion)
	}
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if s.Defaults != nil {
		if s.Defaults.LogFormat != "" {
			if err := validateLogFormat(s.Defaults.LogFormat); err != nil {
				return fmt.Errorf("defaults.logFormat: %w", err)
			}
		}
	}
	for i, f := range s.Rules {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
	}
	for i, f := range s.Decoders {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("decoders[%d]: %w", i, err)
		}
	}
	for i, f := range s.Lists {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("lists[%d]: %w", i, err)
		}
	}
	if len(s.Cases) == 0 {
		return fmt.Errorf("cases must contain at least one test case")
	}
	seenNames := make(map[string]struct{}, len(s.Cases))
	for i, tc := range s.Cases {
		if err := tc.Validate(); err != nil {
			return fmt.Errorf("cases[%d] (%s): %w", i, tc.Name, err)
		}
		if _, dup := seenNames[tc.Name]; dup {
			return fmt.Errorf("duplicate test case name %q", tc.Name)
		}
		seenNames[tc.Name] = struct{}{}
	}
	return nil
}

// Validate checks a single fixture entry.
func (f Fixture) Validate() error {
	hasFile := strings.TrimSpace(f.File) != ""
	hasContent := strings.TrimSpace(f.Content) != ""
	if hasFile == hasContent {
		return fmt.Errorf("must set exactly one of file or content")
	}
	if f.Name != "" && (strings.ContainsAny(f.Name, `/\`) || f.Name == "." || f.Name == "..") {
		return fmt.Errorf("fixture name %q must be a plain filename without path separators", f.Name)
	}
	return nil
}

// Validate checks a single test case.
func (tc TestCase) Validate() error {
	if strings.TrimSpace(tc.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if tc.LogFormat != "" {
		if err := validateLogFormat(tc.LogFormat); err != nil {
			return fmt.Errorf("logFormat: %w", err)
		}
	}
	if len(tc.Events) == 0 {
		return fmt.Errorf("events must contain at least one event")
	}
	for i, ev := range tc.Events {
		if strings.TrimSpace(ev.Event) == "" {
			return fmt.Errorf("events[%d]: event text is required", i)
		}
		if ev.Repeat < 0 {
			return fmt.Errorf("events[%d]: repeat must be >= 1", i)
		}
		if ev.LogFormat != "" {
			if err := validateLogFormat(ev.LogFormat); err != nil {
				return fmt.Errorf("events[%d].logFormat: %w", i, err)
			}
		}
	}
	return tc.Expect.Validate()
}

// Validate checks that expectations are non-empty and well-formed.
func (e Expectations) Validate() error {
	if e.Alert == nil && e.Decoder == nil && e.Rule == nil && len(e.Data) == 0 && len(e.DataRegex) == 0 {
		return fmt.Errorf("expect must declare at least one assertion (alert, decoder, rule, data, or dataRegex)")
	}
	if e.Decoder != nil {
		if strings.TrimSpace(e.Decoder.Name) == "" && strings.TrimSpace(e.Decoder.Parent) == "" {
			return fmt.Errorf("expect.decoder must specify at least name or parent")
		}
	}
	if e.Rule != nil {
		if err := e.Rule.Validate(); err != nil {
			return fmt.Errorf("expect.rule: %w", err)
		}
	}
	for k, pat := range e.DataRegex {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("expect.dataRegex: field name cannot be empty")
		}
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("expect.dataRegex[%q]: invalid regex %q: %w", k, pat, err)
		}
	}
	return nil
}

// Validate checks all rule assertion constraints.
func (r RuleExpect) Validate() error {
	hasAny := r.ID != "" ||
		r.NotID != "" ||
		r.Level != nil ||
		r.MinLevel != nil ||
		r.MaxLevel != nil ||
		len(r.GroupsContains) > 0 ||
		len(r.MitreContains) > 0 ||
		r.DescriptionContains != "" ||
		r.DescriptionRegex != "" ||
		r.FiredTimes != nil ||
		r.MinFiredTimes != nil
	if !hasAny {
		return fmt.Errorf("must specify at least one rule assertion")
	}
	if r.ID != "" && r.NotID != "" && r.ID == r.NotID {
		return fmt.Errorf("id and notId cannot both be %q", r.ID)
	}
	for name, lvl := range map[string]*int{
		"level":    r.Level,
		"minLevel": r.MinLevel,
		"maxLevel": r.MaxLevel,
	} {
		if lvl != nil && (*lvl < 0 || *lvl > 16) {
			return fmt.Errorf("%s must be between 0 and 16 (got %d)", name, *lvl)
		}
	}
	if r.MinLevel != nil && r.MaxLevel != nil && *r.MinLevel > *r.MaxLevel {
		return fmt.Errorf("minLevel (%d) cannot exceed maxLevel (%d)", *r.MinLevel, *r.MaxLevel)
	}
	if r.FiredTimes != nil && *r.FiredTimes < 1 {
		return fmt.Errorf("firedTimes must be >= 1 (got %d)", *r.FiredTimes)
	}
	if r.MinFiredTimes != nil && *r.MinFiredTimes < 1 {
		return fmt.Errorf("minFiredTimes must be >= 1 (got %d)", *r.MinFiredTimes)
	}
	if r.DescriptionRegex != "" {
		if _, err := regexp.Compile(r.DescriptionRegex); err != nil {
			return fmt.Errorf("descriptionRegex: invalid regex %q: %w", r.DescriptionRegex, err)
		}
	}
	return nil
}

func validateLogFormat(format string) error {
	if _, ok := allowedLogFormatSet[format]; !ok {
		return fmt.Errorf("unsupported logFormat %q (allowed: %s)", format, strings.Join(AllowedLogFormats, ", "))
	}
	return nil
}
