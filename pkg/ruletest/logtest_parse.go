package ruletest

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	wasabi "github.com/adversitydotdev/wasabi/v4"
)

// LogtestResult is the parsed response from Wazuh's PUT /logtest endpoint.
type LogtestResult struct {
	Token    string        `json:"token,omitempty"`
	Alert    bool          `json:"alert"`
	CodeMsg  int           `json:"codemsg"`
	Messages []string      `json:"messages,omitempty"`
	Output   LogtestOutput `json:"output"`
}

// LogtestOutput contains the decoded event and matched rule metadata.
type LogtestOutput struct {
	Timestamp  string             `json:"timestamp,omitempty"`
	FullLog    string             `json:"full_log,omitempty"`
	Rule       *LogtestRule       `json:"rule,omitempty"`
	Decoder    *LogtestDecoder    `json:"decoder,omitempty"`
	Predecoder *LogtestPredecoder `json:"predecoder,omitempty"`
	Data       map[string]any     `json:"data,omitempty"`
}

// LogtestRule captures the rule block returned by wazuh-logtest.
type LogtestRule struct {
	ID          string        `json:"id"`
	Level       int           `json:"level"`
	Description string        `json:"description"`
	Groups      []string      `json:"groups,omitempty"`
	FiredTimes  int           `json:"firedtimes,omitempty"`
	Mail        bool          `json:"mail,omitempty"`
	Mitre       *LogtestMitre `json:"mitre,omitempty"`
}

// LogtestMitre captures MITRE ATT&CK annotations on a matched rule.
type LogtestMitre struct {
	ID        []string `json:"id,omitempty"`
	Tactic    []string `json:"tactic,omitempty"`
	Technique []string `json:"technique,omitempty"`
}

// LogtestDecoder captures the matched decoder metadata.
type LogtestDecoder struct {
	Name   string `json:"name,omitempty"`
	Parent string `json:"parent,omitempty"`
}

// LogtestPredecoder captures syslog/header predecoder metadata.
type LogtestPredecoder struct {
	ProgramName string `json:"program_name,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"`
}

// ParseLogtestResponse decodes the unstructured data payload of a Wazuh
// ApiResponse from PUT /logtest into a typed LogtestResult.
func ParseLogtestResponse(resp *wasabi.ApiResponse) (*LogtestResult, error) {
	if resp == nil {
		return nil, fmt.Errorf("logtest returned empty response")
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshaling logtest response: %w", err)
	}
	var envelope struct {
		Data *LogtestResult `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("decoding logtest result: %w", err)
	}
	if envelope.Data == nil {
		return nil, fmt.Errorf("logtest response has no data payload")
	}
	out := *envelope.Data
	// Wazuh may omit or return an empty rule object; normalize empty ID to nil.
	if out.Output.Rule != nil && out.Output.Rule.ID == "" && out.Output.Rule.Description == "" && out.Output.Rule.Level == 0 {
		out.Output.Rule = nil
	}
	if out.Output.Decoder != nil && out.Output.Decoder.Name == "" && out.Output.Decoder.Parent == "" {
		out.Output.Decoder = nil
	}
	return &out, nil
}

// LookupDataField resolves a field from logtest's output.data map.
// It checks for an exact top-level key first (for flat dotted keys), then
// traverses dot-separated nested maps (e.g. "win.system.eventID").
func LookupDataField(data map[string]any, path string) (string, bool) {
	if len(data) == 0 || path == "" {
		return "", false
	}
	if val, ok := data[path]; ok {
		return stringifyValue(val), true
	}

	parts := strings.Split(path, ".")
	var cur any = data
	for _, part := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		next, exists := m[part]
		if !exists {
			return "", false
		}
		cur = next
	}
	return stringifyValue(cur), true
}

func stringifyValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		const maxExactFloatInt = 1 << 53
		if math.Trunc(x) == x && x >= -maxExactFloatInt && x <= maxExactFloatInt {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(x)
		}
		return string(b)
	}
}
