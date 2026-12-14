package rules

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	v2 "github.com/adversitydotdev/wazctl/models/schemas/rules/v2"
	"gopkg.in/yaml.v3"
)

// Template names accepted by Options.Template.
const (
	TemplateBasic       = "basic"
	TemplateCorrelation = "correlation"
	TemplateJSON        = "json"
	TemplateWindows     = "windows"
)

// AvailableTemplates lists all supported starter template names.
var AvailableTemplates = []string{
	TemplateBasic,
	TemplateCorrelation,
	TemplateJSON,
	TemplateWindows,
}

// Options customizes rule test scaffolding.
type Options struct {
	Name            string
	Template        string
	Author          string
	Description     string
	RuleID          string
	RuleLevel       *int
	RuleGroups      []string
	RuleFile        string
	ParsedRules     []v2.ParsedRule
	ExistingOnMgr   bool // true when scaffolded from --from-rule (no inline fixture)
	NoSchemaComment bool
}

// Scaffold renders a valid v2 RuleTestSuite YAML document according to opts.
func Scaffold(opts Options) ([]byte, error) {
	suite, err := buildSuite(opts)
	if err != nil {
		return nil, err
	}
	if err := suite.Validate(); err != nil {
		return nil, fmt.Errorf("internal scaffold validation failed: %w", err)
	}

	var buf bytes.Buffer
	if !opts.NoSchemaComment {
		fmt.Fprintf(&buf, "# yaml-language-server: $schema=%s\n", v2.SchemaURL)
	}
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(suite); err != nil {
		return nil, fmt.Errorf("encoding rule test YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ScaffoldFromTempl renders the default v2 basic rule test file.
func ScaffoldFromTempl() []byte {
	raw, err := Scaffold(Options{})
	if err != nil {
		panic(fmt.Sprintf("default rule scaffold failed: %v", err))
	}
	return raw
}

func buildSuite(opts Options) (*v2.RuleTestSuite, error) {
	tmpl := strings.ToLower(strings.TrimSpace(opts.Template))
	if tmpl == "" {
		tmpl = TemplateBasic
	}

	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = defaultNameForTemplate(tmpl)
	}

	ruleID := strings.TrimSpace(opts.RuleID)
	if ruleID != "" {
		if _, err := strconv.Atoi(ruleID); err != nil {
			return nil, fmt.Errorf("rule ID %q must be an integer (Wazuh custom rules use 100000-120000)", ruleID)
		}
	}

	// If scaffolding from a local XML file (--from-file) or live manager rule (--from-rule),
	// build a targeted suite from that metadata.
	if opts.RuleFile != "" || opts.ExistingOnMgr {
		return buildFromMetadata(opts, name, ruleID), nil
	}

	switch tmpl {
	case TemplateBasic:
		return buildBasicSuite(opts, name, ruleID), nil
	case TemplateCorrelation:
		return buildCorrelationSuite(opts, name, ruleID), nil
	case TemplateJSON:
		return buildJSONSuite(opts, name, ruleID), nil
	case TemplateWindows:
		return buildWindowsSuite(opts, name, ruleID), nil
	default:
		return nil, fmt.Errorf("unknown template %q (available: %s)", tmpl, strings.Join(AvailableTemplates, ", "))
	}
}

func defaultNameForTemplate(tmpl string) string {
	switch tmpl {
	case TemplateCorrelation:
		return "ssh_bruteforce_correlation"
	case TemplateJSON:
		return "custom_json_blocked_action"
	case TemplateWindows:
		return "windows_failed_logon"
	default:
		return "ssh_invalid_user"
	}
}

func buildBasicSuite(opts Options, name, ruleID string) *v2.RuleTestSuite {
	if ruleID == "" {
		ruleID = "100100"
	}
	desc := opts.Description
	if desc == "" {
		desc = "Verify custom SSH invalid-user rule matches invalid logins and ignores accepted logins"
	}
	level := 5
	if opts.RuleLevel != nil {
		level = *opts.RuleLevel
	}

	xmlContent := fmt.Sprintf(`<group name="local,sshd,">
  <rule id="%s" level="%d">
    <if_sid>5710</if_sid>
    <description>Custom alert: SSH login attempt for invalid user from $(srcip)</description>
  </rule>
</group>
`, ruleID, level)

	return &v2.RuleTestSuite{
		SchemaVersion: v2.SchemaVersion,
		Name:          name,
		Author:        opts.Author,
		Description:   desc,
		Rules: []v2.Fixture{
			{
				Name:    sanitizeFilename(name) + ".xml",
				Content: xmlContent,
			},
		},
		Defaults: &v2.EventDefaults{
			LogFormat: "syslog",
			Location:  "/var/log/auth.log",
		},
		Cases: []v2.TestCase{
			{
				Name:        "invalid_user_triggers_custom_rule",
				Description: "Failed SSH login for a non-existent user matches rule " + ruleID,
				Events: []v2.EventInput{
					{Event: "Dec 13 10:00:00 host sshd[12345]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2"},
				},
				Expect: v2.Expectations{
					Alert: ptrBool(true),
					Decoder: &v2.DecoderExpect{
						Name: "sshd",
					},
					Rule: &v2.RuleExpect{
						ID:             ruleID,
						Level:          ptrInt(level),
						GroupsContains: []string{"local", "sshd"},
					},
					Data: map[string]string{
						"srcip":   "203.0.113.10",
						"srcport": "51234",
					},
				},
			},
			{
				Name:        "accepted_publickey_does_not_trigger",
				Description: "Legitimate SSH publickey authentication must not fire rule " + ruleID,
				Events: []v2.EventInput{
					{Event: "Dec 13 10:00:05 host sshd[12346]: Accepted publickey for alice from 203.0.113.10 port 51235 ssh2"},
				},
				Expect: v2.Expectations{
					Decoder: &v2.DecoderExpect{
						Name: "sshd",
					},
					Rule: &v2.RuleExpect{
						NotID: ruleID,
					},
				},
			},
		},
	}
}

func buildCorrelationSuite(opts Options, name, ruleID string) *v2.RuleTestSuite {
	baseID := 100100
	if ruleID != "" {
		if n, err := strconv.Atoi(ruleID); err == nil {
			baseID = n
		}
	}
	baseIDStr := strconv.Itoa(baseID)
	corrIDStr := strconv.Itoa(baseID + 1)

	desc := opts.Description
	if desc == "" {
		desc = "Verify stateful SSH brute-force correlation fires only after repeated failures from the same source IP"
	}

	xmlContent := fmt.Sprintf(`<group name="local,sshd,">
  <rule id="%s" level="5">
    <if_sid>5710</if_sid>
    <description>SSH login attempt for invalid user $(dstuser) from $(srcip)</description>
  </rule>
  <rule id="%s" level="10" frequency="5" timeframe="60">
    <if_matched_sid>%s</if_matched_sid>
    <same_source_ip />
    <description>SSH brute-force against invalid users from $(srcip)</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>
`, baseIDStr, corrIDStr, baseIDStr)

	failedLog := "Dec 13 10:00:00 host sshd[12345]: Failed password for invalid user admin from 203.0.113.42 port 51234 ssh2"

	return &v2.RuleTestSuite{
		SchemaVersion: v2.SchemaVersion,
		Name:          name,
		Author:        opts.Author,
		Description:   desc,
		Rules: []v2.Fixture{
			{
				Name:    sanitizeFilename(name) + ".xml",
				Content: xmlContent,
			},
		},
		Defaults: &v2.EventDefaults{
			LogFormat: "syslog",
			Location:  "/var/log/auth.log",
		},
		Cases: []v2.TestCase{
			{
				Name:        "single_failure_triggers_base_only",
				Description: "A single failed login matches the base rule without firing the brute-force rule",
				Events:      []v2.EventInput{{Event: failedLog}},
				Expect: v2.Expectations{
					Alert: ptrBool(true),
					Rule: &v2.RuleExpect{
						ID:    baseIDStr,
						NotID: corrIDStr,
						Level: ptrInt(5),
					},
				},
			},
			{
				Name:        "five_failures_trigger_correlation_rule",
				Description: "Five consecutive failures in one logtest session trigger the frequency correlation rule",
				Stateful:    true,
				Events: []v2.EventInput{
					{Event: failedLog, Repeat: 5},
				},
				Expect: v2.Expectations{
					Alert: ptrBool(true),
					Rule: &v2.RuleExpect{
						ID:            corrIDStr,
						MinLevel:      ptrInt(10),
						MitreContains: []string{"T1110"},
					},
					Data: map[string]string{
						"srcip": "203.0.113.42",
					},
				},
			},
		},
	}
}

func buildJSONSuite(opts Options, name, ruleID string) *v2.RuleTestSuite {
	if ruleID == "" {
		ruleID = "100200"
	}
	desc := opts.Description
	if desc == "" {
		desc = "Verify custom JSON log detection rule and benign event suppression"
	}
	level := 7
	if opts.RuleLevel != nil {
		level = *opts.RuleLevel
	}

	xmlContent := fmt.Sprintf(`<group name="local,custom_json,">
  <rule id="%s" level="%d">
    <decoded_as>json</decoded_as>
    <field name="app">^auth-gateway$</field>
    <field name="decision">^blocked$</field>
    <description>Auth gateway blocked request from $(srcip) for user $(username)</description>
  </rule>
</group>
`, ruleID, level)

	return &v2.RuleTestSuite{
		SchemaVersion: v2.SchemaVersion,
		Name:          name,
		Author:        opts.Author,
		Description:   desc,
		Rules: []v2.Fixture{
			{
				Name:    sanitizeFilename(name) + ".xml",
				Content: xmlContent,
			},
		},
		Defaults: &v2.EventDefaults{
			LogFormat: "json",
			Location:  "/var/log/auth-gateway.json",
		},
		Cases: []v2.TestCase{
			{
				Name:        "blocked_decision_triggers_alert",
				Description: "Blocked auth-gateway JSON event triggers rule " + ruleID,
				Events: []v2.EventInput{
					{Event: `{"app":"auth-gateway","decision":"blocked","srcip":"198.51.100.7","username":"alice"}`},
				},
				Expect: v2.Expectations{
					Alert: ptrBool(true),
					Decoder: &v2.DecoderExpect{
						Name: "json",
					},
					Rule: &v2.RuleExpect{
						ID:             ruleID,
						Level:          ptrInt(level),
						GroupsContains: []string{"local", "custom_json"},
					},
					Data: map[string]string{
						"decision": "blocked",
						"srcip":    "198.51.100.7",
						"username": "alice",
					},
				},
			},
			{
				Name:        "allowed_decision_does_not_trigger",
				Description: "Allowed auth-gateway JSON event does not fire rule " + ruleID,
				Events: []v2.EventInput{
					{Event: `{"app":"auth-gateway","decision":"allowed","srcip":"198.51.100.7","username":"alice"}`},
				},
				Expect: v2.Expectations{
					Rule: &v2.RuleExpect{
						NotID: ruleID,
					},
				},
			},
		},
	}
}

func buildWindowsSuite(opts Options, name, ruleID string) *v2.RuleTestSuite {
	if ruleID == "" {
		ruleID = "100300"
	}
	desc := opts.Description
	if desc == "" {
		desc = "Verify custom Windows Eventchannel rule for failed logons (Event ID 4625)"
	}
	level := 8
	if opts.RuleLevel != nil {
		level = *opts.RuleLevel
	}

	xmlContent := fmt.Sprintf(`<group name="local,windows,">
  <rule id="%s" level="%d">
    <decoded_as>json</decoded_as>
    <field name="win.system.eventID">^4625$</field>
    <field name="win.eventdata.targetUserName">^Administrator$</field>
    <description>Failed Windows logon attempt for built-in Administrator from $(win.eventdata.ipAddress)</description>
  </rule>
</group>
`, ruleID, level)

	return &v2.RuleTestSuite{
		SchemaVersion: v2.SchemaVersion,
		Name:          name,
		Author:        opts.Author,
		Description:   desc,
		Rules: []v2.Fixture{
			{
				Name:    sanitizeFilename(name) + ".xml",
				Content: xmlContent,
			},
		},
		Defaults: &v2.EventDefaults{
			LogFormat: "json",
			Location:  "EventChannel",
		},
		Cases: []v2.TestCase{
			{
				Name:        "administrator_failed_logon_triggers",
				Description: "Event ID 4625 targeting Administrator matches rule " + ruleID,
				Events: []v2.EventInput{
					{Event: `{"win":{"system":{"eventID":"4625","channel":"Security"},"eventdata":{"targetUserName":"Administrator","ipAddress":"192.0.2.55"}}}`},
				},
				Expect: v2.Expectations{
					Alert: ptrBool(true),
					Rule: &v2.RuleExpect{
						ID:    ruleID,
						Level: ptrInt(level),
					},
					Data: map[string]string{
						"win.system.eventID":           "4625",
						"win.eventdata.targetUserName": "Administrator",
						"win.eventdata.ipAddress":      "192.0.2.55",
					},
				},
			},
			{
				Name:        "regular_user_4625_does_not_trigger",
				Description: "Event ID 4625 for a non-Administrator user does not trigger rule " + ruleID,
				Events: []v2.EventInput{
					{Event: `{"win":{"system":{"eventID":"4625","channel":"Security"},"eventdata":{"targetUserName":"jdoe","ipAddress":"192.0.2.55"}}}`},
				},
				Expect: v2.Expectations{
					Rule: &v2.RuleExpect{
						NotID: ruleID,
					},
				},
			},
		},
	}
}

func buildFromMetadata(opts Options, name, ruleID string) *v2.RuleTestSuite {
	suite := &v2.RuleTestSuite{
		SchemaVersion: v2.SchemaVersion,
		Name:          name,
		Author:        opts.Author,
		Description:   opts.Description,
		Defaults: &v2.EventDefaults{
			LogFormat: "syslog",
			Location:  "wazctl",
		},
	}

	if opts.RuleFile != "" {
		suite.Rules = []v2.Fixture{{File: opts.RuleFile}}
	}

	rules := opts.ParsedRules
	if len(rules) == 0 {
		id := ruleID
		if id == "" {
			id = "100100"
		}
		lvl := 5
		if opts.RuleLevel != nil {
			lvl = *opts.RuleLevel
		}
		rules = []v2.ParsedRule{{
			ID:          id,
			Level:       lvl,
			Description: opts.Description,
			Groups:      opts.RuleGroups,
		}}
	}

	if suite.Description == "" {
		if len(rules) == 1 && rules[0].Description != "" {
			suite.Description = fmt.Sprintf("Tests for Wazuh rule %s: %s", rules[0].ID, rules[0].Description)
		} else {
			suite.Description = fmt.Sprintf("Tests for %d Wazuh rule(s)", len(rules))
		}
	}

	for _, r := range rules {
		posExpect := v2.Expectations{
			Alert: ptrBool(r.Level > 0),
			Rule: &v2.RuleExpect{
				ID:    r.ID,
				Level: ptrInt(r.Level),
			},
		}
		if len(r.Groups) > 0 {
			posExpect.Rule.GroupsContains = append([]string(nil), r.Groups...)
		}

		posDesc := fmt.Sprintf("Replace the sample event with a log that triggers rule %s", r.ID)
		if r.Description != "" {
			posDesc = fmt.Sprintf("Matches rule %s (%s)", r.ID, r.Description)
		}

		suite.Cases = append(suite.Cases,
			v2.TestCase{
				Name:        fmt.Sprintf("rule_%s_matches", r.ID),
				Description: posDesc,
				Events: []v2.EventInput{
					{Event: "Dec 13 10:00:00 host app[1234]: REPLACE_WITH_MATCHING_LOG_EVENT"},
				},
				Expect: posExpect,
			},
			v2.TestCase{
				Name:        fmt.Sprintf("rule_%s_benign_no_match", r.ID),
				Description: fmt.Sprintf("Benign log event must not fire rule %s", r.ID),
				Events: []v2.EventInput{
					{Event: "Dec 13 10:00:05 host app[1234]: REPLACE_WITH_BENIGN_LOG_EVENT"},
				},
				Expect: v2.Expectations{
					Rule: &v2.RuleExpect{
						NotID: r.ID,
					},
				},
			},
		)
	}

	return suite
}

func sanitizeFilename(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "custom_rule"
	}
	return b.String()
}

func ptrBool(b bool) *bool { return &b }
func ptrInt(i int) *int    { return &i }
