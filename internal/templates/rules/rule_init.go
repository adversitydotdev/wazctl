package rules

import (
	"bytes"
	"strings"
	"text/template"

	v1 "github.com/adversitydotdev/wazctl/models/schemas/rules/v1"
)

const exampleRule = `<rule id="100234" level="3">
    <if_sid>230</if_sid>
    <field name="alert_type">normal</field>
    <description>The file limit set for this agent is $(file_limit). Now, $(file_count) files are being monitored.</description>
   <group>syscheck,fim_db_state,</group>
 </rule>`

const ruleTestTmpl = `ruleId: {{.RuleId}}
ruleName: {{.RuleName}}
ruleAuthor: {{.RuleAuthor}}
ruleContent: |-
{{indent 2 .RuleContent}}
description: {{.Description}}
edges:
{{- range .Edges}}
  - title: {{.Title}}
    description: {{.Description}}
    command:
      type: {{.Command.Type}}
      value: |-
{{indent 8 .Command.Value}}
    expectedOutcome: {{.ExpectedOutcome}}
{{- end}}
`

func exampleData() v1.SchemaJson {
	return v1.SchemaJson{
		RuleId:      "rule_001",
		RuleName:    "Unauthorized Access",
		RuleAuthor:  "John Doe",
		RuleContent: exampleRule,
		Description: "Tests unauthorized access attempts",
		Edges: []v1.SchemaJsonEdgesElem{
			{
				Title:           "Invalid Login",
				Description:     "Simulate invalid login attempt",
				Command:         v1.SchemaJsonEdgesElemCommand{Type: "bash", Value: "ssh invalid@server"},
				ExpectedOutcome: "Rule triggers alert",
			},
		},
	}
}

// indent prefixes every line of s with n spaces so multi-line values stay
// inside their YAML block scalar.
func indent(n int, s string) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
}

var ruleTestTemplate = template.Must(template.New("ruleTest").
	Funcs(template.FuncMap{"indent": indent}).
	Parse(ruleTestTmpl))

func render(data v1.SchemaJson) bytes.Buffer {
	var buf bytes.Buffer
	// Template is static and data is a plain struct; execution can't fail.
	_ = ruleTestTemplate.Execute(&buf, data)
	return buf
}

// ScaffoldFromTempl renders an example rule test file.
func ScaffoldFromTempl() bytes.Buffer {
	return render(exampleData())
}
