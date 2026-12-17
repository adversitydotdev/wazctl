package config

import (
	"bytes"
	"text/template"

	wasabi "github.com/adversitydotdev/wasabi/v5"
	"github.com/adversitydotdev/wazctl/models/configurations"
)

const configTmpl = `wazuh:
  endpoint: {{.WazuhInstanceConfigurations.Endpoint}}
  port: "{{.WazuhInstanceConfigurations.Port}}"
  protocol: {{.WazuhInstanceConfigurations.Protocol}}
  wuiPassword: {{.WazuhInstanceConfigurations.WuiPassword}}
  wuiUsername: {{.WazuhInstanceConfigurations.WuiUsername}}
  httpDebug: {{.WazuhInstanceConfigurations.HttpDebug}}
  # Set to true only for self-signed certificates (e.g. local Docker).
  skipTlsVerify: {{.WazuhInstanceConfigurations.SkipTlsVerify}}
indexer:
  endpoint: {{.IndexerInstanceConfiguration.Endpoint}}
  port: "{{.IndexerInstanceConfiguration.Port}}"
  protocol: {{.IndexerInstanceConfiguration.Protocol}}
  indexerPassword: {{.IndexerInstanceConfiguration.IndexerPassword}}
  indexerUsername: {{.IndexerInstanceConfiguration.IndexerUsername}}
  httpDebug: {{.IndexerInstanceConfiguration.HttpDebug}}
  skipTlsVerify: {{.IndexerInstanceConfiguration.SkipTlsVerify}}
local:
  repoVersion: "{{.LocalInstanceConfiguration.RepoVersion}}" # include the leading 'v'
`

var configTemplate = template.Must(template.New("wazuhConfig").Parse(configTmpl))

// DefaultRepoVersion tracks the Wazuh version wazctl is built for.
const DefaultRepoVersion = "v" + wasabi.WazuhAPIVersion

// ScaffoldFromTempl renders an example .wazctl.yaml configuration file.
func ScaffoldFromTempl() []byte {
	data := configurations.WazuhCtlConfig{
		WazuhInstanceConfigurations: configurations.WazuhInstanceConfigurations{
			Endpoint:      "your-instance.com",
			Port:          "55000",
			Protocol:      "https",
			WuiPassword:   "password",
			WuiUsername:   "wui",
			SkipTlsVerify: false,
			HttpDebug:     false,
		},
		IndexerInstanceConfiguration: configurations.IndexerInstanceConfiguration{
			Endpoint:        "your-instance.com",
			Port:            "9200",
			Protocol:        "https",
			IndexerPassword: "password",
			IndexerUsername: "wui",
			SkipTlsVerify:   false,
			HttpDebug:       false,
		},
		LocalInstanceConfiguration: configurations.LocalInstanceConfiguration{
			RepoVersion: DefaultRepoVersion,
		},
	}

	var buf bytes.Buffer
	// Template is static and data is a plain struct; execution cannot fail.
	_ = configTemplate.Execute(&buf, data)
	return buf.Bytes()
}
