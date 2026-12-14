package config

import (
	"testing"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/adversitydotdev/wazctl/models/configurations"
	"gopkg.in/yaml.v3"
)

func TestScaffoldRoundTrips(t *testing.T) {
	raw := ScaffoldFromTempl()

	var got configurations.WazuhCtlConfig
	if err := yaml.Unmarshal(raw, &got); err != nil {
		t.Fatalf("scaffold is not valid YAML: %v\n%s", err, raw)
	}

	if got.WazuhInstanceConfigurations.Port != "55000" {
		t.Errorf("wazuh port = %q, want 55000", got.WazuhInstanceConfigurations.Port)
	}
	if got.IndexerInstanceConfiguration.Port != "9200" {
		t.Errorf("indexer port = %q, want 9200", got.IndexerInstanceConfiguration.Port)
	}
	wantRepo := "v" + wasabi.WazuhAPIVersion
	if got.LocalInstanceConfiguration.RepoVersion != wantRepo {
		t.Errorf("local.repoVersion = %q, want %q", got.LocalInstanceConfiguration.RepoVersion, wantRepo)
	}
	if got.WazuhInstanceConfigurations.SkipTlsVerify {
		t.Errorf("wazuh.skipTlsVerify = true, want false by default")
	}
}
