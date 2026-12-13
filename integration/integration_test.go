//go:build integration

// Integration tests: run wazctl's actions against a real Wazuh manager whose
// version matches actions.SupportedWazuhVersion (the wasabi version in go.mod).
//
//	WAZUH_HOST=localhost WAZUH_PORT=55000 WAZUH_USER=wazuh-wui WAZUH_PASSWORD=... \
//	  go test -tags integration ./integration/
package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/adversitydotdev/wazctl/pkg/actions"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// client writes a .wazctl.yaml into a temp dir, chdirs there (config is
// discovered from the working directory) and builds a client the same way
// the CLI does.
func client(t *testing.T) *actions.WazctlClient {
	t.Helper()
	dir := t.TempDir()
	conf := fmt.Sprintf(`wazuh:
  endpoint: %s
  protocol: https
  port: "%s"
  skipTlsVerify: true
  wuiUsername: %s
  wuiPassword: %q
`, env("WAZUH_HOST", "localhost"), env("WAZUH_PORT", "55000"),
		env("WAZUH_USER", "wazuh-wui"), env("WAZUH_PASSWORD", "MyS3cr37P450r.*-"))
	if err := os.WriteFile(filepath.Join(dir, ".wazctl.yaml"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	ctl, err := actions.WazctlClientFactory()
	if err != nil {
		t.Fatalf("WazctlClientFactory: %v", err)
	}
	return ctl
}

func TestServerMatchesSupportedVersion(t *testing.T) {
	ctl := client(t)
	info, _, err := ctl.Client.APIInfoAPI.ApiControllersDefaultControllerDefaultInfo(ctl.Ctx).Execute()
	if err != nil {
		t.Fatal(err)
	}
	data := info.GetData()
	if w := actions.CompatibilityWarning(data.GetApiVersion()); w != "" {
		t.Fatalf("integration server must match the supported Wazuh version: %s", w)
	}
}

func TestListAgents(t *testing.T) {
	ctl := client(t)
	out, err := ctl.GetAllAgentsFromWazuhManager()
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		AffectedItems []struct {
			ID string `json:"id"`
		} `json:"affected_items"`
	}
	if err := json.Unmarshal(out, &data); err != nil {
		t.Fatalf("decoding agents output: %v\n%s", err, out)
	}
	for _, a := range data.AffectedItems {
		if a.ID == "000" {
			return
		}
	}
	t.Fatalf("manager agent 000 not listed:\n%s", out)
}

func TestCreateUser(t *testing.T) {
	ctl := client(t)
	username := fmt.Sprintf("wazctl-it-%d", time.Now().UnixNano()%1e9)

	if _, err := ctl.CreateNewUserInWazuhManager(&actions.CreateNewWazuhUserOptions{
		Username: username,
		Password: "Wazctl-IT-Passw0rd!",
	}); err != nil {
		t.Fatal(err)
	}

	// Verify and clean up through the underlying client.
	res, _, err := ctl.Client.SecurityAPI.ApiControllersSecurityControllerGetUsers(ctl.Ctx).
		Q("username=" + username).Execute()
	if err != nil {
		t.Fatal(err)
	}
	data := res.GetData()
	items := data.GetAffectedItems()
	if len(items) != 1 {
		t.Fatalf("expected 1 user named %s, got %d", username, len(items))
	}
	id := fmt.Sprint(items[0].GetId())
	if _, _, err := ctl.Client.SecurityAPI.ApiControllersSecurityControllerDeleteUsers(ctl.Ctx).
		UserIds([]string{id}).Execute(); err != nil {
		t.Fatalf("cleanup: deleting user %s: %v", id, err)
	}
}
