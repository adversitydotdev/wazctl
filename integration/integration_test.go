//go:build integration

// Integration tests: run wazctl's actions and CLI commands against a real
// Wazuh manager whose version matches actions.SupportedWazuhVersion (the wasabi
// version in go.mod).
//
//	WAZUH_HOST=localhost WAZUH_PORT=55000 WAZUH_USER=wazuh-wui WAZUH_PASSWORD=... \
//	  go test -count=1 -tags integration -v ./integration/
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adversitydotdev/wazctl/cmd"
	"github.com/adversitydotdev/wazctl/pkg/actions"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func uniqueSuffix() string {
	return fmt.Sprintf("%d", time.Now().UnixNano()%1e9)
}

// setupConfig writes a .wazctl.yaml in a temp directory, chdirs there, and
// returns its path so both pkg/actions and cmd.NewRootCmd talk to the live manager.
func setupConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".wazctl.yaml")
	conf := fmt.Sprintf(`wazuh:
  endpoint: %s
  protocol: https
  port: "%s"
  skipTlsVerify: true
  wuiUsername: %s
  wuiPassword: %q
`, env("WAZUH_HOST", "localhost"), env("WAZUH_PORT", "55000"),
		env("WAZUH_USER", "wazuh-wui"), env("WAZUH_PASSWORD", "MyS3cr37P450r.*-"))
	if err := os.WriteFile(cfgPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	return cfgPath
}

func client(t *testing.T) *actions.WazctlClient {
	t.Helper()
	setupConfig(t)
	ctl, err := actions.WazctlClientFactory()
	if err != nil {
		t.Fatalf("WazctlClientFactory: %v", err)
	}
	return ctl
}

func cleanupCLI(cfgPath string, args ...string) {
	root := cmd.NewRootCmd(nil)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs(append([]string{"--config", cfgPath}, args...))
	_ = root.ExecuteContext(context.Background())
}

func runCLI(t *testing.T, cfgPath string, stdin string, args ...string) string {
	t.Helper()
	root := cmd.NewRootCmd(nil)
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	if stdin != "" {
		root.SetIn(strings.NewReader(stdin))
	}
	fullArgs := append([]string{"--config", cfgPath}, args...)
	root.SetArgs(fullArgs)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("wazctl %s failed: %v\nstdout:\n%s\nstderr:\n%s",
			strings.Join(args, " "), err, out.String(), errOut.String())
	}
	return out.String()
}

// waitForAgent polls until a newly added agent is visible in wazuh-db.
// On Wazuh 4.14+, wazuh-authd writes client.keys asynchronously before
// wazuh-db indexes the agent, so immediate key/group lookups can briefly 1701.
func waitForAgent(t *testing.T, cfgPath, agentID string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		out := runCLI(t, cfgPath, "", "agents", "list", "-o", "json")
		var list struct {
			AffectedItems []struct {
				ID string `json:"id"`
			} `json:"affected_items"`
		}
		if err := json.Unmarshal([]byte(out), &list); err == nil {
			for _, a := range list.AffectedItems {
				if a.ID == agentID {
					return
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for agent %s to appear in wazuh-db; last list:\n%s", agentID, out)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func runCLIErr(t *testing.T, cfgPath string, stdin string, args ...string) (string, error) {
	t.Helper()
	root := cmd.NewRootCmd(nil)
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	if stdin != "" {
		root.SetIn(strings.NewReader(stdin))
	}
	fullArgs := append([]string{"--config", cfgPath}, args...)
	root.SetArgs(fullArgs)
	err := root.ExecuteContext(context.Background())
	return out.String(), err
}

func serverIsV5(t *testing.T) bool {
	t.Helper()
	return client(t).IsV5()
}

func TestServerMatchesSupportedVersion(t *testing.T) {
	ctl := client(t)
	info, err := ctl.GetServerInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("connected to Wazuh %s (major=%d)", info.GetApiVersion(), ctl.MajorVersion())
	if w := actions.CompatibilityWarning(info.GetApiVersion()); w != "" {
		t.Fatalf("integration server must match the supported Wazuh version: %s", w)
	}
}

func TestAuthAndAPIRequestEscapeHatch(t *testing.T) {
	cfgPath := setupConfig(t)

	jwt := strings.TrimSpace(runCLI(t, cfgPath, "", "test", "auth"))
	if strings.Count(jwt, ".") != 2 {
		t.Fatalf("expected JWT with 3 dot-separated segments, got %q", jwt)
	}

	infoOut := runCLI(t, cfgPath, "", "test", "auth", "--info")
	if !strings.Contains(infoOut, `"authenticated": true`) {
		t.Fatalf("unexpected test auth --info output:\n%s", infoOut)
	}

	rawOut := runCLI(t, cfgPath, "", "api", "request", "GET", "/mitre/techniques", "-q", "limit=2")
	if !strings.Contains(rawOut, `"affected_items"`) {
		t.Fatalf("unexpected api request output:\n%s", rawOut)
	}
}

func TestAgentsLifecycleAndTasks(t *testing.T) {
	isV5 := serverIsV5(t)
	cfgPath := setupConfig(t)

	// List agents (JSON + table)
	listOut := runCLI(t, cfgPath, "", "agents", "list", "-o", "table")
	if !isV5 && !strings.Contains(listOut, "000") {
		t.Fatalf("expected manager agent 000 in table:\n%s", listOut)
	}

	// Summary (JSON + table)
	sumOut := runCLI(t, cfgPath, "", "agents", "summary", "-o", "table")
	if !strings.Contains(sumOut, "total") || !strings.Contains(sumOut, "active") {
		t.Fatalf("unexpected agents summary:\n%s", sumOut)
	}

	// Outdated & tasks / v5 enrollment tokens
	_ = runCLI(t, cfgPath, "", "agents", "outdated")
	if isV5 {
		if _, err := runCLIErr(t, cfgPath, "", "tasks", "list"); err == nil || !strings.Contains(err.Error(), "5.0") {
			t.Fatalf("expected tasks list guardrail on Wazuh 5.0, got err=%v", err)
		}

		// Wazuh 5.0 enrollment tokens lifecycle: create -> list -> revoke
		createOut := runCLI(t, cfgPath, "", "agents", "tokens", "create",
			"--address", "localhost", "--ttl", "1h", "--max-uses", "5", "--description", "wazctl-it", "-o", "json")
		var tokResp struct {
			Data struct {
				ID    string `json:"id"`
				Token string `json:"token"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(createOut), &tokResp); err != nil || tokResp.Data.ID == "" || tokResp.Data.Token == "" {
			t.Fatalf("parse enrollment token create: err=%v out=%s", err, createOut)
		}
		t.Cleanup(func() { cleanupCLI(cfgPath, "agents", "tokens", "revoke", "--id", tokResp.Data.ID, "--yes") })

		tokList := runCLI(t, cfgPath, "", "agents", "tokens", "list", "-o", "table")
		if !strings.Contains(tokList, tokResp.Data.ID) {
			t.Fatalf("created enrollment token %s missing from list:\n%s", tokResp.Data.ID, tokList)
		}
		_ = runCLI(t, cfgPath, "", "agents", "tokens", "revoke", "--id", tokResp.Data.ID, "--yes")
	} else {
		_ = runCLI(t, cfgPath, "", "tasks", "list")
	}

	// Add -> Key -> Remove
	agentName := "wazctl-it-agent-" + uniqueSuffix()
	addOut := runCLI(t, cfgPath, "", "agents", "add", "-n", agentName, "-o", "json")
	var addResp struct {
		Data struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(addOut), &addResp); err != nil {
		t.Fatalf("parsing agents add output: %v\n%s", err, addOut)
	}
	agentID := addResp.Data.ID
	if agentID == "" {
		t.Fatalf("agents add returned empty ID:\n%s", addOut)
	}

	t.Cleanup(func() { cleanupCLI(cfgPath, "agents", "remove", agentID, "--purge", "--yes") })
	waitForAgent(t, cfgPath, agentID)

	rawKey := strings.TrimSpace(runCLI(t, cfgPath, "", "agents", "key", agentID, "--raw"))
	if rawKey == "" || rawKey != addResp.Data.Key {
		t.Fatalf("agents key --raw = %q, want %q", rawKey, addResp.Data.Key)
	}

	rmOut := runCLI(t, cfgPath, "", "agents", "remove", agentID, "--purge", "--yes")
	if !strings.Contains(rmOut, agentID) {
		t.Fatalf("expected removed agent ID %s in output:\n%s", agentID, rmOut)
	}
}

func TestLogtest(t *testing.T) {
	isV5 := serverIsV5(t)
	cfgPath := setupConfig(t)

	sample := "Dec 13 10:00:00 host sshd[12345]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
	if isV5 {
		if _, err := runCLIErr(t, cfgPath, sample+"\n", "logtest", "run"); err == nil || !strings.Contains(err.Error(), "5.0") {
			t.Fatalf("expected logtest guardrail on Wazuh 5.0, got err=%v", err)
		}
		return
	}
	out := runCLI(t, cfgPath, sample+"\n", "logtest", "run", "-o", "json")

	var resp struct {
		Data struct {
			Token  string `json:"token"`
			Output struct {
				Rule struct {
					ID string `json:"id"`
				} `json:"rule"`
			} `json:"output"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("parsing logtest output: %v\n%s", err, out)
	}
	if resp.Data.Output.Rule.ID == "" {
		t.Fatalf("expected logtest to match a rule, got:\n%s", out)
	}
	if resp.Data.Token != "" {
		_ = runCLI(t, cfgPath, "", "logtest", "end", resp.Data.Token)
	}
}

func TestRulesDecodersAndListsLifecycle(t *testing.T) {
	isV5 := serverIsV5(t)
	cfgPath := setupConfig(t)
	if isV5 {
		for _, args := range [][]string{{"rules", "list"}, {"decoders", "list"}, {"lists", "list"}} {
			if _, err := runCLIErr(t, cfgPath, "", args...); err == nil || !strings.Contains(err.Error(), "5.0") {
				t.Fatalf("expected guardrail for %v on Wazuh 5.0, got err=%v", args, err)
			}
		}
		return
	}
	suf := uniqueSuffix()

	// Rules: list -> files -> put -> get --raw -> delete
	rulesTable := runCLI(t, cfgPath, "", "rules", "list", "--limit", "5", "-o", "table")
	if !strings.Contains(rulesTable, "FILENAME") {
		t.Fatalf("unexpected rules list table:\n%s", rulesTable)
	}
	_ = runCLI(t, cfgPath, "", "rules", "files", "--limit", "5", "-o", "table")

	ruleFile := fmt.Sprintf("wazctl_it_%s.xml", suf)
	ruleXML := `<group name="wazctl_it,">
  <rule id="100991" level="5">
    <decoded_as>sshd</decoded_as>
    <description>wazctl integration test rule</description>
  </rule>
</group>
`
	t.Cleanup(func() { cleanupCLI(cfgPath, "rules", "delete", ruleFile, "--yes") })
	_ = runCLI(t, cfgPath, ruleXML, "rules", "put", ruleFile, "-f", "-", "--overwrite")
	gotRule := runCLI(t, cfgPath, "", "rules", "get", ruleFile, "--raw")
	if !strings.Contains(gotRule, "100991") {
		t.Fatalf("rules get --raw did not return uploaded rule:\n%s", gotRule)
	}
	_ = runCLI(t, cfgPath, "", "rules", "delete", ruleFile, "--yes")

	// Decoders: list -> files -> put -> get --raw -> delete
	decTable := runCLI(t, cfgPath, "", "decoders", "list", "--limit", "5", "-o", "table")
	if !strings.Contains(decTable, "FILENAME") {
		t.Fatalf("unexpected decoders list table:\n%s", decTable)
	}
	_ = runCLI(t, cfgPath, "", "decoders", "files", "--limit", "5", "-o", "table")

	decFile := fmt.Sprintf("wazctl_it_dec_%s.xml", suf)
	decXML := `<decoder name="wazctl_it_dec">
  <prematch>^wazctl_it:</prematch>
</decoder>
`
	t.Cleanup(func() { cleanupCLI(cfgPath, "decoders", "delete", decFile, "--yes") })
	_ = runCLI(t, cfgPath, decXML, "decoders", "put", decFile, "-f", "-", "--overwrite")
	gotDec := runCLI(t, cfgPath, "", "decoders", "get", decFile, "--raw")
	if !strings.Contains(gotDec, "wazctl_it_dec") {
		t.Fatalf("decoders get --raw did not return uploaded decoder:\n%s", gotDec)
	}
	_ = runCLI(t, cfgPath, "", "decoders", "delete", decFile, "--yes")

	// CDB Lists: list -> files -> put -> get --raw -> delete
	_ = runCLI(t, cfgPath, "", "lists", "list", "--limit", "5", "-o", "table")
	_ = runCLI(t, cfgPath, "", "lists", "files", "--limit", "5")

	listFile := fmt.Sprintf("wazctl_it_list_%s", suf)
	listContent := "192.0.2.1:blocked\n192.0.2.2:blocked\n"
	t.Cleanup(func() { cleanupCLI(cfgPath, "lists", "delete", listFile, "--yes") })
	_ = runCLI(t, cfgPath, listContent, "lists", "put", listFile, "-f", "-", "--overwrite")
	gotList := runCLI(t, cfgPath, "", "lists", "get", listFile, "--raw")
	if !strings.Contains(gotList, "192.0.2.1:blocked") {
		t.Fatalf("lists get --raw did not return uploaded list:\n%s", gotList)
	}
	_ = runCLI(t, cfgPath, "", "lists", "delete", listFile, "--yes")
}

func TestManagerAndClusterReadOps(t *testing.T) {
	isV5 := serverIsV5(t)
	cfgPath := setupConfig(t)

	statusTable := runCLI(t, cfgPath, "", "manager", "status", "-o", "table")
	wantDaemon := "wazuh-analysisd"
	if isV5 {
		wantDaemon = "wazuh-manager-analysisd"
	}
	if !strings.Contains(statusTable, wantDaemon) {
		t.Fatalf("unexpected manager status table (want %q):\n%s", wantDaemon, statusTable)
	}
	_ = runCLI(t, cfgPath, "", "manager", "info")
	_ = runCLI(t, cfgPath, "", "manager", "logs", "--limit", "5", "-o", "table")

	rawCfg := runCLI(t, cfgPath, "", "manager", "config", "get", "--raw")
	wantRootTag := "<ossec_config>"
	if isV5 {
		wantRootTag = "<wazuh_config>"
	}
	if !strings.Contains(rawCfg, wantRootTag) {
		t.Fatalf("expected %s in raw manager config:\n%s", wantRootTag, rawCfg)
	}

	valOut := runCLI(t, cfgPath, "", "manager", "config", "validate")
	if !strings.Contains(valOut, "OK") {
		t.Fatalf("expected OK from manager config validate:\n%s", valOut)
	}

	clusterOut := runCLI(t, cfgPath, "", "cluster", "status", "-o", "json")
	if !strings.Contains(clusterOut, "enabled") {
		t.Fatalf("unexpected cluster status:\n%s", clusterOut)
	}
	if isV5 {
		nodesTable := runCLI(t, cfgPath, "", "cluster", "nodes", "-o", "table")
		if !strings.Contains(nodesTable, "master") {
			t.Fatalf("unexpected cluster nodes table on 5.0:\n%s", nodesTable)
		}
	}
}

func TestGroupsLifecycle(t *testing.T) {
	cfgPath := setupConfig(t)
	suf := uniqueSuffix()
	groupName := "wazctl-it-grp-" + suf
	agentName := "wazctl-it-grp-agent-" + suf

	t.Cleanup(func() { cleanupCLI(cfgPath, "groups", "delete", groupName, "--yes") })

	_ = runCLI(t, cfgPath, "", "groups", "create", groupName)

	grpList := runCLI(t, cfgPath, "", "groups", "list", "-o", "table")
	if !strings.Contains(grpList, groupName) {
		t.Fatalf("created group %s missing from groups list:\n%s", groupName, grpList)
	}

	groupXML := "<agent_config>\n  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/wazctl-it.log</location>\n  </localfile>\n</agent_config>\n"
	_ = runCLI(t, cfgPath, groupXML, "groups", "config", "put", groupName, "-f", "-")
	gotXML := runCLI(t, cfgPath, "", "groups", "config", "get", groupName, "--raw")
	if !strings.Contains(gotXML, "/var/log/wazctl-it.log") {
		t.Fatalf("groups config get --raw missing uploaded XML:\n%s", gotXML)
	}

	// Create temporary agent, assign to group, verify membership, unassign, clean up.
	addOut := runCLI(t, cfgPath, "", "agents", "add", "-n", agentName, "-o", "json")
	var addResp struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(addOut), &addResp); err != nil {
		t.Fatalf("parse agents add: %v\n%s", err, addOut)
	}
	agentID := addResp.Data.ID
	t.Cleanup(func() { cleanupCLI(cfgPath, "agents", "remove", agentID, "--purge", "--yes") })
	waitForAgent(t, cfgPath, agentID)

	_ = runCLI(t, cfgPath, "", "groups", "assign", groupName, agentID)
	grpAgents := runCLI(t, cfgPath, "", "groups", "agents", groupName, "-o", "table")
	if !strings.Contains(grpAgents, agentID) {
		t.Fatalf("agent %s missing from groups agents %s:\n%s", agentID, groupName, grpAgents)
	}
	_ = runCLI(t, cfgPath, "", "groups", "unassign", groupName, agentID)
	_ = runCLI(t, cfgPath, "", "agents", "remove", agentID, "--purge", "--yes")
	_ = runCLI(t, cfgPath, "", "groups", "delete", groupName, "--yes")
}

func TestUsersAndRBACLifecycle(t *testing.T) {
	cfgPath := setupConfig(t)
	suf := uniqueSuffix()
	username := "wazctl-it-" + suf
	roleName := "wazctl-it-role-" + suf
	policyName := "wazctl-it-pol-" + suf

	// whoami + list
	whoami := runCLI(t, cfgPath, "", "user", "whoami", "--policies", "-o", "json")
	if !strings.Contains(whoami, "policies") {
		t.Fatalf("unexpected user whoami:\n%s", whoami)
	}
	_ = runCLI(t, cfgPath, "", "user", "list", "-o", "table")

	// Create user via --password-stdin (password charset valid on both Wazuh 4.x and 5.x)
	addOut := runCLI(t, cfgPath, "Wazctl-IT-Passw0rd+1\n", "user", "add", "-u", username, "--password-stdin", "-c", "wazuh", "-o", "json")
	var userResp struct {
		Data struct {
			AffectedItems []struct {
				ID int `json:"id"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(addOut), &userResp); err != nil || len(userResp.Data.AffectedItems) != 1 {
		t.Fatalf("parse user add: err=%v out=%s", err, addOut)
	}
	userID := fmt.Sprint(userResp.Data.AffectedItems[0].ID)
	t.Cleanup(func() { cleanupCLI(cfgPath, "user", "delete", userID, "--yes") })

	// Update password
	_ = runCLI(t, cfgPath, "Wazctl-IT-Passw0rd+2\n", "user", "update", userID, "--password-stdin")

	// Create policy
	polOut := runCLI(t, cfgPath, "", "rbac", "policies", "create",
		"--name", policyName, "--actions", "agent:read", "--resources", "agent:id:*", "--effect", "allow", "-o", "json")
	var polResp struct {
		Data struct {
			AffectedItems []struct {
				ID int `json:"id"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(polOut), &polResp); err != nil || len(polResp.Data.AffectedItems) != 1 {
		t.Fatalf("parse policy create: err=%v out=%s", err, polOut)
	}
	policyID := fmt.Sprint(polResp.Data.AffectedItems[0].ID)
	t.Cleanup(func() { cleanupCLI(cfgPath, "rbac", "policies", "delete", policyID, "--yes") })

	// Create role
	roleOut := runCLI(t, cfgPath, "", "rbac", "roles", "create", roleName, "-o", "json")
	var roleResp struct {
		Data struct {
			AffectedItems []struct {
				ID int `json:"id"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(roleOut), &roleResp); err != nil || len(roleResp.Data.AffectedItems) != 1 {
		t.Fatalf("parse role create: err=%v out=%s", err, roleOut)
	}
	roleID := fmt.Sprint(roleResp.Data.AffectedItems[0].ID)
	t.Cleanup(func() { cleanupCLI(cfgPath, "rbac", "roles", "delete", roleID, "--yes") })

	// List roles & policies (table), wire policy -> role -> user, then unwind.
	_ = runCLI(t, cfgPath, "", "rbac", "roles", "list", "-o", "table")
	_ = runCLI(t, cfgPath, "", "rbac", "policies", "list", "-o", "table")
	_ = runCLI(t, cfgPath, "", "rbac", "roles", "policy", "assign", roleID, policyID)
	_ = runCLI(t, cfgPath, "", "user", "role", "assign", userID, roleID)
	_ = runCLI(t, cfgPath, "", "user", "role", "remove", userID, roleID)
	_ = runCLI(t, cfgPath, "", "rbac", "roles", "policy", "remove", roleID, policyID)
	_ = runCLI(t, cfgPath, "", "rbac", "roles", "delete", roleID, "--yes")
	_ = runCLI(t, cfgPath, "", "rbac", "policies", "delete", policyID, "--yes")
	_ = runCLI(t, cfgPath, "", "user", "delete", userID, "--yes")
}

func TestRuleTestSuiteWorkflow(t *testing.T) {
	isV5 := serverIsV5(t)
	cfgPath := setupConfig(t)
	suf := uniqueSuffix()

	// 1. Scaffold all 4 templates (basic, correlation, json, windows) into a temp directory
	basicName := "wazctl_it_basic_" + suf
	corrName := "wazctl_it_corr_" + suf
	jsonName := "wazctl_it_json_" + suf
	winName := "wazctl_it_win_" + suf

	_ = runCLI(t, cfgPath, "", "init", "rule", basicName, "--dir", "rule_tests", "--template", "basic", "--rule-id", "100992")
	_ = runCLI(t, cfgPath, "", "init", "rule", corrName, "--dir", "rule_tests", "--template", "correlation", "--rule-id", "100994")
	_ = runCLI(t, cfgPath, "", "init", "rule", jsonName, "--dir", "rule_tests", "--template", "json", "--rule-id", "100996")
	_ = runCLI(t, cfgPath, "", "init", "rule", winName, "--dir", "rule_tests", "--template", "windows", "--rule-id", "100998")

	// 2. Validate offline
	valOut := runCLI(t, cfgPath, "", "test", "validate", "rule_tests", "-o", "table")
	if !strings.Contains(valOut, "VALID") || strings.Contains(valOut, "INVALID") {
		t.Fatalf("unexpected test validate output:\n%s", valOut)
	}
	if isV5 {
		t.Skip("live XML rule --deploy and --from-rule require Wazuh 4.x (/rules and /logtest removed in 5.0)")
	}

	// 3. Execute all suites against the live manager with --deploy (and JUnit export)
	junitPath := filepath.Join("rule_tests", "junit.xml")
	runOut := runCLI(t, cfgPath, "", "test", "rule", "rule_tests", "--deploy", "-o", "table", "--junit", junitPath)
	if !strings.Contains(runOut, "PASSED") || strings.Contains(runOut, "FAILED") || strings.Contains(runOut, "ERROR") {
		t.Fatalf("unexpected test rule output:\n%s", runOut)
	}
	junitBytes, err := os.ReadFile(junitPath)
	if err != nil {
		t.Fatalf("expected JUnit report at %s: %v", junitPath, err)
	}
	if !strings.Contains(string(junitBytes), `failures="0" errors="0"`) {
		t.Fatalf("unexpected JUnit XML:\n%s", junitBytes)
	}

	// 4. Scaffold from an existing rule on the live manager (--from-rule)
	fromRuleName := "wazctl_it_from_rule_" + suf
	_ = runCLI(t, cfgPath, "", "init", "rule", fromRuleName, "--from-rule", "5710")
	_ = runCLI(t, cfgPath, "", "test", "validate", fromRuleName+".yaml")
}
