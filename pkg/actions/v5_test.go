package actions

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
)

func newV5MockClient(t *testing.T, handler func(*http.Request) (*http.Response, error)) (*WazctlClient, *bytes.Buffer) {
	t.Helper()
	var errOut bytes.Buffer
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/security/user/authenticate":
			return jsonResponse(http.StatusOK, `{"data":{"token":"v5-jwt"},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/":
			return jsonResponse(http.StatusOK, `{"data":{"api_version":"5.0.0","title":"Wazuh API"},"error":0}`), nil
		default:
			return handler(r)
		}
	})}
	ctl, err := NewWazctlClient(context.Background(), testConfig(), ClientOptions{
		HTTPClient: hc,
		ErrOut:     &errOut,
	})
	if err != nil {
		t.Fatalf("NewWazctlClient(v5): %v", err)
	}
	return ctl, &errOut
}

func TestV5AutoDetectionAndNoWarning(t *testing.T) {
	ctl, errOut := newV5MockClient(t, func(r *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		return nil, nil
	})
	if ctl.MajorVersion() != 5 || !ctl.IsV5() {
		t.Fatalf("MajorVersion=%d IsV5=%v, want 5 / true", ctl.MajorVersion(), ctl.IsV5())
	}
	if ctl.ServerVersion() != "5.0.0" {
		t.Fatalf("ServerVersion=%q, want 5.0.0", ctl.ServerVersion())
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected warning on Wazuh 5.0.0: %q", errOut.String())
	}
}

func TestV5ManagerMapsToCluster(t *testing.T) {
	var paths []string
	ctl, _ := newV5MockClient(t, func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.Method+" "+r.URL.RequestURI())
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/local/info":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"node":"master-node","cluster":"wazuh","type":"master"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/master-node/status":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"ready":false,"wazuh-manager-analysisd":{"running":true,"ready":true},"wazuh-manager-remoted":{"running":true,"ready":false,"reason":"admin socket unreachable"},"wazuh-manager-db":{"running":false,"ready":false}}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/master-node/info":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"version":"v5.0.0","type":"manager"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/master-node/logs":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"level":"info","tag":"wazuh-manager-apid","description":"started"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/master-node/configuration":
			return jsonResponse(http.StatusOK, `<wazuh_config></wazuh_config>`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/configuration/validation":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"name":"master-node","status":"OK"}]},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/cluster/master-node/configuration":
			return jsonResponse(http.StatusOK, `{"message":"Configuration updated","error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/cluster/restart":
			return jsonResponse(http.StatusAccepted, `{"data":{"affected_items":["master-node"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"message":"Restarting","error":0}`), nil
		default:
			t.Fatalf("unexpected v5 request: %s %s", r.Method, r.URL.RequestURI())
			return nil, nil
		}
	})

	ctx := context.Background()
	status, err := ctl.GetManagerStatus(ctx)
	if err != nil || status["wazuh-manager-analysisd"] != "running (ready)" ||
		status["wazuh-manager-remoted"] != "running (admin socket unreachable)" ||
		status["wazuh-manager-db"] != "stopped" ||
		status["ready"] != "false" {
		t.Fatalf("GetManagerStatus = %v, %v", status, err)
	}
	if _, err := ctl.GetManagerInfo(ctx); err != nil {
		t.Fatalf("GetManagerInfo: %v", err)
	}
	logs, err := ctl.GetManagerLogs(ctx, ManagerLogsOptions{Level: "info"})
	if err != nil || len(logs.GetAffectedItems()) != 1 {
		t.Fatalf("GetManagerLogs = %v, %v", logs, err)
	}
	rawCfg, err := ctl.GetManagerConfig(ctx, ManagerConfigOptions{Raw: true})
	if err != nil || !strings.Contains(string(rawCfg), "<wazuh_config>") {
		t.Fatalf("GetManagerConfig = %q, %v", rawCfg, err)
	}
	if _, err := ctl.ValidateManagerConfig(ctx); err != nil {
		t.Fatalf("ValidateManagerConfig: %v", err)
	}
	if _, err := ctl.UpdateManagerConfig(ctx, []byte("<wazuh_config/>")); err != nil {
		t.Fatalf("UpdateManagerConfig: %v", err)
	}
	if _, err := ctl.RestartManager(ctx); err != nil {
		t.Fatalf("RestartManager: %v", err)
	}

	// localNodeID should be resolved only once and cached.
	localInfoCalls := 0
	for _, p := range paths {
		if strings.Contains(p, "/cluster/local/info") {
			localInfoCalls++
		}
	}
	if localInfoCalls != 1 {
		t.Fatalf("expected 1 /cluster/local/info call (cached), got %d; paths=%v", localInfoCalls, paths)
	}
}

func TestV5GuardrailsOnRemovedEndpoints(t *testing.T) {
	ctl, _ := newV5MockClient(t, func(r *http.Request) (*http.Response, error) {
		t.Fatalf("removed v4 endpoint should fail before hitting HTTP: %s %s", r.Method, r.URL.Path)
		return nil, nil
	})
	ctx := context.Background()

	cases := []struct {
		name string
		fn   func() error
	}{
		{"ListRules", func() error { _, err := ctl.ListRules(ctx, ListRulesOptions{}); return err }},
		{"ListRuleFiles", func() error { _, err := ctl.ListRuleFiles(ctx, RulesetFilesOptions{}); return err }},
		{"GetRuleFile", func() error { _, err := ctl.GetRuleFile(ctx, "local_rules.xml", "", true); return err }},
		{"PutRuleFile", func() error {
			_, err := ctl.PutRuleFile(ctx, "local_rules.xml", []byte("<group/>"), "", true)
			return err
		}},
		{"DeleteRuleFile", func() error { _, err := ctl.DeleteRuleFile(ctx, "local_rules.xml", ""); return err }},
		{"ListDecoders", func() error { _, err := ctl.ListDecoders(ctx, ListDecodersOptions{}); return err }},
		{"ListCDBLists", func() error { _, err := ctl.ListCDBLists(ctx, RulesetFilesOptions{}); return err }},
		{"RunLogtest", func() error { _, err := ctl.RunLogtest(ctx, LogtestOptions{Event: "test"}); return err }},
		{"EndLogtestSession", func() error { _, err := ctl.EndLogtestSession(ctx, "tok"); return err }},
		{"ListTasks", func() error { _, err := ctl.ListTasks(ctx, ListTasksOptions{}); return err }},
		{"ReconnectAgents", func() error { _, err := ctl.ReconnectAgents(ctx, []string{"001"}); return err }},
		{"GetAgentsUpgradeStatus", func() error { _, err := ctl.GetAgentsUpgradeStatus(ctx, []string{"001"}); return err }},
		{"RestartAgentsByNode", func() error { _, err := ctl.RestartAgentsByNode(ctx, "master-node"); return err }},
		{"GetClusterRulesetSyncStatus", func() error { _, err := ctl.GetClusterRulesetSyncStatus(ctx, nil); return err }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			if err == nil {
				t.Fatalf("%s on Wazuh 5.0.0 returned nil, want unsupported error", tc.name)
			}
			if !strings.Contains(err.Error(), "5.0") {
				t.Fatalf("%s error = %q, want mention of Wazuh 5.0", tc.name, err.Error())
			}
		})
	}
}

func TestV5NewEndpointsAndV4Guardrails(t *testing.T) {
	t.Run("v4 rejects v5-only actions", func(t *testing.T) {
		ctl := newMockClient(t, func(r *http.Request) (*http.Response, error) {
			t.Fatalf("v5-only endpoint should fail before hitting HTTP on v4: %s %s", r.Method, r.URL.Path)
			return nil, nil
		})
		ctl.SetServerVersion("4.14.3")
		ctx := context.Background()

		for name, fn := range map[string]func() error{
			"ListEnrollmentTokens": func() error { _, err := ctl.ListEnrollmentTokens(ctx, QueryOptions{}); return err },
			"CreateEnrollmentToken": func() error {
				_, err := ctl.CreateEnrollmentToken(ctx, CreateEnrollmentTokenOptions{Address: "localhost"})
				return err
			},
			"RevokeEnrollmentToken":   func() error { _, err := ctl.RevokeEnrollmentToken(ctx, "tok1"); return err },
			"RevokeEnrollmentTokens":  func() error { _, err := ctl.RevokeEnrollmentTokens(ctx, "active"); return err },
			"ReloadAgents":            func() error { _, err := ctl.ReloadAgents(ctx, []string{"001"}); return err },
			"ReloadAgentsByGroup":     func() error { _, err := ctl.ReloadAgentsByGroup(ctx, "default"); return err },
			"ScanAgentsVulnerability": func() error { _, err := ctl.ScanAgentsVulnerability(ctx, []string{"001"}); return err },
			"ReloadCluster":           func() error { _, err := ctl.ReloadCluster(ctx, nil); return err },
		} {
			err := fn()
			if err == nil || !strings.Contains(err.Error(), "requires Wazuh >= 5.0.0") {
				t.Errorf("%s on 4.14.3 = %v, want requires Wazuh >= 5.0.0", name, err)
			}
		}
	})

	t.Run("v5 calls new endpoints via wasabi/v5", func(t *testing.T) {
		var seen []string
		ctl, _ := newV5MockClient(t, func(r *http.Request) (*http.Response, error) {
			seen = append(seen, r.Method+" "+r.URL.Path)
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/agents/enrollment-tokens":
				return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":"AAECAwQFBgcICQoLDA0ODw","address":"localhost","uses":1,"max_uses":10,"revoked":false}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/agents/enrollment-tokens":
				return jsonResponse(http.StatusOK, `{"data":{"token":"eyJ2ZXIiOjF9","id":"AAECAwQFBgcICQoLDA0ODw","address":"localhost","expires":"2026-12-31T00:00:00Z"},"error":0}`), nil
			case r.Method == http.MethodDelete && r.URL.Path == "/agents/enrollment-tokens/AAECAwQFBgcICQoLDA0ODw":
				return jsonResponse(http.StatusOK, `{"data":{"affected_items":["AAECAwQFBgcICQoLDA0ODw"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
			case r.Method == http.MethodDelete && r.URL.Path == "/agents/enrollment-tokens":
				return jsonResponse(http.StatusOK, `{"data":{"affected_items":[],"total_affected_items":0,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
			case r.Method == http.MethodPut && r.URL.Path == "/agents/001/reload":
				return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001"]},"error":0}`), nil
			case r.Method == http.MethodPut && r.URL.Path == "/agents/reload":
				return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001","002"],"total_affected_items":2,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
			case r.Method == http.MethodPut && r.URL.Path == "/agents/group/web/reload":
				return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
			case r.Method == http.MethodPut && r.URL.Path == "/agents/scan/vulnerability":
				return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
			case r.Method == http.MethodPut && r.URL.Path == "/cluster/reload":
				return jsonResponse(http.StatusAccepted, `{"data":{"affected_items":["master-node"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
			default:
				t.Fatalf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
				return nil, nil
			}
		})

		ctx := context.Background()
		list, err := ctl.ListEnrollmentTokens(ctx, QueryOptions{Limit: 10})
		if err != nil || len(list.GetAffectedItems()) != 1 {
			t.Fatalf("ListEnrollmentTokens = %v, %v", list, err)
		}
		created, err := ctl.CreateEnrollmentToken(ctx, CreateEnrollmentTokenOptions{Address: "localhost", TTL: "12h", MaxUses: 10})
		if err != nil || created.Data.GetToken() != "eyJ2ZXIiOjF9" {
			t.Fatalf("CreateEnrollmentToken = %v, %v", created, err)
		}
		if _, err := ctl.RevokeEnrollmentToken(ctx, "AAECAwQFBgcICQoLDA0ODw"); err != nil {
			t.Fatalf("RevokeEnrollmentToken: %v", err)
		}
		if _, err := ctl.RevokeEnrollmentTokens(ctx, "active"); err != nil {
			t.Fatalf("RevokeEnrollmentTokens: %v", err)
		}
		if _, err := ctl.ReloadAgents(ctx, []string{"001"}); err != nil {
			t.Fatalf("ReloadAgents single: %v", err)
		}
		if _, err := ctl.ReloadAgents(ctx, []string{"001", "002"}); err != nil {
			t.Fatalf("ReloadAgents multi: %v", err)
		}
		if _, err := ctl.ReloadAgentsByGroup(ctx, "web"); err != nil {
			t.Fatalf("ReloadAgentsByGroup: %v", err)
		}
		if _, err := ctl.ScanAgentsVulnerability(ctx, []string{"001"}); err != nil {
			t.Fatalf("ScanAgentsVulnerability: %v", err)
		}
		if _, err := ctl.ReloadCluster(ctx, []string{"master-node"}); err != nil {
			t.Fatalf("ReloadCluster: %v", err)
		}
		if len(seen) != 9 {
			t.Fatalf("expected 9 API calls, got %d: %v", len(seen), seen)
		}
	})
}
