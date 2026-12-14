package actions

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func newMockClient(t *testing.T, handler func(*http.Request) (*http.Response, error)) *WazctlClient {
	t.Helper()
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == "/security/user/authenticate" {
			return jsonResponse(http.StatusOK, `{"data":{"token":"test-jwt"},"error":0}`), nil
		}
		return handler(r)
	})}
	ctl, err := NewWazctlClient(context.Background(), testConfig(), ClientOptions{
		HTTPClient:       hc,
		SkipVersionCheck: true,
	})
	if err != nil {
		t.Fatalf("NewWazctlClient: %v", err)
	}
	return ctl
}

func TestRawRequest(t *testing.T) {
	var gotAuth, gotCT, gotQuery, gotBody string
	ctl := newMockClient(t, func(r *http.Request) (*http.Response, error) {
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		gotQuery = r.URL.RawQuery
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		return jsonResponse(http.StatusOK, `{"ok":true}`), nil
	})

	body, ct, err := ctl.RawRequest(context.Background(), RawRequestOptions{
		Method: "post",
		Path:   "events",
		Query:  url.Values{"pretty": {"true"}},
		Body:   []byte(`{"events":["a"]}`),
	})
	if err != nil {
		t.Fatalf("RawRequest error: %v", err)
	}
	if gotAuth != "Bearer test-jwt" || gotCT != "application/json" || gotQuery != "pretty=true" || gotBody != `{"events":["a"]}` {
		t.Fatalf("unexpected request: auth=%q ct=%q q=%q body=%q", gotAuth, gotCT, gotQuery, gotBody)
	}
	if !strings.Contains(ct, "application/json") || string(body) != `{"ok":true}` {
		t.Fatalf("unexpected response: ct=%q body=%q", ct, body)
	}
}

func TestSliceAAgentsAndTasks(t *testing.T) {
	var seen []string
	ctl := newMockClient(t, func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/agents/summary/status":
			return jsonResponse(http.StatusOK, `{"data":{"connection":{"total":5,"active":4,"disconnected":1,"never_connected":0,"pending":0},"configuration":{"total":5,"synced":4,"not_synced":1}},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/agents/summary/os":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["ubuntu"],"total_affected_items":1},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/agents/outdated":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":"002","name":"old"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/agents/upgrade_result":
			return jsonResponse(http.StatusOK, `{"message":"ok","error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/agents":
			return jsonResponse(http.StatusOK, `{"data":{"id":"009","key":"abc123"},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/agents/009/key":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":"009","key":"abc123"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/agents":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["009"],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/agents/reconnect":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001"],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/agents/group/web/restart":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001"],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/agents/node/master/restart":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001"],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/tasks/status":
			return jsonResponse(http.StatusOK, `{"message":"tasks ok","error":0}`), nil
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			return jsonResponse(http.StatusNotFound, `{}`), nil
		}
	})

	ctx := context.Background()
	sum, err := ctl.GetAgentsSummary(ctx)
	if err != nil || sum.Status == nil || sum.Status.Connection.GetActive() != 4 {
		t.Fatalf("GetAgentsSummary: sum=%+v err=%v", sum, err)
	}
	outdated, err := ctl.ListOutdatedAgents(ctx, QueryOptions{Limit: 10})
	if err != nil || len(outdated.GetAffectedItems()) != 1 {
		t.Fatalf("ListOutdatedAgents: %v %v", outdated, err)
	}
	if _, err := ctl.GetAgentsUpgradeStatus(ctx, []string{"002"}); err != nil {
		t.Fatalf("GetAgentsUpgradeStatus: %v", err)
	}
	if _, err := ctl.AddAgent(ctx, AddAgentOptions{Name: "web-9", IP: "10.0.0.9"}); err != nil {
		t.Fatalf("AddAgent: %v", err)
	}
	if _, err := ctl.GetAgentKey(ctx, "009"); err != nil {
		t.Fatalf("GetAgentKey: %v", err)
	}
	if _, err := ctl.RemoveAgents(ctx, RemoveAgentsOptions{AgentIDs: []string{"009"}, Purge: true}); err != nil {
		t.Fatalf("RemoveAgents: %v", err)
	}
	if _, err := ctl.ReconnectAgents(ctx, []string{"001"}); err != nil {
		t.Fatalf("ReconnectAgents: %v", err)
	}
	if _, err := ctl.RestartAgentsByGroup(ctx, "web"); err != nil {
		t.Fatalf("RestartAgentsByGroup: %v", err)
	}
	if _, err := ctl.RestartAgentsByNode(ctx, "master"); err != nil {
		t.Fatalf("RestartAgentsByNode: %v", err)
	}
	if _, err := ctl.ListTasks(ctx, ListTasksOptions{Status: "Done"}); err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	if len(seen) != 11 {
		t.Fatalf("expected 11 requests, got %d: %v", len(seen), seen)
	}
}

func TestSliceBLogtestRulesetsManagerCluster(t *testing.T) {
	ctl := newMockClient(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/logtest":
			return jsonResponse(http.StatusOK, `{"message":"ok","error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/logtest/sessions/tok1":
			return jsonResponse(http.StatusOK, `{"message":"ended","error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":100001,"level":5,"filename":"local_rules.xml"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/rules/files/local_rules.xml":
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       io.NopCloser(strings.NewReader("<group name=\"local\"></group>")),
			}, nil
		case r.Method == http.MethodPut && r.URL.Path == "/rules/files/local_rules.xml":
			if ct := r.Header.Get("Content-Type"); ct != "application/octet-stream" {
				t.Errorf("PutRuleFile Content-Type = %q", ct)
			}
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["etc/rules/local_rules.xml"]},"error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/rules/files/local_rules.xml":
			return jsonResponse(http.StatusOK, `{"message":"deleted","error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/decoders":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"name":"sshd","filename":"0310-ssh_decoders.xml"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/decoders/files/local_decoder.xml":
			return jsonResponse(http.StatusOK, `{"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/lists":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"filename":"blocklist"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/lists/files/blocklist":
			return jsonResponse(http.StatusOK, `{"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/manager/status":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"wazuh-analysisd":"running"}],"total_affected_items":1},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/manager/configuration/validation":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"name":"manager","status":"OK"}],"total_affected_items":1},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/manager/configuration":
			return jsonResponse(http.StatusOK, `{"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/manager/restart":
			return jsonResponse(http.StatusOK, `{"message":"restarting","error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/status":
			return jsonResponse(http.StatusOK, `{"data":{"enabled":"yes","running":"yes"},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/nodes":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"name":"master","type":"master","ip":"10.0.0.1","version":"4.12.0"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/ruleset/synchronization":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"name":"master","synced":true}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/cluster/restart":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["master"],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			return jsonResponse(http.StatusNotFound, `{}`), nil
		}
	})

	ctx := context.Background()
	if _, err := ctl.RunLogtest(ctx, LogtestOptions{Event: "Dec 13 host sshd: test"}); err != nil {
		t.Fatalf("RunLogtest: %v", err)
	}
	if _, err := ctl.EndLogtestSession(ctx, "tok1"); err != nil {
		t.Fatalf("EndLogtestSession: %v", err)
	}
	if rules, err := ctl.ListRules(ctx, ListRulesOptions{Level: "5"}); err != nil || len(rules.GetAffectedItems()) != 1 {
		t.Fatalf("ListRules: %v %v", rules, err)
	}
	rawXML, err := ctl.GetRuleFile(ctx, "local_rules.xml", "", true)
	if err != nil || !strings.Contains(string(rawXML), "<group") {
		t.Fatalf("GetRuleFile raw: %q %v", rawXML, err)
	}
	if _, err := ctl.PutRuleFile(ctx, "local_rules.xml", []byte("<group/>"), "", true); err != nil {
		t.Fatalf("PutRuleFile: %v", err)
	}
	if _, err := ctl.DeleteRuleFile(ctx, "local_rules.xml", ""); err != nil {
		t.Fatalf("DeleteRuleFile: %v", err)
	}
	if _, err := ctl.ListDecoders(ctx, ListDecodersOptions{}); err != nil {
		t.Fatalf("ListDecoders: %v", err)
	}
	if _, err := ctl.PutDecoderFile(ctx, "local_decoder.xml", []byte("<decoder/>"), "", true); err != nil {
		t.Fatalf("PutDecoderFile: %v", err)
	}
	if _, err := ctl.ListCDBLists(ctx, RulesetFilesOptions{}); err != nil {
		t.Fatalf("ListCDBLists: %v", err)
	}
	if _, err := ctl.PutCDBListFile(ctx, "blocklist", []byte("1.2.3.4:\n"), true); err != nil {
		t.Fatalf("PutCDBListFile: %v", err)
	}
	if _, err := ctl.GetManagerStatus(ctx); err != nil {
		t.Fatalf("GetManagerStatus: %v", err)
	}
	if _, err := ctl.ValidateManagerConfig(ctx); err != nil {
		t.Fatalf("ValidateManagerConfig: %v", err)
	}
	if _, err := ctl.UpdateManagerConfig(ctx, []byte("<ossec_config/>")); err != nil {
		t.Fatalf("UpdateManagerConfig: %v", err)
	}
	if _, err := ctl.RestartManager(ctx); err != nil {
		t.Fatalf("RestartManager: %v", err)
	}
	if _, err := ctl.GetClusterStatus(ctx); err != nil {
		t.Fatalf("GetClusterStatus: %v", err)
	}
	if nodes, err := ctl.ListClusterNodes(ctx, ListClusterNodesOptions{}); err != nil || len(nodes.GetAffectedItems()) != 1 {
		t.Fatalf("ListClusterNodes: %v %v", nodes, err)
	}
	if _, err := ctl.GetClusterRulesetSyncStatus(ctx, nil); err != nil {
		t.Fatalf("GetClusterRulesetSyncStatus: %v", err)
	}
	if _, err := ctl.RestartCluster(ctx, nil); err != nil {
		t.Fatalf("RestartCluster: %v", err)
	}
}

func TestSliceCUsersRBACAndGroups(t *testing.T) {
	ctl := newMockClient(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/security/users":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":1,"username":"wazuh","roles":[1]}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/security/users/10":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":10}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/security/users":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":10}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/security/users/me":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":1,"username":"wazuh","allow_run_as":true,"roles":[{"id":1,"name":"administrator"}]}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/security/users/me/policies":
			return jsonResponse(http.StatusOK, `{"data":{"agent:read":{"agent:id:*":"allow"}},"error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/security/users/10/roles":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":10,"roles":[1]}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/security/users/10/roles":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":10,"roles":[]}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/security/roles":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":1,"name":"administrator"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/security/roles":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":100,"name":"soc"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/security/roles":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":100}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/security/roles/100/policies":
			return jsonResponse(http.StatusOK, `{"message":"assigned","error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/security/policies":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":1,"name":"agent_read","policy":{"actions":["agent:read"],"resources":["agent:id:*"],"effect":"allow"}}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/security/policies":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":101,"name":"p1"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/security/policies":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":101}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/groups":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"name":"web","count":2}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/groups":
			return jsonResponse(http.StatusOK, `{"message":"created","error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/groups":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["web"],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/groups/web/agents":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":"001","name":"web-1"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/agents/001/group/web":
			return jsonResponse(http.StatusOK, `{"message":"assigned","error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/agents/group":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001","002"],"total_affected_items":2,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/agents/001/group/web":
			return jsonResponse(http.StatusOK, `{"message":"removed","error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/agents/group":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001","002"],"total_affected_items":2,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/groups/web/files/agent.conf":
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       io.NopCloser(strings.NewReader("<agent_config/>")),
			}, nil
		case r.Method == http.MethodPut && r.URL.Path == "/groups/web/configuration":
			if ct := r.Header.Get("Content-Type"); ct != "application/xml" {
				t.Errorf("PutGroupConfig Content-Type = %q", ct)
			}
			return jsonResponse(http.StatusOK, `{"message":"updated","error":0}`), nil
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			return jsonResponse(http.StatusNotFound, `{}`), nil
		}
	})

	ctx := context.Background()
	if _, err := ctl.ListWazuhUsers(ctx, ListWazuhUsersOptions{}); err != nil {
		t.Fatalf("ListWazuhUsers: %v", err)
	}
	if _, err := ctl.UpdateWazuhUser(ctx, "10", "NewPass1!"); err != nil {
		t.Fatalf("UpdateWazuhUser: %v", err)
	}
	if _, err := ctl.DeleteWazuhUsers(ctx, []string{"10"}); err != nil {
		t.Fatalf("DeleteWazuhUsers: %v", err)
	}
	if me, err := ctl.GetCurrentUser(ctx, true); err != nil || me.Policies == nil {
		t.Fatalf("GetCurrentUser: %+v %v", me, err)
	}
	if _, err := ctl.AssignUserRoles(ctx, "10", []string{"1"}); err != nil {
		t.Fatalf("AssignUserRoles: %v", err)
	}
	if _, err := ctl.RemoveUserRoles(ctx, "10", []string{"1"}); err != nil {
		t.Fatalf("RemoveUserRoles: %v", err)
	}
	if _, err := ctl.ListRoles(ctx, ListRBACOptions{}); err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if _, err := ctl.CreateRole(ctx, "soc"); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	if _, err := ctl.AssignRolePolicies(ctx, "100", []string{"1"}); err != nil {
		t.Fatalf("AssignRolePolicies: %v", err)
	}
	if _, err := ctl.DeleteRoles(ctx, []string{"100"}); err != nil {
		t.Fatalf("DeleteRoles: %v", err)
	}
	if _, err := ctl.ListPolicies(ctx, ListRBACOptions{}); err != nil {
		t.Fatalf("ListPolicies: %v", err)
	}
	if _, err := ctl.CreatePolicy(ctx, CreatePolicyOptions{
		Name:      "p1",
		Actions:   []string{"agent:read"},
		Resources: []string{"agent:id:*"},
		Effect:    "allow",
	}); err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}
	if _, err := ctl.DeletePolicies(ctx, []string{"101"}); err != nil {
		t.Fatalf("DeletePolicies: %v", err)
	}
	if _, err := ctl.ListGroups(ctx, ListGroupsOptions{}); err != nil {
		t.Fatalf("ListGroups: %v", err)
	}
	if _, err := ctl.CreateGroup(ctx, "web"); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if _, err := ctl.ListGroupAgents(ctx, "web", ListAgentsOptions{}); err != nil {
		t.Fatalf("ListGroupAgents: %v", err)
	}
	if _, err := ctl.AssignAgentsToGroup(ctx, "web", []string{"001"}, false); err != nil {
		t.Fatalf("AssignAgentsToGroup single: %v", err)
	}
	if _, err := ctl.AssignAgentsToGroup(ctx, "web", []string{"001", "002"}, true); err != nil {
		t.Fatalf("AssignAgentsToGroup multi: %v", err)
	}
	if _, err := ctl.RemoveAgentsFromGroup(ctx, "web", []string{"001"}); err != nil {
		t.Fatalf("RemoveAgentsFromGroup single: %v", err)
	}
	if _, err := ctl.RemoveAgentsFromGroup(ctx, "web", []string{"001", "002"}); err != nil {
		t.Fatalf("RemoveAgentsFromGroup multi: %v", err)
	}
	rawCfg, err := ctl.GetGroupConfig(ctx, "web", true)
	if err != nil || string(rawCfg) != "<agent_config/>" {
		t.Fatalf("GetGroupConfig raw: %q %v", rawCfg, err)
	}
	if _, err := ctl.PutGroupConfig(ctx, "web", []byte("<agent_config/>")); err != nil {
		t.Fatalf("PutGroupConfig: %v", err)
	}
	if _, err := ctl.DeleteGroups(ctx, []string{"web"}); err != nil {
		t.Fatalf("DeleteGroups: %v", err)
	}
}
