package cmd

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func runWithApp(app *App, stdin string, args ...string) (string, error) {
	root := NewRootCmd(app)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	if stdin != "" {
		root.SetIn(strings.NewReader(stdin))
	}
	root.SetArgs(append(args, "--skip-version-check"))
	err := root.Execute()
	return out.String(), err
}

func TestAPIRequestCommand(t *testing.T) {
	var seenMethod, seenPath, seenQuery string
	app := fakeApp(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/security/user/authenticate" {
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"tok"},"error":0}`), nil
		}
		seenMethod = r.Method
		seenPath = r.URL.Path
		seenQuery = r.URL.RawQuery
		return fakeJSONResp(http.StatusOK, `{"data":{"items":[1,2]}}`), nil
	})

	out, err := runWithApp(app, "", "api", "request", "GET", "/mitre/techniques", "-q", "limit=5")
	if err != nil {
		t.Fatalf("api request failed: %v", err)
	}
	if seenMethod != "GET" || seenPath != "/mitre/techniques" || seenQuery != "limit=5" {
		t.Fatalf("unexpected request: %s %s?%s", seenMethod, seenPath, seenQuery)
	}
	if !strings.Contains(out, `"items"`) {
		t.Fatalf("unexpected output: %s", out)
	}

	if _, err := runWithApp(app, "", "api", "request", "GET", "/mitre", "-q", "badquery"); err == nil {
		t.Fatal("expected error for malformed -q parameter")
	}
}

func TestAgentsSliceACommands(t *testing.T) {
	var seenPaths []string
	app := fakeApp(func(r *http.Request) (*http.Response, error) {
		seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/security/user/authenticate":
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"tok"},"error":0}`), nil
		case "/agents/summary/status":
			return fakeJSONResp(http.StatusOK, `{"data":{"connection":{"total":3,"active":2,"disconnected":1,"never_connected":0,"pending":0},"configuration":{"total":3,"synced":2,"not_synced":1}},"error":0}`), nil
		case "/agents/summary/os":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["linux"]},"error":0}`), nil
		case "/agents/001/key":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"id":"001","key":"MDAxIHdlYiAxMC4wLjAuMSBrZXk="}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case "/agents/group/web/restart":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["001"],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case "/agents/node/master/restart":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["001"],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		default:
			return fakeJSONResp(http.StatusOK, `{"message":"ok","error":0}`), nil
		}
	})

	out, err := runWithApp(app, "", "agents", "summary", "-o", "table")
	if err != nil {
		t.Fatalf("agents summary: %v", err)
	}
	if !strings.Contains(out, "active") || !strings.Contains(out, "config_synced") {
		t.Fatalf("unexpected summary table:\n%s", out)
	}

	keyOut, err := runWithApp(app, "", "agents", "key", "001", "--raw")
	if err != nil {
		t.Fatalf("agents key --raw: %v", err)
	}
	if strings.TrimSpace(keyOut) != "MDAxIHdlYiAxMC4wLjAuMSBrZXk=" {
		t.Fatalf("raw key = %q", keyOut)
	}

	if _, err := runWithApp(app, "", "agents", "restart", "--group", "web"); err != nil {
		t.Fatalf("agents restart --group: %v", err)
	}
	if _, err := runWithApp(app, "", "agents", "restart", "--node", "master"); err != nil {
		t.Fatalf("agents restart --node: %v", err)
	}
	if _, err := runWithApp(app, "", "agents", "restart", "--group", "web", "--node", "master"); err == nil {
		t.Fatal("expected error when both --group and --node are provided")
	}
}

func TestLogtestAndRulesetsSliceBCommands(t *testing.T) {
	var uploadedRule string
	app := fakeApp(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/security/user/authenticate":
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"tok"},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/logtest":
			return fakeJSONResp(http.StatusOK, `{"data":{"output":{"rule":{"id":"5710"}}},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/rules/files/local_rules.xml":
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       io.NopCloser(strings.NewReader("<group name=\"local\"/>")),
			}, nil
		case r.Method == http.MethodPut && r.URL.Path == "/rules/files/local_rules.xml":
			b, _ := io.ReadAll(r.Body)
			uploadedRule = string(b)
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["etc/rules/local_rules.xml"]},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/manager/status":
			return fakeJSONResp(http.StatusOK, `{"data":{"wazuh-analysisd":"running","wazuh-remoted":"running"},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/cluster/nodes":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"name":"master","type":"master","ip":"10.0.0.1","version":"4.12.0"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		default:
			return fakeJSONResp(http.StatusOK, `{"status":"OK"}`), nil
		}
	})

	ltOut, err := runWithApp(app, "Dec 13 host sshd[1]: Failed password\n", "logtest", "run")
	if err != nil {
		t.Fatalf("logtest run via stdin: %v", err)
	}
	if !strings.Contains(ltOut, "5710") {
		t.Fatalf("unexpected logtest output: %s", ltOut)
	}

	rawOut, err := runWithApp(app, "", "rules", "get", "local_rules.xml", "--raw")
	if err != nil || strings.TrimSpace(rawOut) != `<group name="local"/>` {
		t.Fatalf("rules get --raw: out=%q err=%v", rawOut, err)
	}

	if _, err := runWithApp(app, `<group name="custom"/>`, "rules", "put", "local_rules.xml", "-f", "-", "--overwrite"); err != nil {
		t.Fatalf("rules put from stdin: %v", err)
	}
	if uploadedRule != `<group name="custom"/>` {
		t.Fatalf("uploadedRule = %q", uploadedRule)
	}

	mgrOut, err := runWithApp(app, "", "manager", "status", "-o", "table")
	if err != nil || !strings.Contains(mgrOut, "wazuh-analysisd") {
		t.Fatalf("manager status -o table: out=%q err=%v", mgrOut, err)
	}

	clusterOut, err := runWithApp(app, "", "cluster", "nodes", "-o", "table")
	if err != nil || !strings.Contains(clusterOut, "master") {
		t.Fatalf("cluster nodes -o table: out=%q err=%v", clusterOut, err)
	}
}

func TestGroupsUsersAndRBACSliceCCommands(t *testing.T) {
	var uploadedGroupXML string
	app := fakeApp(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/security/user/authenticate":
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"tok"},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/groups":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"name":"web","count":4,"configSum":"aaa","mergedSum":"bbb"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/groups/web/configuration":
			b, _ := io.ReadAll(r.Body)
			uploadedGroupXML = string(b)
			return fakeJSONResp(http.StatusOK, `{"message":"updated","error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/security/users":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"id":1,"username":"wazuh","allow_run_as":true,"roles":[1]}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/security/users/10/roles":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"id":10,"roles":[1,2]}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/security/roles":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"id":1,"name":"administrator"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/security/policies":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"id":101,"name":"readonly"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		default:
			return fakeJSONResp(http.StatusOK, `{"message":"ok","error":0}`), nil
		}
	})

	grpOut, err := runWithApp(app, "", "groups", "list", "-o", "table")
	if err != nil || !strings.Contains(grpOut, "web") || !strings.Contains(grpOut, "4") {
		t.Fatalf("groups list -o table: out=%q err=%v", grpOut, err)
	}

	if _, err := runWithApp(app, "<agent_config></agent_config>", "groups", "config", "put", "web", "-f", "-"); err != nil {
		t.Fatalf("groups config put: %v", err)
	}
	if uploadedGroupXML != "<agent_config></agent_config>" {
		t.Fatalf("uploadedGroupXML = %q", uploadedGroupXML)
	}

	usrOut, err := runWithApp(app, "", "user", "list", "-o", "table")
	if err != nil || !strings.Contains(usrOut, "wazuh") {
		t.Fatalf("user list -o table: out=%q err=%v", usrOut, err)
	}

	if _, err := runWithApp(app, "", "user", "role", "assign", "10", "1", "2"); err != nil {
		t.Fatalf("user role assign: %v", err)
	}

	roleOut, err := runWithApp(app, "", "rbac", "roles", "list", "-o", "table")
	if err != nil || !strings.Contains(roleOut, "administrator") {
		t.Fatalf("rbac roles list -o table: out=%q err=%v", roleOut, err)
	}

	if _, err := runWithApp(app, "", "rbac", "policies", "create",
		"--name", "readonly", "--actions", "agent:read", "--resources", "agent:id:*"); err != nil {
		t.Fatalf("rbac policies create: %v", err)
	}
}
