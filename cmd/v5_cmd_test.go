package cmd

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func fakeV5App(handler func(*http.Request) (*http.Response, error)) *App {
	return fakeApp(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/security/user/authenticate":
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"v5-jwt"},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/":
			return fakeJSONResp(http.StatusOK, `{"data":{"api_version":"5.0.0","title":"Wazuh API"},"error":0}`), nil
		default:
			return handler(r)
		}
	})
}

func TestV5NewCLICommands(t *testing.T) {
	app := fakeV5App(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/agents/enrollment-tokens":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"id":"AAECAwQFBgcICQoLDA0ODw","address":"wazuh.example.com","uses":2,"max_uses":50,"revoked":false,"description":"web rollout"}],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/agents/enrollment-tokens":
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"minted-secret-token","id":"AAECAwQFBgcICQoLDA0ODw","address":"wazuh.example.com","expires":"2026-12-31T00:00:00Z"},"error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/agents/enrollment-tokens/AAECAwQFBgcICQoLDA0ODw":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["AAECAwQFBgcICQoLDA0ODw"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/agents/enrollment-tokens/-WSGuZCfZiIdv9WIcdmOSA":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["-WSGuZCfZiIdv9WIcdmOSA"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/agents/001/reload":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["001"]},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/agents/scan/vulnerability":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["001"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/cluster/reload":
			return fakeJSONResp(http.StatusAccepted, `{"data":{"affected_items":["master-node"],"total_affected_items":1,"total_failed_items":0,"failed_items":[]},"error":0}`), nil
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
			return nil, nil
		}
	})

	run := func(args ...string) (string, error) {
		root := NewRootCmd(app)
		var out, errOut bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errOut)
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), err
	}

	listOut, err := run("agents", "tokens", "list", "-o", "table")
	if err != nil || !strings.Contains(listOut, "AAECAwQFBgcICQoLDA0ODw") || !strings.Contains(listOut, "web rollout") {
		t.Fatalf("agents tokens list = %q, err=%v", listOut, err)
	}

	rawTok, err := run("agents", "tokens", "create", "--address", "wazuh.example.com", "--raw")
	if err != nil || strings.TrimSpace(rawTok) != "minted-secret-token" {
		t.Fatalf("agents tokens create --raw = %q, err=%v", rawTok, err)
	}

	if _, err := run("agents", "tokens", "revoke", "AAECAwQFBgcICQoLDA0ODw", "--yes"); err != nil {
		t.Fatalf("agents tokens revoke: %v", err)
	}
	if _, err := run("agents", "tokens", "revoke", "--id", "-WSGuZCfZiIdv9WIcdmOSA", "--yes"); err != nil {
		t.Fatalf("agents tokens revoke --id with leading dash: %v", err)
	}
	if _, err := run("agents", "reload", "001"); err != nil {
		t.Fatalf("agents reload: %v", err)
	}
	if _, err := run("agents", "scan", "001"); err != nil {
		t.Fatalf("agents scan: %v", err)
	}
	if _, err := run("cluster", "reload", "--yes"); err != nil {
		t.Fatalf("cluster reload: %v", err)
	}
	if _, err := run("rules", "list"); err == nil || !strings.Contains(err.Error(), "5.0") {
		t.Fatalf("rules list on v5 = %v, want 5.0 unsupported error", err)
	}
}
