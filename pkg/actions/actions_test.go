package actions

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/adversitydotdev/wazctl/models/configurations"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func testConfig() *configurations.WazuhCtlConfig {
	return &configurations.WazuhCtlConfig{
		WazuhInstanceConfigurations: configurations.WazuhInstanceConfigurations{
			Protocol:    "https",
			Endpoint:    "wazuh.local",
			Port:        "55000",
			WuiUsername: "wui",
			WuiPassword: "pw",
		},
		IndexerInstanceConfiguration: configurations.IndexerInstanceConfiguration{
			Protocol:        "https",
			Endpoint:        "indexer.local",
			Port:            "9200",
			IndexerUsername: "admin",
			IndexerPassword: "secret",
		},
	}
}

func TestAuthenticate(t *testing.T) {
	t.Run("success trims token", func(t *testing.T) {
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/security/user/authenticate" {
				t.Errorf("unexpected path: %s", r.URL.Path)
			}
			user, pass, ok := r.BasicAuth()
			if !ok || user != "wui" || pass != "pw" {
				t.Errorf("unexpected basic auth: %q %q %v", user, pass, ok)
			}
			return jsonResponse(http.StatusOK, `{"data":{"token":" abc.def.ghi\n"},"error":0}`), nil
		})}

		token, err := Authenticate(context.Background(), testConfig(), ClientOptions{HTTPClient: hc})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if token != "abc.def.ghi" {
			t.Fatalf("token = %q, want abc.def.ghi", token)
		}
	})

	t.Run("unauthorized", func(t *testing.T) {
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusUnauthorized, `{"title":"Unauthorized"}`), nil
		})}

		_, err := Authenticate(context.Background(), testConfig(), ClientOptions{HTTPClient: hc})
		if err == nil || !strings.Contains(err.Error(), "Unauthorized") {
			t.Fatalf("expected unauthorized error, got %v", err)
		}
	})

	t.Run("empty token", func(t *testing.T) {
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, `{"data":{},"error":0}`), nil
		})}

		if _, err := Authenticate(context.Background(), testConfig(), ClientOptions{HTTPClient: hc}); err == nil {
			t.Fatal("expected error for empty token")
		}
	})
}

func TestHTTPClientTLSAndTimeout(t *testing.T) {
	opts := ClientOptions{Timeout: 12 * time.Second}

	secure := opts.httpClient(false)
	if secure.Timeout != 12*time.Second {
		t.Fatalf("Timeout = %v, want 12s", secure.Timeout)
	}
	if tr := secure.Transport.(*http.Transport); tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=false when skipTLSVerify=false")
	}

	insecure := opts.httpClient(true)
	if tr := insecure.Transport.(*http.Transport); !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=true when skipTLSVerify=true")
	}
}

func TestNewWazctlClientVersionWarningAndActions(t *testing.T) {
	var seenQueries []string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenQueries = append(seenQueries, r.Method+" "+r.URL.RequestURI())
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/security/user/authenticate":
			return jsonResponse(http.StatusOK, `{"data":{"token":"tok123"},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/":
			return jsonResponse(http.StatusOK, `{"data":{"api_version":"4.0.0","title":"Wazuh API"},"error":0}`), nil
		case r.Method == http.MethodGet && r.URL.Path == "/agents":
			if got := r.Header.Get("Authorization"); got != "Bearer tok123" {
				t.Errorf("Authorization = %q, want Bearer tok123", got)
			}
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":"001","name":"web-1","status":"active"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/agents/restart":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":["001"],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"message":"restarted","error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/agents/upgrade":
			return jsonResponse(http.StatusOK, `{"message":"upgrade started","error":0}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/security/users":
			return jsonResponse(http.StatusOK, `{"data":{"affected_items":[{"id":10,"username":"alice"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		default:
			return jsonResponse(http.StatusNotFound, `{"title":"not found"}`), nil
		}
	})}

	var errBuf bytes.Buffer
	ctl, err := NewWazctlClient(context.Background(), testConfig(), ClientOptions{
		HTTPClient: hc,
		ErrOut:     &errBuf,
		Verbose:    true,
	})
	if err != nil {
		t.Fatalf("NewWazctlClient: %v", err)
	}
	if !strings.Contains(errBuf.String(), "warning:") {
		t.Errorf("expected version compatibility warning on stderr, got %q", errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "wazuh server: https://wazuh.local:55000") {
		t.Errorf("expected verbose server log, got %q", errBuf.String())
	}

	agents, err := ctl.ListAgents(context.Background(), ListAgentsOptions{
		QueryOptions: QueryOptions{
			Search: "web",
			Limit:  50,
			Offset: 10,
		},
		Status: []string{"active"},
		Group:  "default",
	})
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(agents.GetAffectedItems()) != 1 || agents.GetAffectedItems()[0].GetId() != "001" {
		t.Fatalf("unexpected agents: %+v", agents)
	}

	foundAgentsQuery := false
	for _, q := range seenQueries {
		if strings.HasPrefix(q, "GET /agents?") {
			foundAgentsQuery = true
			for _, want := range []string{"status=active", "group=default", "search=web", "limit=50", "offset=10"} {
				if !strings.Contains(q, want) {
					t.Errorf("agents query %q missing %q", q, want)
				}
			}
		}
	}
	if !foundAgentsQuery {
		t.Errorf("expected GET /agents query, saw %v", seenQueries)
	}

	if _, err := ctl.RestartAgents(context.Background(), []string{"001"}); err != nil {
		t.Fatalf("RestartAgents: %v", err)
	}
	if _, err := ctl.UpgradeAgents(context.Background(), UpgradeAgentsOptions{AgentIDs: []string{"001"}, Version: "v4.12.0", Force: true}); err != nil {
		t.Fatalf("UpgradeAgents: %v", err)
	}
	if _, err := ctl.CreateWazuhUser(context.Background(), CreateWazuhUserOptions{Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("CreateWazuhUser: %v", err)
	}
}

func TestCreateIndexerUserEscapesUsername(t *testing.T) {
	var seenPath string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenPath = r.URL.EscapedPath()
		return jsonResponse(http.StatusCreated, `{"status":"CREATED","message":"'a/b' created."}`), nil
	})}

	ic, err := NewIndexerClient(testConfig(), ClientOptions{HTTPClient: hc})
	if err != nil {
		t.Fatalf("NewIndexerClient: %v", err)
	}

	raw, err := ic.CreateIndexerUser(context.Background(), CreateIndexerUserOptions{
		Username:     "a/b",
		Password:     "secret",
		BackendRoles: []string{"all_access"},
	})
	if err != nil {
		t.Fatalf("CreateIndexerUser: %v", err)
	}
	if !strings.HasSuffix(seenPath, "/a%2Fb") {
		t.Errorf("escaped path = %q, want suffix /a%%2Fb", seenPath)
	}
	if !strings.Contains(string(raw), "CREATED") {
		t.Errorf("unexpected response: %s", raw)
	}
}

func TestAPIError(t *testing.T) {
	base := errors.New("400 Bad Request")
	err := apiError("restart agents", jsonResponse(http.StatusBadRequest, `{"detail":"bad agent"}`), base)
	if !errors.Is(err, base) {
		t.Fatalf("expected wrapped error")
	}
	if !strings.Contains(err.Error(), `{"detail":"bad agent"}`) {
		t.Fatalf("expected body in error: %v", err)
	}

	nilRespErr := apiError("op", nil, base)
	if !errors.Is(nilRespErr, base) {
		t.Fatalf("expected wrapped base error when httpResp is nil")
	}
}
