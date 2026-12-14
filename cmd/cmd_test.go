package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/adversitydotdev/wazctl/internal/instance/local/docker"
	"github.com/adversitydotdev/wazctl/models/configurations"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fakeJSONResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func fakeApp(rt roundTripFunc) *App {
	cfg := &configurations.WazuhCtlConfig{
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
	hc := &http.Client{Transport: rt}
	return &App{
		LoadConfig: func(string) (*configurations.WazuhCtlConfig, error) { return cfg, nil },
		NewWazuhClient: func(ctx context.Context, c *configurations.WazuhCtlConfig, opts actions.ClientOptions) (*actions.WazctlClient, error) {
			opts.HTTPClient = hc
			return actions.NewWazctlClient(ctx, c, opts)
		},
		NewIndexerClient: func(c *configurations.WazuhCtlConfig, opts actions.ClientOptions) (*actions.IndexerClient, error) {
			opts.HTTPClient = hc
			return actions.NewIndexerClient(c, opts)
		},
	}
}

func TestCommandPathsNotCorrupted(t *testing.T) {
	root := NewRootCmd(nil)

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"agents"}, "wazctl agents"},
		{[]string{"api", "agents"}, "wazctl api agents"},
		{[]string{"init", "config"}, "wazctl init config"},
		{[]string{"init", "rule"}, "wazctl init rule"},
	} {
		cmd, _, err := root.Find(tc.args)
		if err != nil {
			t.Fatalf("Find(%v) error: %v", tc.args, err)
		}
		if got := cmd.CommandPath(); got != tc.want {
			t.Errorf("Find(%v).CommandPath() = %q, want %q", tc.args, got, tc.want)
		}
	}
}

func TestInitWithoutSubcommandShowsHelp(t *testing.T) {
	root := NewRootCmd(nil)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"init"})

	if err := root.Execute(); err != nil {
		t.Fatalf("wazctl init error: %v", err)
	}
	if !strings.Contains(out.String(), "Available Commands:") {
		t.Fatalf("expected help output from 'wazctl init', got:\n%s", out.String())
	}
}

func TestInitConfigPermissionsAndOverwriteGuard(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	run := func(args ...string) (string, error) {
		root := NewRootCmd(nil)
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), err
	}

	if _, err := run("init", "config"); err != nil {
		t.Fatalf("first init config failed: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, ".wazctl.yaml"))
	if err != nil {
		t.Fatalf("stat .wazctl.yaml: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 0600", info.Mode().Perm())
	}

	if _, err := run("init", "config"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected overwrite guard error, got %v", err)
	}

	if _, err := run("init", "config", "--force"); err != nil {
		t.Fatalf("init config --force failed: %v", err)
	}
}

func TestInitRuleExtensionHandling(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	for _, tc := range []struct {
		arg  string
		want string
	}{
		{"ssh_test", "ssh_test.yaml"},
		{"already.yaml", "already.yaml"},
		{"short.yml", "short.yml"},
	} {
		root := NewRootCmd(nil)
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs([]string{"init", "rule", "-n", tc.arg})
		if err := root.Execute(); err != nil {
			t.Fatalf("init rule -n %s failed: %v", tc.arg, err)
		}
		if _, err := os.Stat(filepath.Join(dir, tc.want)); err != nil {
			t.Errorf("expected file %s to exist: %v", tc.want, err)
		}
	}
}

func TestRequireIDsOrAll(t *testing.T) {
	cases := []struct {
		name    string
		all     bool
		args    []string
		wantErr bool
	}{
		{"ids only", false, []string{"001"}, false},
		{"all only", true, nil, false},
		{"neither", false, nil, true},
		{"both", true, []string{"001"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &cobra.Command{}
			c.Flags().Bool("all", tc.all, "")
			if err := requireIDsOrAll(c, tc.args); (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestAgentsListTableOutput(t *testing.T) {
	app := fakeApp(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"tok"},"error":0}`), nil
		case "/agents":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"id":"001","name":"web-1","ip":"10.0.0.5","status":"active","version":"Wazuh v4.12.0","group":["default","web"]}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		default:
			return fakeJSONResp(http.StatusNotFound, `{}`), nil
		}
	})

	root := NewRootCmd(app)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"agents", "list", "-o", "table", "--skip-version-check"})

	if err := root.Execute(); err != nil {
		t.Fatalf("agents list -o table error: %v", err)
	}
	got := out.String()
	for _, want := range []string{"ID", "NAME", "001", "web-1", "10.0.0.5", "active", "default,web"} {
		if !strings.Contains(got, want) {
			t.Errorf("table output missing %q:\n%s", want, got)
		}
	}
}

func TestUserAddPasswordStdin(t *testing.T) {
	var createdBody string
	app := fakeApp(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		createdBody = string(body)
		return fakeJSONResp(http.StatusCreated, `{"status":"CREATED"}`), nil
	})

	root := NewRootCmd(app)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetIn(strings.NewReader("super-secret\n"))
	root.SetArgs([]string{"user", "add", "-u", "bob", "--password-stdin", "-c", "indexer", "-r", "all_access,read_only"})

	if err := root.Execute(); err != nil {
		t.Fatalf("user add --password-stdin error: %v", err)
	}
	if !strings.Contains(createdBody, `"password":"super-secret"`) || !strings.Contains(createdBody, `"read_only"`) {
		t.Errorf("unexpected payload: %s", createdBody)
	}
}

type stubDocker struct {
	started bool
	waited  bool
	stopped bool
	cleaned bool
}

func (s *stubDocker) Start(_ context.Context, wait bool) error {
	s.started = true
	s.waited = wait
	return nil
}
func (s *stubDocker) Stop(context.Context) error  { s.stopped = true; return nil }
func (s *stubDocker) Clean(context.Context) error { s.cleaned = true; return nil }

func TestDockerSubcommandsAndFalseFlag(t *testing.T) {
	stub := &stubDocker{}
	app := &App{
		NewDockerManager: func(docker.ManagerOptions) (dockerLifecycle, error) { return stub, nil },
	}

	// Passing --start=false must NOT invoke Start.
	root := NewRootCmd(app)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"localenv", "docker", "--start=false"})
	if err := root.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if stub.started {
		t.Fatal("--start=false should not start docker stack")
	}

	// Subcommand 'start --no-wait' invokes Start(ctx, false).
	root = NewRootCmd(app)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"localenv", "docker", "start", "--no-wait"})
	if err := root.Execute(); err != nil {
		t.Fatalf("docker start --no-wait error: %v", err)
	}
	if !stub.started || stub.waited {
		t.Fatalf("expected started=true waited=false, got started=%v waited=%v", stub.started, stub.waited)
	}

	// Subcommand 'clean --yes' invokes Clean.
	root = NewRootCmd(app)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"localenv", "docker", "clean", "--yes"})
	if err := root.Execute(); err != nil {
		t.Fatalf("docker clean --yes error: %v", err)
	}
	if !stub.cleaned {
		t.Fatal("expected docker clean to run")
	}
}

func TestAgentsAddAPIMethod(t *testing.T) {
	newMockApp := func() *App {
		return fakeApp(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/security/user/authenticate":
				return fakeJSONResp(http.StatusOK, `{"data":{"token":"tok"},"error":0}`), nil
			case "/agents":
				return fakeJSONResp(http.StatusOK, `{"data":{"id":"001","key":"MDAxIHRlc3QgYW55IGFiYw=="},"error":0}`), nil
			default:
				return fakeJSONResp(http.StatusNotFound, `{}`), nil
			}
		})
	}

	t.Run("default output is table with manage_agents import command", func(t *testing.T) {
		root := NewRootCmd(newMockApp())
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(io.Discard)
		root.SetArgs([]string{"agents", "add", "--name", "test", "--skip-version-check"})
		if err := root.Execute(); err != nil {
			t.Fatalf("agents add error: %v", err)
		}
		got := out.String()
		for _, want := range []string{"FIELD", "VALUE", "001", "MDAxIHRlc3QgYW55IGFiYw==", "manage_agents -i"} {
			if !strings.Contains(got, want) {
				t.Errorf("default table output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("json output via -o json", func(t *testing.T) {
		root := NewRootCmd(newMockApp())
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(io.Discard)
		root.SetArgs([]string{"agents", "add", "--name", "test", "-o", "json", "--skip-version-check"})
		if err := root.Execute(); err != nil {
			t.Fatalf("agents add -o json error: %v", err)
		}
		if !strings.Contains(out.String(), `"id": "001"`) || !strings.Contains(out.String(), `"key": "MDAxIHRlc3QgYW55IGFiYw=="`) {
			t.Errorf("unexpected json output:\n%s", out.String())
		}
	})

	t.Run("raw prints only base64 key", func(t *testing.T) {
		root := NewRootCmd(newMockApp())
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(io.Discard)
		root.SetArgs([]string{"agents", "add", "--name", "test", "--raw", "--skip-version-check"})
		if err := root.Execute(); err != nil {
			t.Fatalf("agents add --raw error: %v", err)
		}
		if got := strings.TrimSpace(out.String()); got != "MDAxIHRlc3QgYW55IGFiYw==" {
			t.Errorf("raw output = %q, want base64 key", got)
		}
	})
}

func TestAgentsAddDeployMethod(t *testing.T) {
	t.Run("auto-detects manager from config and version from live API", func(t *testing.T) {
		app := fakeApp(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/security/user/authenticate":
				return fakeJSONResp(http.StatusOK, `{"data":{"token":"tok"},"error":0}`), nil
			case "/":
				return fakeJSONResp(http.StatusOK, `{"data":{"api_version":"4.13.1"},"error":0}`), nil
			default:
				return fakeJSONResp(http.StatusNotFound, `{}`), nil
			}
		})

		root := NewRootCmd(app)
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(io.Discard)
		root.SetArgs([]string{"agents", "add", "--method", "deploy", "--os", "macos", "--name", "test1", "-o", "json", "--skip-version-check"})
		if err := root.Execute(); err != nil {
			t.Fatalf("agents add --method deploy error: %v", err)
		}

		var plan actions.AgentDeployPlan
		if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
			t.Fatalf("unmarshal deploy plan: %v\noutput:\n%s", err, out.String())
		}
		if plan.Method != "deploy" || plan.OS != "macos" || plan.Arch != "arm64" {
			t.Errorf("unexpected plan metadata: %+v", plan)
		}
		if plan.Manager != "wazuh.local" || plan.Version != "4.13.1" || plan.Name != "test1" {
			t.Errorf("expected manager=wazuh.local version=4.13.1 name=test1, got %+v", plan)
		}
		if !strings.Contains(plan.Command, "wazuh-agent-4.13.1-1.arm64.pkg") || !strings.Contains(plan.Command, "WAZUH_MANAGER='wazuh.local'") {
			t.Errorf("unexpected deploy command: %s", plan.Command)
		}
	})

	t.Run("offline with explicit manager and version requires no config or API", func(t *testing.T) {
		app := &App{
			LoadConfig: func(string) (*configurations.WazuhCtlConfig, error) {
				return nil, errors.New("no config file")
			},
		}

		root := NewRootCmd(app)
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(io.Discard)
		root.SetArgs([]string{
			"agents", "add",
			"--method", "deploy",
			"--os", "macos",
			"--name", "test1",
			"--manager", "localhost",
			"--version", "4.12.0",
			"--raw",
		})
		if err := root.Execute(); err != nil {
			t.Fatalf("offline deploy error: %v", err)
		}
		want := `curl -so wazuh-agent.pkg https://packages.wazuh.com/4.x/macos/wazuh-agent-4.12.0-1.arm64.pkg && echo "WAZUH_MANAGER='localhost' && WAZUH_AGENT_NAME='test1'" > /tmp/wazuh_envs && sudo installer -pkg ./wazuh-agent.pkg -target /`
		if got := strings.TrimSpace(out.String()); got != want {
			t.Errorf("raw deploy command =\n  %s\nwant:\n  %s", got, want)
		}
	})

	t.Run("falls back to SupportedWazuhVersion when manager API is unreachable", func(t *testing.T) {
		app := fakeApp(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		})

		root := NewRootCmd(app)
		var out, errOut bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errOut)
		root.SetArgs([]string{"agents", "add", "--method", "deploy", "--os", "deb", "-o", "table"})
		if err := root.Execute(); err != nil {
			t.Fatalf("deploy fallback error: %v", err)
		}
		if !strings.Contains(out.String(), actions.SupportedWazuhVersion) {
			t.Errorf("expected fallback version %s in output:\n%s", actions.SupportedWazuhVersion, out.String())
		}
		if !strings.Contains(errOut.String(), "falling back to "+actions.SupportedWazuhVersion) {
			t.Errorf("expected fallback warning on stderr, got:\n%s", errOut.String())
		}
	})

	t.Run("flag validation rejects mismatched flags", func(t *testing.T) {
		badInvocations := [][]string{
			{"agents", "add"}, // api mode missing --name
			{"agents", "add", "--name", "test", "--os", "macos"},                  // deploy flag in api mode
			{"agents", "add", "--method", "deploy"},                               // deploy mode missing --os
			{"agents", "add", "--method", "deploy", "--os", "deb", "--ip", "ANY"}, // api flag in deploy mode
			{"agents", "add", "--method", "unknown", "--name", "test"},            // invalid method
		}
		for _, args := range badInvocations {
			root := NewRootCmd(fakeApp(nil))
			root.SetOut(io.Discard)
			root.SetErr(io.Discard)
			root.SetArgs(args)
			if err := root.Execute(); err == nil {
				t.Errorf("expected error for args %v, got nil", args)
			}
		}
	})
}
