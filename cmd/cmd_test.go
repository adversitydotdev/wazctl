package cmd

import (
	"bytes"
	"context"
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
