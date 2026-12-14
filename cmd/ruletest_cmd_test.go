package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v2 "github.com/adversitydotdev/wazctl/models/schemas/rules/v2"
)

func TestInitRuleCLIWorkflows(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	run := func(app *App, args ...string) (string, error) {
		root := NewRootCmd(app)
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), err
	}

	// 1. Positional argument + nested --dir creation + overwrite guard + --force
	if _, err := run(nil, "init", "rule", "my_ssh_rule", "--dir", "tests/ssh", "--template", "correlation", "--author", "SecOps"); err != nil {
		t.Fatalf("init rule positional + --dir failed: %v", err)
	}
	target := filepath.Join(dir, "tests", "ssh", "my_ssh_rule.yaml")
	suite, err := v2.LoadFile(target)
	if err != nil {
		t.Fatalf("generated file failed v2.LoadFile: %v", err)
	}
	if suite.Name != "my_ssh_rule" || suite.Author != "SecOps" {
		t.Fatalf("unexpected suite metadata: %+v", suite)
	}

	if _, err := run(nil, "init", "rule", "my_ssh_rule", "--dir", "tests/ssh"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected overwrite guard error, got: %v", err)
	}
	if _, err := run(nil, "init", "rule", "my_ssh_rule", "--dir", "tests/ssh", "--force"); err != nil {
		t.Fatalf("init rule --force failed: %v", err)
	}

	// 2. --stdout and --schema
	stdoutYAML, err := run(nil, "init", "rule", "--template", "json", "--stdout")
	if err != nil {
		t.Fatalf("init rule --stdout failed: %v", err)
	}
	if _, err := v2.ParseYAML([]byte(stdoutYAML)); err != nil {
		t.Fatalf("--stdout YAML invalid: %v", err)
	}

	schemaOut, err := run(nil, "init", "rule", "--schema")
	if err != nil {
		t.Fatalf("init rule --schema failed: %v", err)
	}
	if !json.Valid([]byte(schemaOut)) {
		t.Fatalf("--schema output is not valid JSON")
	}

	// 3. Invalid names rejected
	for _, bad := range []string{"   ", ".yaml", "trailing/"} {
		if _, err := run(nil, "init", "rule", "-n", bad); err == nil {
			t.Errorf("expected error for bad name %q, got nil", bad)
		}
	}

	// 4. --from-file parses local XML and creates relative reference
	xmlDir := filepath.Join(dir, "rules")
	_ = os.MkdirAll(xmlDir, 0o750)
	xmlPath := filepath.Join(xmlDir, "100400-web.xml")
	xmlBody := `<group name="local,web,">
  <rule id="100400" level="7">
    <decoded_as>web-accesslog</decoded_as>
    <description>Suspicious web path</description>
  </rule>
</group>
`
	if err := os.WriteFile(xmlPath, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(nil, "init", "rule", "web_test", "--dir", "tests", "--from-file", xmlPath); err != nil {
		t.Fatalf("init rule --from-file failed: %v", err)
	}
	webTestPath := filepath.Join(dir, "tests", "web_test.yaml")
	webSuite, err := v2.LoadFile(webTestPath)
	if err != nil {
		t.Fatalf("loading --from-file scaffold failed: %v", err)
	}
	if err := v2.ValidateFixtures(webSuite, filepath.Dir(webTestPath)); err != nil {
		t.Fatalf("fixtures for --from-file scaffold failed validation: %v", err)
	}
	if len(webSuite.Rules) != 1 || webSuite.Rules[0].File != "../rules/100400-web.xml" {
		t.Fatalf("expected relative path ../rules/100400-web.xml, got %+v", webSuite.Rules)
	}

	// 5. --from-rule fetches rule metadata from Wazuh API
	app := fakeApp(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"tok"},"error":0}`), nil
		case "/rules":
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":[{"id":5710,"level":5,"groups":["syslog","sshd"],"description":"sshd: Attempt to login using a non-existent user"}],"total_affected_items":1,"failed_items":[],"total_failed_items":0},"error":0}`), nil
		default:
			return fakeJSONResp(http.StatusNotFound, `{}`), nil
		}
	})
	if _, err := run(app, "init", "rule", "sshd_5710", "--from-rule", "5710", "--skip-version-check"); err != nil {
		t.Fatalf("init rule --from-rule failed: %v", err)
	}
	rSuite, err := v2.LoadFile(filepath.Join(dir, "sshd_5710.yaml"))
	if err != nil {
		t.Fatalf("loading --from-rule scaffold failed: %v", err)
	}
	if len(rSuite.Rules) != 0 || rSuite.Cases[0].Expect.Rule.ID != "5710" {
		t.Fatalf("unexpected --from-rule suite: %+v", rSuite)
	}
}

func TestValidateAndRunRuleCLI(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	// Scaffold a basic rule test suite
	root := NewRootCmd(nil)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"init", "rule", "ssh_check"})
	if err := root.Execute(); err != nil {
		t.Fatalf("init rule failed: %v", err)
	}

	// Validate offline
	root = NewRootCmd(nil)
	var valOut bytes.Buffer
	root.SetOut(&valOut)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"test", "validate", "ssh_check.yaml", "-o", "table"})
	if err := root.Execute(); err != nil {
		t.Fatalf("test validate failed: %v\n%s", err, valOut.String())
	}
	if !strings.Contains(valOut.String(), "VALID") || !strings.Contains(valOut.String(), "ssh_check") {
		t.Fatalf("unexpected validate table output:\n%s", valOut.String())
	}

	// Run with mocked Wazuh API (deploy -> logtest -> end session -> delete rule)
	var methods []string
	app := fakeApp(func(r *http.Request) (*http.Response, error) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		switch {
		case r.URL.Path == "/security/user/authenticate":
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"jwt"},"error":0}`), nil
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/rules/files/"):
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["etc/rules/ssh_check.xml"]},"error":0}`), nil
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rules/files/"):
			return fakeJSONResp(http.StatusOK, `{"data":{"affected_items":["etc/rules/ssh_check.xml"]},"error":0}`), nil
		case r.Method == http.MethodPut && r.URL.Path == "/logtest":
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "Failed password") {
				return fakeJSONResp(http.StatusOK, `{
					"data": {
						"token": "sess1",
						"alert": true,
						"codemsg": 0,
						"output": {
							"decoder": {"name": "sshd"},
							"rule": {"id": "100100", "level": 5, "groups": ["local", "sshd"], "description": "Custom alert"},
							"data": {"srcip": "203.0.113.10", "srcport": "51234"}
						}
					},
					"error": 0
				}`), nil
			}
			return fakeJSONResp(http.StatusOK, `{
				"data": {
					"token": "sess2",
					"alert": true,
					"codemsg": 0,
					"output": {
						"decoder": {"name": "sshd"},
						"rule": {"id": "5715", "level": 3, "groups": ["syslog", "sshd"]}
					}
				},
				"error": 0
			}`), nil
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/logtest/sessions/"):
			return fakeJSONResp(http.StatusOK, `{"data":{},"error":0}`), nil
		default:
			return fakeJSONResp(http.StatusNotFound, `{}`), nil
		}
	})

	junitPath := filepath.Join(dir, "reports", "junit.xml")
	root = NewRootCmd(app)
	var runOut bytes.Buffer
	root.SetOut(&runOut)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"test", "rule", "ssh_check.yaml", "--deploy", "-o", "table", "--junit", junitPath, "--skip-version-check"})
	if err := root.Execute(); err != nil {
		t.Fatalf("test rule failed: %v\n%s", err, runOut.String())
	}

	gotTable := runOut.String()
	for _, want := range []string{"SUITE", "CASE", "PASSED", "100100", "sshd"} {
		if !strings.Contains(gotTable, want) {
			t.Errorf("test rule table missing %q:\n%s", want, gotTable)
		}
	}

	junitBytes, err := os.ReadFile(junitPath)
	if err != nil {
		t.Fatalf("reading JUnit report: %v", err)
	}
	if !strings.Contains(string(junitBytes), `tests="2" failures="0"`) {
		t.Fatalf("unexpected JUnit XML:\n%s", junitBytes)
	}

	// Verify deploy + cleanup both ran
	joined := strings.Join(methods, "\n")
	if !strings.Contains(joined, "PUT /rules/files/ssh_check.xml") || !strings.Contains(joined, "DELETE /rules/files/ssh_check.xml") {
		t.Fatalf("expected rule deploy and cleanup, got calls:\n%s", joined)
	}
	if !strings.Contains(joined, "DELETE /logtest/sessions/sess1") {
		t.Fatalf("expected logtest session cleanup, got calls:\n%s", joined)
	}
}

func TestRuleCLIExitErrorOnAssertionFailure(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	root := NewRootCmd(nil)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"init", "rule", "fail_check"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}

	app := fakeApp(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			return fakeJSONResp(http.StatusOK, `{"data":{"token":"jwt"},"error":0}`), nil
		case "/logtest":
			return fakeJSONResp(http.StatusOK, `{"data":{"alert":false,"codemsg":0,"output":{}},"error":0}`), nil
		default:
			return fakeJSONResp(http.StatusOK, `{"data":{},"error":0}`), nil
		}
	})

	root = NewRootCmd(app)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"test", "rule", "fail_check.yaml", "--skip-version-check"})
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "rule tests failed") {
		t.Fatalf("expected non-zero failure error, got: %v", err)
	}
	if !strings.Contains(out.String(), "FAILED") {
		t.Fatalf("expected table report on stdout even on failure:\n%s", out.String())
	}

	root = NewRootCmd(app)
	out.Reset()
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"test", "rule", "fail_check.yaml", "-o", "json", "--skip-version-check"})
	err = root.Execute()
	if err == nil || !strings.Contains(err.Error(), "rule tests failed") {
		t.Fatalf("expected non-zero failure error in json mode, got: %v", err)
	}
	if !strings.Contains(out.String(), `"status": "failed"`) {
		t.Fatalf("expected JSON report on stdout even on failure:\n%s", out.String())
	}
}
