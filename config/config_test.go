package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/adversitydotdev/wazctl/models/configurations"
)

func isolateEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, k := range []string{
		"WAZCTL_CONFIG",
		"WAZCTL_ENDPOINT", "WAZCTL_PORT", "WAZCTL_PROTOCOL",
		"WAZCTL_USERNAME", "WAZCTL_PASSWORD",
		"WAZCTL_SKIP_TLS_VERIFY", "WAZCTL_HTTP_DEBUG",
		"WAZCTL_INDEXER_ENDPOINT", "WAZCTL_INDEXER_PORT", "WAZCTL_INDEXER_PROTOCOL",
		"WAZCTL_INDEXER_USERNAME", "WAZCTL_INDEXER_PASSWORD",
		"WAZCTL_INDEXER_SKIP_TLS_VERIFY", "WAZCTL_INDEXER_HTTP_DEBUG",
		"WAZCTL_LOCAL_REPO_VERSION",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	return home
}

func TestNew(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, ".wazctl.yaml")
	content := `wazuh:
  endpoint: "10.77.60.11"
  port: "55000"
  protocol: https
  wuiPassword: wazuh-wui
  wuiUsername: wazuh-wui
  skipTlsVerify: false
  httpDebug: false
indexer:
  endpoint: ""
  port: "9200"
  protocol: https
  indexerPassword: ""
  indexerUsername: ""
  skipTlsVerify: false
  httpDebug: false
local:
  repoVersion: "v4.12.0"
`
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}
	t.Chdir(dir)

	want := &configurations.WazuhCtlConfig{
		WazuhInstanceConfigurations: configurations.WazuhInstanceConfigurations{
			Endpoint:      "10.77.60.11",
			Port:          "55000",
			Protocol:      "https",
			WuiPassword:   "wazuh-wui",
			WuiUsername:   "wazuh-wui",
			SkipTlsVerify: false,
			HttpDebug:     false,
		},
		IndexerInstanceConfiguration: configurations.IndexerInstanceConfiguration{
			Port:          "9200",
			Protocol:      "https",
			SkipTlsVerify: false,
			HttpDebug:     false,
		},
		LocalInstanceConfiguration: configurations.LocalInstanceConfiguration{
			RepoVersion: "v4.12.0",
		},
	}

	got, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("New() = %+v, want %+v", got, want)
	}
}

func TestLoadMalformedYAMLReturnsError(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".wazctl.yaml"), []byte("wazuh:\n  endpoint: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	if _, err := New(); err == nil || !strings.Contains(err.Error(), "parsing config file") {
		t.Fatalf("New() error = %v, want parse error", err)
	}
	if _, err := LoadOptional(); err == nil || !strings.Contains(err.Error(), "parsing config file") {
		t.Fatalf("LoadOptional() error = %v, want parse error", err)
	}
}

func TestLoadExplicitPath(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	t.Chdir(dir)

	custom := filepath.Join(t.TempDir(), "custom.yaml")
	if err := os.WriteFile(custom, []byte("wazuh:\n  endpoint: custom.local\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := Load(custom)
	if err != nil {
		t.Fatalf("Load(%q) error = %v", custom, err)
	}
	if got.WazuhInstanceConfigurations.Endpoint != "custom.local" ||
		got.WazuhInstanceConfigurations.Protocol != "https" ||
		got.WazuhInstanceConfigurations.Port != "55000" {
		t.Fatalf("unexpected config: %+v", got)
	}

	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("expected error for missing explicit config path")
	}
}

func TestLoadEnvOnlyAndOverrides(t *testing.T) {
	isolateEnv(t)
	t.Chdir(t.TempDir())

	t.Setenv("WAZCTL_ENDPOINT", "env.example.com")
	t.Setenv("WAZCTL_USERNAME", "envuser")
	t.Setenv("WAZCTL_PASSWORD", "envpass")
	t.Setenv("WAZCTL_SKIP_TLS_VERIFY", "true")

	got, err := New()
	if err != nil {
		t.Fatalf("New() with env vars error = %v", err)
	}
	wc := got.WazuhInstanceConfigurations
	if wc.Endpoint != "env.example.com" || wc.Port != "55000" || wc.Protocol != "https" ||
		wc.WuiUsername != "envuser" || wc.WuiPassword != "envpass" || !wc.SkipTlsVerify {
		t.Fatalf("unexpected env config: %+v", wc)
	}

	t.Setenv("WAZCTL_SKIP_TLS_VERIFY", "notabool")
	if _, err := New(); err == nil {
		t.Fatal("expected error for invalid WAZCTL_SKIP_TLS_VERIFY")
	}
}

func TestLoadOptional(t *testing.T) {
	t.Run("no config returns nil nil", func(t *testing.T) {
		isolateEnv(t)
		t.Chdir(t.TempDir())

		got, err := LoadOptional()
		if err != nil {
			t.Fatalf("LoadOptional() error = %v", err)
		}
		if got != nil {
			t.Errorf("LoadOptional() = %+v, want nil when no config", got)
		}
	})

	t.Run("with config returns parsed config", func(t *testing.T) {
		isolateEnv(t)
		dir := t.TempDir()
		configPath := filepath.Join(dir, ".wazctl.yaml")
		content := `wazuh:
  endpoint: "10.77.60.11"
  port: "55000"
  protocol: https
local:
  repoVersion: "v4.11.0"
`
		if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
			t.Fatalf("write test config: %v", err)
		}
		t.Chdir(dir)

		got, err := LoadOptional()
		if err != nil {
			t.Fatalf("LoadOptional() error = %v", err)
		}
		if got == nil {
			t.Fatal("LoadOptional() = nil, want config")
		}
		if got.WazuhInstanceConfigurations.Endpoint != "10.77.60.11" || got.LocalInstanceConfiguration.RepoVersion != "v4.11.0" {
			t.Errorf("LoadOptional() = %+v", got)
		}
	})
}

func TestExpandHomeDir(t *testing.T) {
	home := isolateEnv(t)

	tests := []struct {
		name string
		path string
		want string
	}{
		{"empty string", "", ""},
		{"single char", "a", "a"},
		{"bare tilde", "~", home},
		{"tilde slash file", "~/.wazctl.yaml", filepath.Join(home, ".wazctl.yaml")},
		{"tilde slash nested", "~/.config/wazctl.yaml", filepath.Join(home, ".config/wazctl.yaml")},
		{"relative path", ".wazctl.yaml", ".wazctl.yaml"},
		{"absolute path", "/etc/wazctl.yaml", "/etc/wazctl.yaml"},
		{"tilde username untouched", "~other/.wazctl.yaml", "~other/.wazctl.yaml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := expandHomeDir(tt.path)
			if err != nil {
				t.Fatalf("expandHomeDir(%q) unexpected error: %v", tt.path, err)
			}
			if got != tt.want {
				t.Errorf("expandHomeDir(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}
