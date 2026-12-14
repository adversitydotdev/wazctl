package actions

import (
	"strings"
	"testing"
)

func TestParseAgentEnrollMethod(t *testing.T) {
	cases := []struct {
		in      string
		want    AgentEnrollMethod
		wantErr bool
	}{
		{"", AgentEnrollMethodAPI, false},
		{"api", AgentEnrollMethodAPI, false},
		{" API ", AgentEnrollMethodAPI, false},
		{"deploy", AgentEnrollMethodDeploy, false},
		{"DEPLOY", AgentEnrollMethodDeploy, false},
		{"authd", "", true},
	}
	for _, tc := range cases {
		got, err := ParseAgentEnrollMethod(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseAgentEnrollMethod(%q) err = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseAgentEnrollMethod(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBuildAgentDeployPlan(t *testing.T) {
	t.Run("macos default arm64 matches dashboard one-liner", func(t *testing.T) {
		plan, err := BuildAgentDeployPlan(AgentDeployOptions{
			OS:      "macos",
			Version: "4.12.0",
			Manager: "localhost",
			Name:    "test1",
		})
		if err != nil {
			t.Fatalf("BuildAgentDeployPlan error: %v", err)
		}
		if plan.OS != "macos" || plan.Arch != "arm64" || plan.Version != "4.12.0" {
			t.Fatalf("unexpected metadata: %+v", plan)
		}
		wantCmd := `curl -so wazuh-agent.pkg https://packages.wazuh.com/4.x/macos/wazuh-agent-4.12.0-1.arm64.pkg && echo "WAZUH_MANAGER='localhost' && WAZUH_AGENT_NAME='test1'" > /tmp/wazuh_envs && sudo installer -pkg ./wazuh-agent.pkg -target /`
		if plan.Command != wantCmd {
			t.Errorf("Command =\n  %s\nwant:\n  %s", plan.Command, wantCmd)
		}
		if plan.StartCommand != "sudo /Library/Ossec/bin/wazuh-control start" {
			t.Errorf("StartCommand = %q", plan.StartCommand)
		}
	})

	t.Run("macos intel64 alias", func(t *testing.T) {
		plan, err := BuildAgentDeployPlan(AgentDeployOptions{
			OS:      "darwin",
			Arch:    "x86_64",
			Version: "v4.12.0",
			Manager: "10.0.0.10",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if plan.OS != "macos" || plan.Arch != "intel64" {
			t.Fatalf("got os=%q arch=%q", plan.OS, plan.Arch)
		}
		if !strings.Contains(plan.PackageURL, "/4.x/macos/wazuh-agent-4.12.0-1.intel64.pkg") {
			t.Errorf("unexpected PackageURL: %s", plan.PackageURL)
		}
		if strings.Contains(plan.Command, "WAZUH_AGENT_NAME") {
			t.Errorf("did not expect WAZUH_AGENT_NAME when Name is empty: %s", plan.Command)
		}
	})

	t.Run("deb with groups and registration password", func(t *testing.T) {
		plan, err := BuildAgentDeployPlan(AgentDeployOptions{
			OS:                   "ubuntu",
			Arch:                 "aarch64",
			Version:              "4.12.0",
			Manager:              "wazuh.example.com",
			Name:                 "web-01",
			Groups:               []string{"linux,prod", "web"},
			RegistrationPassword: "p'ass",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if plan.OS != "deb" || plan.Arch != "arm64" || plan.Groups != "linux,prod,web" {
			t.Fatalf("unexpected plan: %+v", plan)
		}
		wantURL := "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.12.0-1_arm64.deb"
		if plan.PackageURL != wantURL {
			t.Errorf("PackageURL = %q, want %q", plan.PackageURL, wantURL)
		}
		for _, want := range []string{
			"WAZUH_MANAGER='wazuh.example.com'",
			"WAZUH_AGENT_NAME='web-01'",
			"WAZUH_AGENT_GROUP='linux,prod,web'",
			`WAZUH_REGISTRATION_PASSWORD='p'\''ass'`,
			"dpkg -i ./wazuh-agent.deb",
		} {
			if !strings.Contains(plan.Command, want) {
				t.Errorf("deb Command missing %q:\n%s", want, plan.Command)
			}
		}
	})

	t.Run("rpm defaults to x86_64", func(t *testing.T) {
		plan, err := BuildAgentDeployPlan(AgentDeployOptions{
			OS:      "rhel",
			Version: "4.12.0",
			Manager: "10.1.2.3",
			Name:    "db-01",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if plan.OS != "rpm" || plan.Arch != "x86_64" {
			t.Fatalf("got os=%q arch=%q", plan.OS, plan.Arch)
		}
		wantURL := "https://packages.wazuh.com/4.x/yum/wazuh-agent-4.12.0-1.x86_64.rpm"
		if plan.PackageURL != wantURL {
			t.Errorf("PackageURL = %q, want %q", plan.PackageURL, wantURL)
		}
		if !strings.Contains(plan.Command, "rpm -ihv wazuh-agent-4.12.0-1.x86_64.rpm") {
			t.Errorf("unexpected rpm command: %s", plan.Command)
		}
	})

	t.Run("windows msi powershell", func(t *testing.T) {
		plan, err := BuildAgentDeployPlan(AgentDeployOptions{
			OS:      "windows",
			Version: "4.12.0",
			Manager: "10.1.2.3",
			Name:    "win-01",
			Groups:  []string{"windows"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantURL := "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.12.0-1.msi"
		if plan.PackageURL != wantURL {
			t.Errorf("PackageURL = %q, want %q", plan.PackageURL, wantURL)
		}
		for _, want := range []string{
			"Invoke-WebRequest -Uri " + wantURL,
			`msiexec.exe /i $env:TEMP\wazuh-agent.msi /q`,
			"WAZUH_MANAGER='10.1.2.3'",
			"WAZUH_AGENT_NAME='win-01'",
			"WAZUH_AGENT_GROUP='windows'",
		} {
			if !strings.Contains(plan.Command, want) {
				t.Errorf("windows Command missing %q:\n%s", want, plan.Command)
			}
		}
		if plan.StartCommand != "NET START WazuhSvc" {
			t.Errorf("StartCommand = %q", plan.StartCommand)
		}
	})

	t.Run("macos escapes double-quoted shell metacharacters", func(t *testing.T) {
		plan, err := BuildAgentDeployPlan(AgentDeployOptions{
			OS:                   "macos",
			Version:              "4.12.0",
			Manager:              "localhost",
			RegistrationPassword: `sec$ret"1`,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(plan.Command, `WAZUH_REGISTRATION_PASSWORD='sec\$ret\"1'`) {
			t.Errorf("expected escaped password in macOS command, got: %s", plan.Command)
		}
	})

	t.Run("validation errors", func(t *testing.T) {
		badCases := []struct {
			name string
			opts AgentDeployOptions
		}{
			{"missing os", AgentDeployOptions{Manager: "localhost", Version: "4.12.0"}},
			{"bad os", AgentDeployOptions{OS: "solaris", Manager: "localhost", Version: "4.12.0"}},
			{"bad arch", AgentDeployOptions{OS: "deb", Arch: "mips", Manager: "localhost", Version: "4.12.0"}},
			{"bad version", AgentDeployOptions{OS: "deb", Manager: "localhost", Version: "latest"}},
			{"missing manager", AgentDeployOptions{OS: "deb", Version: "4.12.0"}},
			{"control char", AgentDeployOptions{OS: "deb", Manager: "localhost\nrm -rf /", Version: "4.12.0"}},
			{"macos single quote", AgentDeployOptions{OS: "macos", Manager: "localhost", RegistrationPassword: "a'b", Version: "4.12.0"}},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := BuildAgentDeployPlan(tc.opts); err == nil {
					t.Errorf("expected error for %s, got nil", tc.name)
				}
			})
		}
	})
}
