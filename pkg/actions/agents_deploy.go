package actions

import (
	"fmt"
	"strings"
)

// AgentEnrollMethod selects how `wazctl agents add` enrolls an agent.
type AgentEnrollMethod string

const (
	// AgentEnrollMethodAPI pre-registers the agent via POST /agents and returns
	// its ID and base64 client.keys registration key for manage_agents -i.
	AgentEnrollMethodAPI AgentEnrollMethod = "api"

	// AgentEnrollMethodDeploy generates an OS-specific install + auto-enrollment
	// command (matching the Wazuh Dashboard "Deploy new agent" flow via wazuh-authd).
	AgentEnrollMethodDeploy AgentEnrollMethod = "deploy"
)

// ParseAgentEnrollMethod validates and normalizes an enrollment method string.
func ParseAgentEnrollMethod(s string) (AgentEnrollMethod, error) {
	switch AgentEnrollMethod(strings.ToLower(strings.TrimSpace(s))) {
	case "", AgentEnrollMethodAPI:
		return AgentEnrollMethodAPI, nil
	case AgentEnrollMethodDeploy:
		return AgentEnrollMethodDeploy, nil
	default:
		return "", fmt.Errorf("invalid enrollment method %q: must be one of api, deploy", s)
	}
}

// AgentDeployOptions configures generation of a one-liner agent install and
// auto-enrollment command.
type AgentDeployOptions struct {
	OS                   string
	Arch                 string
	Version              string
	Manager              string
	Name                 string
	Groups               []string
	RegistrationPassword string
}

// AgentDeployPlan holds the resolved deployment metadata and shell commands for
// installing and auto-enrolling a Wazuh agent on a target endpoint.
type AgentDeployPlan struct {
	Method       string `json:"method"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Version      string `json:"version"`
	Manager      string `json:"manager"`
	Name         string `json:"name,omitempty"`
	Groups       string `json:"groups,omitempty"`
	PackageURL   string `json:"package_url"`
	Command      string `json:"command"`
	StartCommand string `json:"start_command"`
}

// BuildAgentDeployPlan validates opts and builds the Wazuh Dashboard-style
// install and auto-enrollment commands for the target OS and architecture.
func BuildAgentDeployPlan(opts AgentDeployOptions) (*AgentDeployPlan, error) {
	osName, err := normalizeDeployOS(opts.OS)
	if err != nil {
		return nil, err
	}

	arch, err := normalizeDeployArch(osName, opts.Arch)
	if err != nil {
		return nil, err
	}

	version := strings.TrimPrefix(strings.TrimSpace(opts.Version), "v")
	if version == "" {
		version = SupportedWazuhVersion
	}
	parsedVer, ok := parseVersion(version)
	if !ok {
		return nil, fmt.Errorf("invalid Wazuh version %q: expected semantic version like %s", opts.Version, SupportedWazuhVersion)
	}
	majorSeries := fmt.Sprintf("%d.x", parsedVer[0])

	manager := strings.TrimSpace(opts.Manager)
	if manager == "" {
		return nil, fmt.Errorf("manager address is required")
	}
	if err := validateNoControlChars("manager", manager); err != nil {
		return nil, err
	}

	name := strings.TrimSpace(opts.Name)
	if err := validateNoControlChars("name", name); err != nil {
		return nil, err
	}

	var cleanedGroups []string
	for _, g := range opts.Groups {
		for _, part := range strings.Split(g, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if err := validateNoControlChars("group", part); err != nil {
				return nil, err
			}
			cleanedGroups = append(cleanedGroups, part)
		}
	}
	groups := strings.Join(cleanedGroups, ",")

	regPass := opts.RegistrationPassword
	if err := validateNoControlChars("registration password", regPass); err != nil {
		return nil, err
	}

	type envPair struct {
		key string
		val string
	}
	envs := []envPair{
		{key: "WAZUH_MANAGER", val: manager},
	}
	if name != "" {
		envs = append(envs, envPair{key: "WAZUH_AGENT_NAME", val: name})
	}
	if groups != "" {
		envs = append(envs, envPair{key: "WAZUH_AGENT_GROUP", val: groups})
	}
	if regPass != "" {
		envs = append(envs, envPair{key: "WAZUH_REGISTRATION_PASSWORD", val: regPass})
	}

	var pkgURL, installCmd, startCmd string
	switch osName {
	case "deb":
		pkgURL = fmt.Sprintf("https://packages.wazuh.com/%s/apt/pool/main/w/wazuh-agent/wazuh-agent_%s-1_%s.deb", majorSeries, version, arch)
		var envParts []string
		for _, e := range envs {
			envParts = append(envParts, fmt.Sprintf("%s=%s", e.key, posixSingleQuote(e.val)))
		}
		installCmd = fmt.Sprintf("curl -so wazuh-agent.deb %s && sudo %s dpkg -i ./wazuh-agent.deb", pkgURL, strings.Join(envParts, " "))
		startCmd = "sudo systemctl daemon-reload && sudo systemctl enable wazuh-agent && sudo systemctl start wazuh-agent"

	case "rpm":
		pkgFile := fmt.Sprintf("wazuh-agent-%s-1.%s.rpm", version, arch)
		pkgURL = fmt.Sprintf("https://packages.wazuh.com/%s/yum/%s", majorSeries, pkgFile)
		var envParts []string
		for _, e := range envs {
			envParts = append(envParts, fmt.Sprintf("%s=%s", e.key, posixSingleQuote(e.val)))
		}
		installCmd = fmt.Sprintf("curl -o %s %s && sudo %s rpm -ihv %s", pkgFile, pkgURL, strings.Join(envParts, " "), pkgFile)
		startCmd = "sudo systemctl daemon-reload && sudo systemctl enable wazuh-agent && sudo systemctl start wazuh-agent"

	case "macos":
		pkgURL = fmt.Sprintf("https://packages.wazuh.com/%s/macos/wazuh-agent-%s-1.%s.pkg", majorSeries, version, arch)
		var envParts []string
		for _, e := range envs {
			if strings.ContainsRune(e.val, '\'') {
				return nil, fmt.Errorf("macOS deploy env %s cannot contain single quotes", e.key)
			}
			envParts = append(envParts, fmt.Sprintf("%s='%s'", e.key, escapeDoubleQuoted(e.val)))
		}
		installCmd = fmt.Sprintf(`curl -so wazuh-agent.pkg %s && echo "%s" > /tmp/wazuh_envs && sudo installer -pkg ./wazuh-agent.pkg -target /`, pkgURL, strings.Join(envParts, " && "))
		startCmd = "sudo /Library/Ossec/bin/wazuh-control start"

	case "windows":
		pkgURL = fmt.Sprintf("https://packages.wazuh.com/%s/windows/wazuh-agent-%s-1.msi", majorSeries, version)
		var msiProps []string
		for _, e := range envs {
			msiProps = append(msiProps, fmt.Sprintf("%s=%s", e.key, psSingleQuote(e.val)))
		}
		installCmd = fmt.Sprintf(`Invoke-WebRequest -Uri %s -OutFile $env:TEMP\wazuh-agent.msi; msiexec.exe /i $env:TEMP\wazuh-agent.msi /q %s`, pkgURL, strings.Join(msiProps, " "))
		startCmd = "NET START WazuhSvc"
	}

	return &AgentDeployPlan{
		Method:       string(AgentEnrollMethodDeploy),
		OS:           osName,
		Arch:         arch,
		Version:      version,
		Manager:      manager,
		Name:         name,
		Groups:       groups,
		PackageURL:   pkgURL,
		Command:      installCmd,
		StartCommand: startCmd,
	}, nil
}

func normalizeDeployOS(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "deb", "debian", "ubuntu":
		return "deb", nil
	case "rpm", "rhel", "centos", "fedora", "rocky", "almalinux", "amazon":
		return "rpm", nil
	case "macos", "darwin", "osx":
		return "macos", nil
	case "windows", "win":
		return "windows", nil
	case "":
		return "", fmt.Errorf("--os is required when using --method deploy (supported: deb, rpm, macos, windows)")
	default:
		return "", fmt.Errorf("unsupported --os %q: must be one of deb, rpm, macos, windows", raw)
	}
}

func normalizeDeployArch(osName, raw string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(raw))
	switch osName {
	case "deb":
		switch a {
		case "", "amd64", "x86_64", "x64":
			return "amd64", nil
		case "arm64", "aarch64":
			return "arm64", nil
		default:
			return "", fmt.Errorf("unsupported --arch %q for deb: must be amd64 or arm64", raw)
		}
	case "rpm":
		switch a {
		case "", "x86_64", "amd64", "x64":
			return "x86_64", nil
		case "aarch64", "arm64":
			return "aarch64", nil
		default:
			return "", fmt.Errorf("unsupported --arch %q for rpm: must be x86_64 or aarch64", raw)
		}
	case "macos":
		switch a {
		case "", "arm64", "aarch64":
			return "arm64", nil
		case "intel64", "amd64", "x86_64", "x64":
			return "intel64", nil
		default:
			return "", fmt.Errorf("unsupported --arch %q for macos: must be arm64 or intel64", raw)
		}
	case "windows":
		switch a {
		case "", "amd64", "x86_64", "x64", "msi", "386", "x86":
			return "amd64", nil
		default:
			return "", fmt.Errorf("unsupported --arch %q for windows: must be amd64 (Wazuh publishes a single MSI)", raw)
		}
	default:
		return "", fmt.Errorf("unsupported os %q", osName)
	}
}

func validateNoControlChars(field, val string) error {
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains invalid control characters", field)
		}
	}
	return nil
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func escapeDoubleQuoted(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		`$`, `\$`,
		"`", "\\`",
	)
	return r.Replace(s)
}
