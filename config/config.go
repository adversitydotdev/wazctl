package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/adversitydotdev/wazctl/models/configurations"
	"gopkg.in/yaml.v3"
)

var (
	// configLocs lists the default locations searched in order when no explicit
	// config path is provided.
	configLocs = []string{
		".wazctl.yaml",
		"~/.wazctl.yaml",
		"~/.config/wazctl.yaml",
	}
)

// New loads and returns a WazuhCtlConfig from the default locations (or
// WAZCTL_CONFIG / WAZCTL_* environment variables).
func New() (*configurations.WazuhCtlConfig, error) {
	return Load("")
}

// Load loads a WazuhCtlConfig from path (if non-empty), WAZCTL_CONFIG (if
// set), or the first existing default config location, then applies WAZCTL_*
// environment variable overrides. If no config file is found but required
// environment variables (WAZCTL_ENDPOINT or WAZCTL_INDEXER_ENDPOINT) are set,
// an env-only config is returned.
func Load(path string) (*configurations.WazuhCtlConfig, error) {
	return loadConfig(path, false)
}

// LoadOptional loads config from default locations (or WAZCTL_CONFIG) if
// present, applying WAZCTL_* overrides. If no config file is found and no
// WAZCTL_* overrides are set, it returns (nil, nil). If a config file exists
// but cannot be read or parsed, it returns (nil, err).
func LoadOptional() (*configurations.WazuhCtlConfig, error) {
	return LoadOptionalFrom("")
}

// LoadOptionalFrom is like LoadOptional but allows specifying an explicit
// config file path. When path is non-empty, the file must exist and be valid.
func LoadOptionalFrom(path string) (*configurations.WazuhCtlConfig, error) {
	return loadConfig(path, true)
}

func loadConfig(explicitPath string, optional bool) (*configurations.WazuhCtlConfig, error) {
	if explicitPath == "" {
		explicitPath = strings.TrimSpace(os.Getenv("WAZCTL_CONFIG"))
	}

	var (
		cfg   configurations.WazuhCtlConfig
		found bool
	)

	if explicitPath != "" {
		expanded, err := expandHomeDir(explicitPath)
		if err != nil {
			return nil, fmt.Errorf("expanding config path %q: %w", explicitPath, err)
		}
		if err := readYAMLFile(expanded, &cfg); err != nil {
			return nil, err
		}
		found = true
	} else {
		for _, loc := range configLocs {
			expanded, err := expandHomeDir(loc)
			if err != nil {
				return nil, fmt.Errorf("expanding config path %q: %w", loc, err)
			}

			err = readYAMLFile(expanded, &cfg)
			if err == nil {
				found = true
				break
			}
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
	}

	envApplied, err := applyEnvOverrides(&cfg)
	if err != nil {
		return nil, err
	}

	if !found && !envApplied {
		if optional {
			return nil, nil
		}
		return nil, fmt.Errorf("no config file found in %v (run 'wazctl init config', pass --config, or set WAZCTL_* env vars)", configLocs)
	}

	applyDefaults(&cfg)
	return &cfg, nil
}

func readYAMLFile(path string, dst *configurations.WazuhCtlConfig) error {
	content, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("config file %s: %w", path, err)
		}
		return fmt.Errorf("reading config file %s: %w", path, err)
	}

	if err := yaml.Unmarshal(content, dst); err != nil {
		return fmt.Errorf("parsing config file %s: %w", path, err)
	}
	return nil
}

// applyEnvOverrides overlays WAZCTL_* environment variables onto cfg.
// It returns true if at least one override variable was set.
func applyEnvOverrides(cfg *configurations.WazuhCtlConfig) (bool, error) {
	applied := false

	setStr := func(envKey string, dst *string) {
		if v, ok := os.LookupEnv(envKey); ok {
			*dst = v
			applied = true
		}
	}
	setBool := func(envKey string, dst *bool) error {
		v, ok := os.LookupEnv(envKey)
		if !ok || strings.TrimSpace(v) == "" {
			return nil
		}
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid boolean in %s=%q: %w", envKey, v, err)
		}
		*dst = b
		applied = true
		return nil
	}

	setStr("WAZCTL_ENDPOINT", &cfg.WazuhInstanceConfigurations.Endpoint)
	setStr("WAZCTL_PORT", &cfg.WazuhInstanceConfigurations.Port)
	setStr("WAZCTL_PROTOCOL", &cfg.WazuhInstanceConfigurations.Protocol)
	setStr("WAZCTL_USERNAME", &cfg.WazuhInstanceConfigurations.WuiUsername)
	setStr("WAZCTL_PASSWORD", &cfg.WazuhInstanceConfigurations.WuiPassword)
	if err := setBool("WAZCTL_SKIP_TLS_VERIFY", &cfg.WazuhInstanceConfigurations.SkipTlsVerify); err != nil {
		return false, err
	}
	if err := setBool("WAZCTL_HTTP_DEBUG", &cfg.WazuhInstanceConfigurations.HttpDebug); err != nil {
		return false, err
	}

	setStr("WAZCTL_INDEXER_ENDPOINT", &cfg.IndexerInstanceConfiguration.Endpoint)
	setStr("WAZCTL_INDEXER_PORT", &cfg.IndexerInstanceConfiguration.Port)
	setStr("WAZCTL_INDEXER_PROTOCOL", &cfg.IndexerInstanceConfiguration.Protocol)
	setStr("WAZCTL_INDEXER_USERNAME", &cfg.IndexerInstanceConfiguration.IndexerUsername)
	setStr("WAZCTL_INDEXER_PASSWORD", &cfg.IndexerInstanceConfiguration.IndexerPassword)
	if err := setBool("WAZCTL_INDEXER_SKIP_TLS_VERIFY", &cfg.IndexerInstanceConfiguration.SkipTlsVerify); err != nil {
		return false, err
	}
	if err := setBool("WAZCTL_INDEXER_HTTP_DEBUG", &cfg.IndexerInstanceConfiguration.HttpDebug); err != nil {
		return false, err
	}

	setStr("WAZCTL_LOCAL_REPO_VERSION", &cfg.LocalInstanceConfiguration.RepoVersion)

	return applied, nil
}

// applyDefaults fills in sensible protocol/port defaults when an endpoint is
// configured (e.g. via env vars) without specifying protocol or port.
func applyDefaults(cfg *configurations.WazuhCtlConfig) {
	if cfg.WazuhInstanceConfigurations.Endpoint != "" {
		if cfg.WazuhInstanceConfigurations.Protocol == "" {
			cfg.WazuhInstanceConfigurations.Protocol = "https"
		}
		if cfg.WazuhInstanceConfigurations.Port == "" {
			cfg.WazuhInstanceConfigurations.Port = "55000"
		}
	}
	if cfg.IndexerInstanceConfiguration.Endpoint != "" {
		if cfg.IndexerInstanceConfiguration.Protocol == "" {
			cfg.IndexerInstanceConfiguration.Protocol = "https"
		}
		if cfg.IndexerInstanceConfiguration.Port == "" {
			cfg.IndexerInstanceConfiguration.Port = "9200"
		}
	}
}

// expandHomeDir replaces a leading "~" or "~/" with the user's home directory.
func expandHomeDir(path string) (string, error) {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}
	if path == "~" {
		return home, nil
	}
	return filepath.Join(home, path[2:]), nil
}
