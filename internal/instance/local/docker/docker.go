package docker

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	wasabi "github.com/adversitydotdev/wasabi/v5"
	"github.com/adversitydotdev/wazctl/config"
)

// DefaultRepoVersion is used when no config file exists or local.repoVersion is not set.
// It tracks the latest Wazuh version wazctl targets (from wasabi/v5).
const DefaultRepoVersion = "v" + wasabi.WazuhAPIVersion

// ManagerOptions customizes local Wazuh Docker lifecycle management.
type ManagerOptions struct {
	ConfigPath  string
	RepoVersion string
	Out         io.Writer
	ErrOut      io.Writer
}

type commandRunner interface {
	LookPath(file string) (string, error)
	Run(ctx context.Context, dir string, stdout, stderr io.Writer, name string, args ...string) error
	CombinedOutput(ctx context.Context, dir string, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) LookPath(file string) (string, error) { return exec.LookPath(file) }

func (execRunner) Run(ctx context.Context, dir string, stdout, stderr io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

func (execRunner) CombinedOutput(ctx context.Context, dir string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	return cmd.CombinedOutput()
}

// WazuhDockerManager manages the local Wazuh Docker deployment.
type WazuhDockerManager struct {
	RepoURL          string // Git repository URL for Wazuh Docker
	RepoVersion      string // Version tag (e.g., "v4.12.0")
	WorkDir          string // Directory to clone the repository into
	SingleNodeDir    string // Path to the single-node directory
	Out              io.Writer
	ErrOut           io.Writer
	DashboardTimeout time.Duration
	PollInterval     time.Duration

	runner commandRunner
}

// NewWazuhDockerManager initializes a WazuhDockerManager.
// Config is optional: if no .wazctl.yaml exists, defaults are used.
func NewWazuhDockerManager(opts ManagerOptions) (*WazuhDockerManager, error) {
	repoVersion := normalizeRepoVersion(opts.RepoVersion)
	if repoVersion == "" {
		repoVersion = DefaultRepoVersion
		conf, err := config.LoadOptionalFrom(opts.ConfigPath)
		if err != nil {
			return nil, fmt.Errorf("loading config: %w", err)
		}
		if conf != nil && strings.TrimSpace(conf.RepoVersion) != "" {
			repoVersion = normalizeRepoVersion(conf.RepoVersion)
		}
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("could not get user home directory: %w", err)
	}
	workDir := filepath.Join(home, ".wazuh-docker")

	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.ErrOut
	if errOut == nil {
		errOut = os.Stderr
	}

	return &WazuhDockerManager{
		RepoURL:          "https://github.com/wazuh/wazuh-docker.git",
		RepoVersion:      repoVersion,
		WorkDir:          workDir,
		SingleNodeDir:    filepath.Join(workDir, "single-node"),
		Out:              out,
		ErrOut:           errOut,
		DashboardTimeout: 3 * time.Minute,
		PollInterval:     5 * time.Second,
		runner:           execRunner{},
	}, nil
}

func (m *WazuhDockerManager) ensurePrerequisites(ctx context.Context) error {
	if _, err := m.runner.LookPath("git"); err != nil {
		return fmt.Errorf("git not found in PATH; please install Git")
	}
	if _, err := m.runner.LookPath("docker"); err != nil {
		return fmt.Errorf("docker not found in PATH; please install Docker")
	}
	if _, err := m.runner.CombinedOutput(ctx, "", "docker", "compose", "version"); err != nil {
		return fmt.Errorf("docker compose is not available: %w", err)
	}
	return nil
}

// cloneRepository clones the Wazuh Docker repository if it doesn't exist, and
// warns if an existing checkout is on a different tag than m.RepoVersion.
func (m *WazuhDockerManager) cloneRepository(ctx context.Context) error {
	_, err := os.Stat(m.WorkDir)
	if err == nil {
		fmt.Fprintf(m.Out, "Wazuh Docker repository already cloned at %s\n", m.WorkDir)
		if out, tagErr := m.runner.CombinedOutput(ctx, m.WorkDir, "git", "describe", "--tags", "--exact-match"); tagErr == nil {
			current := strings.TrimSpace(string(out))
			if current != "" && current != m.RepoVersion {
				fmt.Fprintf(m.ErrOut, "warning: existing checkout at %s is %s, requested %s (run 'wazctl localenv docker clean' to reset)\n",
					m.WorkDir, current, m.RepoVersion)
			}
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("checking %s: %w", m.WorkDir, err)
	}

	fmt.Fprintf(m.Out, "Cloning Wazuh Docker repository (%s) to %s...\n", m.RepoVersion, m.WorkDir)
	if err := m.runner.Run(ctx, "", m.Out, m.ErrOut, "git", "clone", "-b", m.RepoVersion, "--single-branch", m.RepoURL, m.WorkDir); err != nil {
		return fmt.Errorf("failed to clone Wazuh Docker repository: %w", err)
	}
	return nil
}

// generateCertificates runs the certificate generation step if certs are missing.
func (m *WazuhDockerManager) generateCertificates(ctx context.Context) error {
	adminCert := filepath.Join(m.SingleNodeDir, "config", "wazuh_indexer_ssl_certs", "admin.pem")
	if _, err := os.Stat(adminCert); err == nil {
		fmt.Fprintln(m.Out, "Certificates already generated.")
		return nil
	}

	fmt.Fprintln(m.Out, "Generating SSL certificates for Wazuh...")
	if err := m.runner.Run(ctx, m.SingleNodeDir, m.Out, m.ErrOut,
		"docker", "compose", "-f", "generate-indexer-certs.yml", "run", "--no-TTY", "--rm", "generator",
	); err != nil {
		return fmt.Errorf("failed to generate certificates: %w", err)
	}
	return nil
}

// Start deploys the Wazuh stack using Docker Compose (supporting both 4.x and 5.x).
func (m *WazuhDockerManager) Start(ctx context.Context, waitForDashboard bool) error {
	if err := m.ensurePrerequisites(ctx); err != nil {
		return err
	}
	if err := m.cloneRepository(ctx); err != nil {
		return err
	}

	isV5 := m.isV5Deployment()
	var creds v5Credentials
	if isV5 {
		generated, err := generateV5Certificates(m.SingleNodeDir)
		if err != nil {
			return fmt.Errorf("failed to generate Wazuh 5.x certificates: %w", err)
		}
		if generated {
			fmt.Fprintln(m.Out, "Generated Wazuh 5.x SSL certificates.")
			if err := m.fixV5CertPermissions(ctx); err != nil {
				return err
			}
		} else {
			fmt.Fprintln(m.Out, "Certificates already generated.")
		}

		var createdCreds bool
		creds, createdCreds, err = ensureV5Credentials(m.SingleNodeDir)
		if err != nil {
			return fmt.Errorf("failed to prepare Wazuh 5.x credentials: %w", err)
		}
		if createdCreds {
			fmt.Fprintln(m.Out, "Generated Wazuh 5.x deployment credentials in single-node/config/credentials/.")
		} else {
			fmt.Fprintln(m.Out, "Using existing Wazuh 5.x deployment credentials.")
		}
	} else {
		if err := m.generateCertificates(ctx); err != nil {
			return err
		}
	}

	fmt.Fprintln(m.Out, "Starting Wazuh Docker stack...")
	if err := m.runner.Run(ctx, m.SingleNodeDir, m.Out, m.ErrOut, "docker", "compose", "up", "-d"); err != nil {
		return fmt.Errorf("failed to start Wazuh stack: %w", err)
	}

	if waitForDashboard {
		fmt.Fprintf(m.Out, "Waiting for Wazuh dashboard to be ready (up to %s)...\n", m.DashboardTimeout)
		if err := m.waitForDashboard(ctx); err != nil {
			return fmt.Errorf("wazuh dashboard failed to start: %w", err)
		}
	}

	fmt.Fprintln(m.Out, "Wazuh stack started successfully.")
	fmt.Fprintln(m.Out, "Access the Wazuh dashboard at: https://localhost")
	if isV5 {
		fmt.Fprintln(m.Out, "  Dashboard Username: admin")
		fmt.Fprintf(m.Out, "  Dashboard Password: %s\n", creds.IndexerAdminPassword)
		fmt.Fprintln(m.Out, "Wazuh Server API: https://localhost:55000")
		fmt.Fprintln(m.Out, "  API Username: wazuh")
		fmt.Fprintf(m.Out, "  API Password: %s\n", creds.ManagerAPIPassword)
		fmt.Fprintf(m.Out, "Credentials saved under: %s\n", filepath.Join(m.SingleNodeDir, "config", "credentials"))
	} else {
		fmt.Fprintln(m.Out, "  Username: admin")
		fmt.Fprintln(m.Out, "  Password: SecretPassword")
	}
	return nil
}

// waitForDashboard polls the wazuh.dashboard service logs via docker compose.
func (m *WazuhDockerManager) waitForDashboard(ctx context.Context) error {
	timeout := m.DashboardTimeout
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	poll := m.PollInterval
	if poll <= 0 {
		poll = 5 * time.Second
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	for {
		output, err := m.runner.CombinedOutput(ctx, m.SingleNodeDir, "docker", "compose", "logs", "wazuh.dashboard")
		if err == nil {
			logs := string(output)
			if strings.Contains(logs, "http server running at https://") || strings.Contains(logs, "Server running at https://") {
				return nil
			}
		}
		if healthOut, hErr := m.runner.CombinedOutput(ctx, m.SingleNodeDir, "docker", "compose", "ps", "--format", "{{.Health}}", "wazuh.dashboard"); hErr == nil {
			if strings.EqualFold(strings.TrimSpace(string(healthOut)), "healthy") {
				return nil
			}
		}

		wait := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			wait.Stop()
			return ctx.Err()
		case <-deadline.C:
			wait.Stop()
			return fmt.Errorf("timeout waiting for Wazuh dashboard to be ready")
		case <-wait.C:
		}
	}
}

// Stop stops the Wazuh stack, leaving volumes and ~/.wazuh-docker intact.
func (m *WazuhDockerManager) Stop(ctx context.Context) error {
	if _, err := os.Stat(m.SingleNodeDir); os.IsNotExist(err) {
		fmt.Fprintln(m.Out, "Wazuh Docker directory not found; nothing to stop.")
		return nil
	}

	fmt.Fprintln(m.Out, "Stopping Wazuh Docker stack...")
	if err := m.runner.Run(ctx, m.SingleNodeDir, m.Out, m.ErrOut, "docker", "compose", "down"); err != nil {
		return fmt.Errorf("failed to stop Wazuh stack: %w", err)
	}
	fmt.Fprintln(m.Out, "Wazuh stack stopped successfully.")
	return nil
}

// Clean stops the stack, removes Docker volumes, and deletes the local clone.
func (m *WazuhDockerManager) Clean(ctx context.Context) error {
	if _, err := os.Stat(m.SingleNodeDir); err == nil {
		fmt.Fprintln(m.Out, "Stopping Wazuh Docker stack and removing volumes...")
		if err := m.runner.Run(ctx, m.SingleNodeDir, m.Out, m.ErrOut, "docker", "compose", "down", "-v"); err != nil {
			return fmt.Errorf("failed to remove Wazuh stack and volumes: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking %s: %w", m.SingleNodeDir, err)
	}

	if _, err := os.Stat(m.WorkDir); err == nil {
		if err := os.RemoveAll(m.WorkDir); err != nil {
			return fmt.Errorf("failed to remove Wazuh Docker directory: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking %s: %w", m.WorkDir, err)
	}

	fmt.Fprintln(m.Out, "Cleaned up Wazuh Docker deployment.")
	return nil
}
