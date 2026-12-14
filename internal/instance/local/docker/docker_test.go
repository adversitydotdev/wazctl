package docker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type recordedCall struct {
	dir  string
	name string
	args []string
}

type fakeRunner struct {
	missingBinaries map[string]bool
	calls           []recordedCall
	outputFn        func(dir, name string, args ...string) ([]byte, error)
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	if f.missingBinaries[file] {
		return "", errors.New("not found")
	}
	return "/usr/bin/" + file, nil
}

func (f *fakeRunner) Run(_ context.Context, dir string, _, _ io.Writer, name string, args ...string) error {
	f.calls = append(f.calls, recordedCall{dir: dir, name: name, args: args})
	return nil
}

func (f *fakeRunner) CombinedOutput(_ context.Context, dir string, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, recordedCall{dir: dir, name: name, args: args})
	if f.outputFn != nil {
		return f.outputFn(dir, name, args...)
	}
	return nil, nil
}

func TestCleanWhenDirectoryMissing(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "nonexistent")
	var out, errOut bytes.Buffer
	runner := &fakeRunner{}
	m := &WazuhDockerManager{
		WorkDir:       workDir,
		SingleNodeDir: filepath.Join(workDir, "single-node"),
		Out:           &out,
		ErrOut:        &errOut,
		runner:        runner,
	}

	if err := m.Clean(context.Background()); err != nil {
		t.Fatalf("Clean() on missing dir returned error: %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected no docker calls when directory is missing, got %+v", runner.calls)
	}
}

func TestCleanRunsDownVolumesOnceAndRemovesDir(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), ".wazuh-docker")
	singleNode := filepath.Join(workDir, "single-node")
	if err := os.MkdirAll(singleNode, 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	runner := &fakeRunner{}
	m := &WazuhDockerManager{
		WorkDir:       workDir,
		SingleNodeDir: singleNode,
		Out:           &out,
		ErrOut:        &errOut,
		runner:        runner,
	}

	if err := m.Clean(context.Background()); err != nil {
		t.Fatalf("Clean() error: %v", err)
	}
	if len(runner.calls) != 1 || runner.calls[0].name != "docker" || strings.Join(runner.calls[0].args, " ") != "compose down -v" {
		t.Fatalf("unexpected docker calls: %+v", runner.calls)
	}
	if _, err := os.Stat(workDir); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed", workDir)
	}
}

func TestStartWarnsOnMismatchedExistingTagAndPollsComposeLogs(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), ".wazuh-docker")
	certDir := filepath.Join(workDir, "single-node", "config", "wazuh_indexer_ssl_certs")
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "admin.pem"), []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	runner := &fakeRunner{
		outputFn: func(_, name string, args ...string) ([]byte, error) {
			if name == "git" && len(args) > 0 && args[0] == "describe" {
				return []byte("v4.11.0\n"), nil
			}
			if name == "docker" && len(args) >= 2 && args[1] == "logs" {
				return []byte("http server running at https://0.0.0.0:5601\n"), nil
			}
			return []byte("Docker Compose version v2.29.0"), nil
		},
	}

	m := &WazuhDockerManager{
		RepoURL:          "https://example.com/wazuh-docker.git",
		RepoVersion:      "v4.12.0",
		WorkDir:          workDir,
		SingleNodeDir:    filepath.Join(workDir, "single-node"),
		Out:              &out,
		ErrOut:           &errOut,
		DashboardTimeout: time.Second,
		PollInterval:     10 * time.Millisecond,
		runner:           runner,
	}

	if err := m.Start(context.Background(), true); err != nil {
		t.Fatalf("Start() error: %v", err)
	}
	if !strings.Contains(errOut.String(), "warning: existing checkout") {
		t.Errorf("expected version mismatch warning on stderr, got %q", errOut.String())
	}
	if !strings.Contains(out.String(), "Wazuh stack started successfully.") {
		t.Errorf("expected success output, got %q", out.String())
	}
}

func TestStartFailsWithoutDocker(t *testing.T) {
	var out, errOut bytes.Buffer
	m := &WazuhDockerManager{
		Out:    &out,
		ErrOut: &errOut,
		runner: &fakeRunner{missingBinaries: map[string]bool{"docker": true}},
	}
	if err := m.Start(context.Background(), false); err == nil || !strings.Contains(err.Error(), "docker not found") {
		t.Fatalf("expected missing docker error, got %v", err)
	}
}
