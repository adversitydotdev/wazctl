package docker

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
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

func TestGenerateV5CertificatesAndValidateX509(t *testing.T) {
	singleNode := filepath.Join(t.TempDir(), "single-node")
	generated, err := generateV5Certificates(singleNode)
	if err != nil {
		t.Fatalf("generateV5Certificates: %v", err)
	}
	if !generated {
		t.Fatal("expected generated=true on first call")
	}

	// Idempotent second run should not regenerate.
	generated2, err := generateV5Certificates(singleNode)
	if err != nil {
		t.Fatalf("second generateV5Certificates: %v", err)
	}
	if generated2 {
		t.Fatal("expected generated=false when certs already exist")
	}

	readCert := func(rel string) *x509.Certificate {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(singleNode, "config", rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("%s is not a valid PEM certificate", rel)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		return cert
	}

	ca := readCert(filepath.Join("root-ca", "certs", "root-ca.pem"))
	if !ca.IsCA {
		t.Fatal("root-ca.pem should have IsCA=true")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	for _, tc := range []struct {
		rel string
		cn  string
		dns string
	}{
		{filepath.Join("wazuh_indexer", "certs", "wazuh.indexer.pem"), "wazuh.indexer", "wazuh.indexer"},
		{filepath.Join("wazuh_indexer", "certs", "admin.pem"), "admin", ""},
		{filepath.Join("wazuh_manager", "certs", "wazuh.manager-remoted.pem"), "wazuh.manager", "wazuh.manager"},
		{filepath.Join("wazuh_manager", "certs", "wazuh.manager-apid.pem"), "wazuh.manager", "localhost"},
		{filepath.Join("wazuh_dashboard", "certs", "wazuh.dashboard.pem"), "wazuh.dashboard", "wazuh.dashboard"},
	} {
		cert := readCert(tc.rel)
		if cert.Subject.CommonName != tc.cn {
			t.Errorf("%s CN = %q, want %q", tc.rel, cert.Subject.CommonName, tc.cn)
		}
		opts := x509.VerifyOptions{
			Roots:     pool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		if tc.dns != "" {
			opts.DNSName = tc.dns
		}
		if _, err := cert.Verify(opts); err != nil {
			t.Errorf("%s failed CA verification (dns=%q): %v", tc.rel, tc.dns, err)
		}
	}
}

func TestEnsureV5CredentialsPolicyAndIdempotency(t *testing.T) {
	singleNode := filepath.Join(t.TempDir(), "single-node")
	creds1, created, err := ensureV5Credentials(singleNode)
	if err != nil {
		t.Fatalf("ensureV5Credentials: %v", err)
	}
	if !created {
		t.Fatal("expected created=true on first run")
	}
	if creds1.IndexerAdminPassword == "" || creds1.ManagerAPIPassword == "" {
		t.Fatalf("expected non-empty passwords, got %+v", creds1)
	}

	idxEnv, err := parseEnvFile(filepath.Join(singleNode, "config", "credentials", "indexer.env"))
	if err != nil {
		t.Fatal(err)
	}
	mgrEnv, err := parseEnvFile(filepath.Join(singleNode, "config", "credentials", "manager.env"))
	if err != nil {
		t.Fatal(err)
	}
	dashEnv, err := parseEnvFile(filepath.Join(singleNode, "config", "credentials", "dashboard.env"))
	if err != nil {
		t.Fatal(err)
	}

	// Shared passwords must match across component files.
	if idxEnv["WAZUH_INDEXER_MANAGER_PASSWORD"] != mgrEnv["WAZUH_INDEXER_MANAGER_PASSWORD"] {
		t.Fatal("WAZUH_INDEXER_MANAGER_PASSWORD mismatch between indexer.env and manager.env")
	}
	if idxEnv["WAZUH_INDEXER_KIBANASERVER_PASSWORD"] != dashEnv["WAZUH_INDEXER_KIBANASERVER_PASSWORD"] {
		t.Fatal("WAZUH_INDEXER_KIBANASERVER_PASSWORD mismatch between indexer.env and dashboard.env")
	}
	if mgrEnv["WAZUH_MANAGER_WUI_PASSWORD"] != dashEnv["WAZUH_MANAGER_WUI_PASSWORD"] {
		t.Fatal("WAZUH_MANAGER_WUI_PASSWORD mismatch between manager.env and dashboard.env")
	}

	// Every generated password must comply with Wazuh 5.0's password policy.
	for k, pw := range idxEnv {
		if len(pw) < 12 || len(pw) > 64 {
			t.Errorf("%s len = %d, want 12..64", k, len(pw))
		}
		if !strings.ContainsAny(pw, v5PasswordUpper) || !strings.ContainsAny(pw, v5PasswordLower) ||
			!strings.ContainsAny(pw, v5PasswordDigits) || !strings.ContainsAny(pw, v5PasswordSymbols) {
			t.Errorf("%s missing required character class: %q", k, pw)
		}
		for i := 0; i < len(pw); i++ {
			if !strings.ContainsRune(v5PasswordAll, rune(pw[i])) {
				t.Errorf("%s contains disallowed char %q", k, pw[i])
			}
		}
	}

	// Second call must preserve existing credentials.
	creds2, created2, err := ensureV5Credentials(singleNode)
	if err != nil {
		t.Fatalf("second ensureV5Credentials: %v", err)
	}
	if created2 {
		t.Fatal("expected created=false when credentials already exist")
	}
	if creds1 != creds2 {
		t.Fatalf("credentials changed across idempotent run: %+v vs %+v", creds1, creds2)
	}
}

func TestStartV5Flow(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), ".wazuh-docker")
	singleNode := filepath.Join(workDir, "single-node")
	if err := os.MkdirAll(singleNode, 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	runner := &fakeRunner{
		outputFn: func(_, name string, args ...string) ([]byte, error) {
			if name == "git" && len(args) > 0 && args[0] == "describe" {
				return []byte("v5.0.0\n"), nil
			}
			if name == "docker" && len(args) >= 2 && args[1] == "ps" {
				return []byte("healthy\n"), nil
			}
			return []byte("Docker Compose version v2.29.0"), nil
		},
	}

	m := &WazuhDockerManager{
		RepoURL:          "https://example.com/wazuh-docker.git",
		RepoVersion:      "v5.0.0",
		WorkDir:          workDir,
		SingleNodeDir:    singleNode,
		Out:              &out,
		ErrOut:           &errOut,
		DashboardTimeout: time.Second,
		PollInterval:     10 * time.Millisecond,
		runner:           runner,
	}

	if err := m.Start(context.Background(), true); err != nil {
		t.Fatalf("Start(v5) error: %v", err)
	}

	var sawPermFix, sawComposeUp bool
	for _, c := range runner.calls {
		if c.name == "docker" && len(c.args) > 0 && c.args[0] == "run" && strings.Contains(strings.Join(c.args, " "), "wazuh/wazuh-manager:5.0.0") {
			sawPermFix = true
		}
		if c.name == "docker" && strings.Join(c.args, " ") == "compose up -d" {
			sawComposeUp = true
		}
		if strings.Contains(strings.Join(c.args, " "), "generate-indexer-certs.yml") {
			t.Fatalf("v5 Start should not invoke 4.x generate-indexer-certs.yml: %+v", c)
		}
	}
	if !sawPermFix {
		t.Errorf("expected docker run cert permission fix in calls: %+v", runner.calls)
	}
	if !sawComposeUp {
		t.Errorf("expected docker compose up -d in calls: %+v", runner.calls)
	}
	gotOut := out.String()
	for _, want := range []string{
		"Wazuh stack started successfully.",
		"Dashboard Username: admin",
		"API Username: wazuh",
		"Credentials saved under:",
	} {
		if !strings.Contains(gotOut, want) {
			t.Errorf("output missing %q:\n%s", want, gotOut)
		}
	}
}
