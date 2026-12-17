package docker

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	v5CharsetLen     = 32
	v5CharsetUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	v5CharsetLower   = "abcdefghijklmnopqrstuvwxyz"
	v5CharsetDigits  = "0123456789"
	v5CharsetSymbols = ".,_+:@%^=~-"
	v5CharsetAll     = v5CharsetUpper + v5CharsetLower + v5CharsetDigits + v5CharsetSymbols
)

type v5Credentials struct {
	IndexerAdminPassword string
	ManagerAPIPassword   string
}

// normalizeRepoVersion ensures a non-empty Wazuh version tag has a leading "v".
func normalizeRepoVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(v, "v") && len(v) > 0 && v[0] >= '0' && v[0] <= '9' {
		return "v" + v
	}
	return v
}

// isV5Version reports whether a wazuh-docker tag targets Wazuh 5.x or newer.
func isV5Version(repoVersion string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(repoVersion), "v")
	parts := strings.Split(v, ".")
	if len(parts) == 0 {
		return false
	}
	maj, err := strconv.Atoi(parts[0])
	return err == nil && maj >= 5
}

func (m *WazuhDockerManager) isV5Deployment() bool {
	if isV5Version(m.RepoVersion) {
		return true
	}
	// If an existing checkout already lacks 4.x's generate-indexer-certs.yml
	// and has single-node/docker-compose.yml, treat it as a 5.x layout.
	if _, err := os.Stat(filepath.Join(m.SingleNodeDir, "docker-compose.yml")); err == nil {
		if _, err := os.Stat(filepath.Join(m.SingleNodeDir, "generate-indexer-certs.yml")); os.IsNotExist(err) {
			return true
		}
	}
	return false
}

func v5CertPaths(singleNodeDir string) []string {
	cfg := filepath.Join(singleNodeDir, "config")
	return []string{
		filepath.Join(cfg, "root-ca", "certs", "root-ca.pem"),
		filepath.Join(cfg, "wazuh_manager", "certs", "wazuh.manager-remoted.pem"),
		filepath.Join(cfg, "wazuh_manager", "certs", "wazuh.manager-remoted-key.pem"),
		filepath.Join(cfg, "wazuh_manager", "certs", "wazuh.manager-apid.pem"),
		filepath.Join(cfg, "wazuh_manager", "certs", "wazuh.manager-apid-key.pem"),
		filepath.Join(cfg, "wazuh_indexer", "certs", "wazuh.indexer.pem"),
		filepath.Join(cfg, "wazuh_indexer", "certs", "wazuh.indexer-key.pem"),
		filepath.Join(cfg, "wazuh_indexer", "certs", "admin.pem"),
		filepath.Join(cfg, "wazuh_indexer", "certs", "admin-key.pem"),
		filepath.Join(cfg, "wazuh_dashboard", "certs", "wazuh.dashboard.pem"),
		filepath.Join(cfg, "wazuh_dashboard", "certs", "wazuh.dashboard-key.pem"),
	}
}

func allFilesExist(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return true
}

func wazuhSubject(cn string) pkix.Name {
	return pkix.Name{
		Country:            []string{"US"},
		Locality:           []string{"California"},
		Organization:       []string{"Wazuh"},
		OrganizationalUnit: []string{"Wazuh"},
		CommonName:         cn,
	}
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func writePEMFile(path, pemType string, der []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der})
	return os.WriteFile(path, data, mode)
}

// generateV5Certificates creates the full Wazuh 5.x single-node CA and service
// certificate set in pure Go so local setup requires neither sudo nor external
// bash scripts. Returns true if new certificates were generated.
func generateV5Certificates(singleNodeDir string) (bool, error) {
	if allFilesExist(v5CertPaths(singleNodeDir)) {
		return false, nil
	}

	now := time.Now().Add(-5 * time.Minute)
	expiry := now.AddDate(10, 0, 0)

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return false, fmt.Errorf("generating root CA key: %w", err)
	}
	caSerial, err := randomSerial()
	if err != nil {
		return false, fmt.Errorf("generating root CA serial: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               wazuhSubject("wazuh-root-ca"),
		NotBefore:             now,
		NotAfter:              expiry,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return false, fmt.Errorf("creating root CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return false, fmt.Errorf("parsing root CA certificate: %w", err)
	}

	cfg := filepath.Join(singleNodeDir, "config")
	if err := writePEMFile(filepath.Join(cfg, "root-ca", "certs", "root-ca.pem"), "CERTIFICATE", caDER, 0o640); err != nil {
		return false, fmt.Errorf("writing root-ca.pem: %w", err)
	}
	if err := writePEMFile(filepath.Join(cfg, "root-ca", "certs", "root-ca-key.pem"), "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(caKey), 0o600); err != nil {
		return false, fmt.Errorf("writing root-ca-key.pem: %w", err)
	}

	type certSpec struct {
		cn       string
		certPath string
		keyPath  string
		dnsNames []string
		ips      []net.IP
		extUsage []x509.ExtKeyUsage
		mode     os.FileMode
	}

	loopback := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	specs := []certSpec{
		{
			cn:       "wazuh.indexer",
			certPath: filepath.Join(cfg, "wazuh_indexer", "certs", "wazuh.indexer.pem"),
			keyPath:  filepath.Join(cfg, "wazuh_indexer", "certs", "wazuh.indexer-key.pem"),
			dnsNames: []string{"wazuh.indexer", "localhost"},
			ips:      loopback,
			extUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			mode:     0o640,
		},
		{
			cn:       "admin",
			certPath: filepath.Join(cfg, "wazuh_indexer", "certs", "admin.pem"),
			keyPath:  filepath.Join(cfg, "wazuh_indexer", "certs", "admin-key.pem"),
			extUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			mode:     0o600,
		},
		{
			cn:       "wazuh.manager",
			certPath: filepath.Join(cfg, "wazuh_manager", "certs", "wazuh.manager-remoted.pem"),
			keyPath:  filepath.Join(cfg, "wazuh_manager", "certs", "wazuh.manager-remoted-key.pem"),
			dnsNames: []string{"wazuh.manager", "localhost"},
			ips:      loopback,
			extUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			mode:     0o640,
		},
		{
			cn:       "wazuh.manager",
			certPath: filepath.Join(cfg, "wazuh_manager", "certs", "wazuh.manager-apid.pem"),
			keyPath:  filepath.Join(cfg, "wazuh_manager", "certs", "wazuh.manager-apid-key.pem"),
			dnsNames: []string{"wazuh.manager", "localhost"},
			ips:      loopback,
			extUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			mode:     0o640,
		},
		{
			cn:       "wazuh.dashboard",
			certPath: filepath.Join(cfg, "wazuh_dashboard", "certs", "wazuh.dashboard.pem"),
			keyPath:  filepath.Join(cfg, "wazuh_dashboard", "certs", "wazuh.dashboard-key.pem"),
			dnsNames: []string{"wazuh.dashboard", "localhost"},
			ips:      loopback,
			extUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			mode:     0o640,
		},
	}

	for _, s := range specs {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return false, fmt.Errorf("generating key for %s: %w", s.cn, err)
		}
		serial, err := randomSerial()
		if err != nil {
			return false, fmt.Errorf("generating serial for %s: %w", s.cn, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               wazuhSubject(s.cn),
			NotBefore:             now,
			NotAfter:              expiry,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           s.extUsage,
			DNSNames:              s.dnsNames,
			IPAddresses:           s.ips,
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			return false, fmt.Errorf("signing certificate for %s: %w", s.cn, err)
		}
		if err := writePEMFile(s.certPath, "CERTIFICATE", der, s.mode); err != nil {
			return false, fmt.Errorf("writing %s: %w", s.certPath, err)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return false, fmt.Errorf("marshaling key for %s: %w", s.cn, err)
		}
		if err := writePEMFile(s.keyPath, "PRIVATE KEY", pkcs8, s.mode); err != nil {
			return false, fmt.Errorf("writing %s: %w", s.keyPath, err)
		}
	}

	return true, nil
}

// fixV5CertPermissions sets container-side root ownership and strict modes
// required by wazuh-manager and wazuh-indexer prestart checks without requiring
// sudo on the host. Directories remain user-owned so 'localenv docker clean'
// can delete them without elevated privileges.
func (m *WazuhDockerManager) fixV5CertPermissions(ctx context.Context) error {
	imageTag := strings.TrimPrefix(m.RepoVersion, "v")
	if imageTag == "" {
		imageTag = strings.TrimPrefix(DefaultRepoVersion, "v")
	}
	cfgDir := filepath.Join(m.SingleNodeDir, "config")
	script := "chown 0:101 /certs/root-ca/certs/*.pem /certs/wazuh_manager/certs/*.pem /certs/wazuh_indexer/certs/wazuh.indexer*.pem /certs/wazuh_dashboard/certs/*.pem && " +
		"chmod 640 /certs/root-ca/certs/*.pem /certs/wazuh_manager/certs/*.pem /certs/wazuh_indexer/certs/wazuh.indexer*.pem /certs/wazuh_dashboard/certs/*.pem && " +
		"chown 0:0 /certs/wazuh_indexer/certs/admin.pem /certs/wazuh_indexer/certs/admin-key.pem && " +
		"chmod 600 /certs/wazuh_indexer/certs/admin.pem /certs/wazuh_indexer/certs/admin-key.pem"

	fmt.Fprintln(m.Out, "Setting Wazuh 5.x certificate ownership and permissions...")
	if err := m.runner.Run(ctx, m.SingleNodeDir, m.Out, m.ErrOut,
		"docker", "run", "--rm",
		"-v", cfgDir+":/certs",
		"--entrypoint", "/bin/sh",
		"wazuh/wazuh-manager:"+imageTag,
		"-c", script,
	); err != nil {
		return fmt.Errorf("setting certificate permissions: %w", err)
	}
	return nil
}

// generateV5Password generates a 32-character password satisfying Wazuh 5.0's
// password-policy.sh (A-Z, a-z, 0-9, and .,_+:@%^=~- with at least one of each).
func generateV5Password() (string, error) {
	pick := func(alphabet string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return 0, err
		}
		return alphabet[n.Int64()], nil
	}

	buf := make([]byte, v5CharsetLen)
	required := []string{v5CharsetUpper, v5CharsetLower, v5CharsetDigits, v5CharsetSymbols}
	for i, alpha := range required {
		ch, err := pick(alpha)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	for i := len(required); i < len(buf); i++ {
		ch, err := pick(v5CharsetAll)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}

	// Fisher-Yates shuffle with crypto/rand.
	for i := len(buf) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := int(jBig.Int64())
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf), nil
}

func parseEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out, sc.Err()
}

// ensureV5Credentials creates config/credentials/{indexer,manager,dashboard}.env
// if they do not already exist, or reads back the existing passwords without
// modifying them.
func ensureV5Credentials(singleNodeDir string) (v5Credentials, bool, error) {
	credDir := filepath.Join(singleNodeDir, "config", "credentials")
	indexerFile := filepath.Join(credDir, "indexer.env")
	managerFile := filepath.Join(credDir, "manager.env")
	dashboardFile := filepath.Join(credDir, "dashboard.env")

	if allFilesExist([]string{indexerFile, managerFile, dashboardFile}) {
		idxEnv, err := parseEnvFile(indexerFile)
		if err != nil {
			return v5Credentials{}, false, fmt.Errorf("reading %s: %w", indexerFile, err)
		}
		mgrEnv, err := parseEnvFile(managerFile)
		if err != nil {
			return v5Credentials{}, false, fmt.Errorf("reading %s: %w", managerFile, err)
		}
		return v5Credentials{
			IndexerAdminPassword: idxEnv["WAZUH_INDEXER_ADMIN_PASSWORD"],
			ManagerAPIPassword:   mgrEnv["WAZUH_MANAGER_API_PASSWORD"],
		}, false, nil
	}

	if err := os.MkdirAll(credDir, 0o700); err != nil {
		return v5Credentials{}, false, fmt.Errorf("creating credentials directory: %w", err)
	}

	keys := []string{
		"WAZUH_INDEXER_ADMIN_PASSWORD",
		"WAZUH_INDEXER_KIBANASERVER_PASSWORD",
		"WAZUH_INDEXER_MANAGER_PASSWORD",
		"WAZUH_MANAGER_API_PASSWORD",
		"WAZUH_MANAGER_WUI_PASSWORD",
	}
	vals := make(map[string]string, len(keys))
	for _, k := range keys {
		pw, err := generateV5Password()
		if err != nil {
			return v5Credentials{}, false, fmt.Errorf("generating %s: %w", k, err)
		}
		vals[k] = pw
	}

	writeEnv := func(path string, envKeys []string) error {
		var b strings.Builder
		for _, k := range envKeys {
			fmt.Fprintf(&b, "%s=%s\n", k, vals[k])
		}
		return os.WriteFile(path, []byte(b.String()), 0o600)
	}

	if err := writeEnv(indexerFile, []string{
		"WAZUH_INDEXER_ADMIN_PASSWORD",
		"WAZUH_INDEXER_KIBANASERVER_PASSWORD",
		"WAZUH_INDEXER_MANAGER_PASSWORD",
	}); err != nil {
		return v5Credentials{}, false, fmt.Errorf("writing indexer.env: %w", err)
	}
	if err := writeEnv(managerFile, []string{
		"WAZUH_INDEXER_MANAGER_PASSWORD",
		"WAZUH_MANAGER_API_PASSWORD",
		"WAZUH_MANAGER_WUI_PASSWORD",
	}); err != nil {
		return v5Credentials{}, false, fmt.Errorf("writing manager.env: %w", err)
	}
	if err := writeEnv(dashboardFile, []string{
		"WAZUH_INDEXER_KIBANASERVER_PASSWORD",
		"WAZUH_MANAGER_WUI_PASSWORD",
	}); err != nil {
		return v5Credentials{}, false, fmt.Errorf("writing dashboard.env: %w", err)
	}

	return v5Credentials{
		IndexerAdminPassword: vals["WAZUH_INDEXER_ADMIN_PASSWORD"],
		ManagerAPIPassword:   vals["WAZUH_MANAGER_API_PASSWORD"],
	}, true, nil
}
