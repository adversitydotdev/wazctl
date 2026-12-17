package actions

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	apiv4 "github.com/adversitydotdev/wasabi/v4"
	apiv5 "github.com/adversitydotdev/wasabi/v5"
	"github.com/adversitydotdev/wazctl/config"
	"github.com/adversitydotdev/wazctl/models/configurations"
)

// DefaultTimeout is applied to Wazuh API HTTP requests when no timeout is set.
const DefaultTimeout = 30 * time.Second

// ClientOptions controls HTTP transport, timeout, and diagnostic behavior when
// constructing a WazctlClient or IndexerClient.
type ClientOptions struct {
	Timeout          time.Duration
	SkipVersionCheck bool
	Verbose          bool
	ErrOut           io.Writer
	HTTPClient       *http.Client
}

func (o ClientOptions) effectiveTimeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return DefaultTimeout
}

func (o ClientOptions) errOut() io.Writer {
	if o.ErrOut != nil {
		return o.ErrOut
	}
	return os.Stderr
}

func (o ClientOptions) httpClient(skipTLSVerify bool) *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	return &http.Client{
		Timeout: o.effectiveTimeout(),
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: skipTLSVerify,
			},
		},
	}
}

// WazctlClient wraps authenticated wasabi v4 and v5 API clients and dispatches
// requests according to the detected Wazuh server major version.
type WazctlClient struct {
	Client        *apiv4.APIClient
	ClientV5      *apiv5.APIClient
	token         string
	serverURL     string
	httpClient    *http.Client
	serverVersion string
	majorVersion  int
	localNode     string
}

// AuthContext returns a context derived from ctx carrying the Wazuh API JWT
// for wasabi/v4 calls.
func (ctl *WazctlClient) AuthContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, apiv4.ContextAccessToken, ctl.token)
}

// AuthContextV5 returns a context derived from ctx carrying the Wazuh API JWT
// for wasabi/v5 calls.
func (ctl *WazctlClient) AuthContextV5(ctx context.Context) context.Context {
	return context.WithValue(ctx, apiv5.ContextAccessToken, ctl.token)
}

// Token returns the JWT obtained during authentication.
func (ctl *WazctlClient) Token() string {
	return ctl.token
}

// ServerVersion returns the detected Wazuh server api_version (empty if not detected).
func (ctl *WazctlClient) ServerVersion() string {
	return ctl.serverVersion
}

// MajorVersion returns the detected Wazuh server major version (defaults to 4 when unknown).
func (ctl *WazctlClient) MajorVersion() int {
	if ctl.majorVersion > 0 {
		return ctl.majorVersion
	}
	return 4
}

// IsV5 reports whether the connected server is Wazuh 5.x or newer.
func (ctl *WazctlClient) IsV5() bool {
	return ctl.MajorVersion() >= 5 && ctl.ClientV5 != nil
}

// SetServerVersion records a known Wazuh server version on the client and updates
// its major-version routing accordingly.
func (ctl *WazctlClient) SetServerVersion(v string) {
	v = strings.TrimSpace(v)
	ctl.serverVersion = v
	if maj := ServerMajorVersion(v); maj > 0 {
		ctl.majorVersion = maj
	}
}

func (ctl *WazctlClient) serverVersionLabel() string {
	if ctl.serverVersion != "" {
		return ctl.serverVersion
	}
	return fmt.Sprintf("%d.x", ctl.MajorVersion())
}

func (ctl *WazctlClient) requireV4(feature, hint string) error {
	if ctl.IsV5() {
		if hint != "" {
			return fmt.Errorf("%s is not supported on Wazuh %s (removed in Wazuh 5.0): %s",
				feature, ctl.serverVersionLabel(), hint)
		}
		return fmt.Errorf("%s is not supported on Wazuh %s (removed in Wazuh 5.0)",
			feature, ctl.serverVersionLabel())
	}
	return nil
}

func (ctl *WazctlClient) requireV5(feature string) error {
	if !ctl.IsV5() {
		return fmt.Errorf("%s requires Wazuh >= 5.0.0 (connected to %s)",
			feature, ctl.serverVersionLabel())
	}
	return nil
}

// convertViaJSON marshals a wasabi/v5 response payload to JSON and unmarshals it
// into the matching shared/v4 struct type so CLI callers receive identical shapes.
func convertViaJSON[Dst any](src any) (*Dst, error) {
	raw, err := json.Marshal(src)
	if err != nil {
		return nil, fmt.Errorf("marshaling response: %w", err)
	}
	var dst Dst
	if err := json.Unmarshal(raw, &dst); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return &dst, nil
}

// localNodeID resolves and caches the local cluster node name for Wazuh 5.x
// manager-to-cluster command mapping.
func (ctl *WazctlClient) localNodeID(ctx context.Context) (string, error) {
	if ctl.localNode != "" {
		return ctl.localNode, nil
	}

	// Prefer /cluster/local/info so we target the node handling our API request.
	if body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method: http.MethodGet,
		Path:   "/cluster/local/info",
	}); err == nil {
		var listEnv struct {
			Data struct {
				Node          string `json:"node"`
				AffectedItems []struct {
					Node string `json:"node"`
				} `json:"affected_items"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &listEnv) == nil {
			if len(listEnv.Data.AffectedItems) > 0 && listEnv.Data.AffectedItems[0].Node != "" {
				ctl.localNode = listEnv.Data.AffectedItems[0].Node
				return ctl.localNode, nil
			}
			if listEnv.Data.Node != "" {
				ctl.localNode = listEnv.Data.Node
				return ctl.localNode, nil
			}
		}
	}

	// Fallback to /cluster/nodes (preferring the master node).
	nodesResp, httpResp, err := ctl.ClientV5.ClusterAPI.
		ApiControllersClusterControllerGetClusterNodes(ctl.AuthContextV5(ctx)).
		Execute()
	if err != nil {
		return "", apiError("resolve local cluster node", httpResp, err)
	}
	if nodesResp != nil && nodesResp.Data != nil {
		items := nodesResp.Data.GetAffectedItems()
		for _, n := range items {
			if n.GetType() == "master" && n.GetName() != "" {
				ctl.localNode = n.GetName()
				return ctl.localNode, nil
			}
		}
		if len(items) > 0 && items[0].GetName() != "" {
			ctl.localNode = items[0].GetName()
			return ctl.localNode, nil
		}
	}
	return "", fmt.Errorf("resolve local cluster node: no cluster nodes returned")
}

func wazuhServerURL(cfg *configurations.WazuhCtlConfig) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("wazuh config is nil")
	}
	wc := cfg.WazuhInstanceConfigurations
	if strings.TrimSpace(wc.Endpoint) == "" {
		return "", fmt.Errorf("wazuh endpoint is empty")
	}
	if wc.Protocol != "http" && wc.Protocol != "https" {
		return "", fmt.Errorf("invalid wazuh protocol %q: must be http or https", wc.Protocol)
	}
	if strings.TrimSpace(wc.Port) == "" {
		return "", fmt.Errorf("wazuh port is empty")
	}
	return fmt.Sprintf("%s://%s:%s", wc.Protocol, wc.Endpoint, wc.Port), nil
}

// BuildWazuhAPIConfig validates cfg and returns an initialized wasabi/v4
// Configuration without re-reading config from disk.
func BuildWazuhAPIConfig(cfg *configurations.WazuhCtlConfig, opts ClientOptions) (*apiv4.Configuration, error) {
	serverURL, err := wazuhServerURL(cfg)
	if err != nil {
		return nil, err
	}

	wc := cfg.WazuhInstanceConfigurations
	apiCfg := apiv4.NewConfiguration()
	apiCfg.Servers = apiv4.ServerConfigurations{
		{
			URL:         serverURL,
			Description: "Wazuh API Server",
		},
	}
	apiCfg.UserAgent = "wazctl"
	apiCfg.Debug = wc.HttpDebug
	apiCfg.HTTPClient = opts.httpClient(wc.SkipTlsVerify)

	if opts.Verbose {
		fmt.Fprintf(opts.errOut(), "wazuh server: %s\n", serverURL)
	}

	return apiCfg, nil
}

func buildWazuhAPIConfigV5(v4Cfg *apiv4.Configuration) *apiv5.Configuration {
	v5Cfg := apiv5.NewConfiguration()
	v5Cfg.Servers = apiv5.ServerConfigurations{
		{
			URL:         v4Cfg.Servers[0].URL,
			Description: "Wazuh API Server",
		},
	}
	v5Cfg.UserAgent = v4Cfg.UserAgent
	v5Cfg.Debug = v4Cfg.Debug
	v5Cfg.HTTPClient = v4Cfg.HTTPClient
	return v5Cfg
}

// NewWazctlClient authenticates against the Wazuh manager described by cfg and
// returns a ready-to-use dual-major client.
func NewWazctlClient(ctx context.Context, cfg *configurations.WazuhCtlConfig, opts ClientOptions) (*WazctlClient, error) {
	apiCfg, err := BuildWazuhAPIConfig(cfg, opts)
	if err != nil {
		return nil, err
	}

	// Reuse the exact HTTP client created for apiCfg during auth as well.
	authOpts := opts
	authOpts.HTTPClient = apiCfg.HTTPClient
	token, err := Authenticate(ctx, cfg, authOpts)
	if err != nil {
		return nil, err
	}

	ctl := &WazctlClient{
		Client:       apiv4.NewAPIClient(apiCfg),
		ClientV5:     apiv5.NewAPIClient(buildWazuhAPIConfigV5(apiCfg)),
		token:        token,
		serverURL:    apiCfg.Servers[0].URL,
		httpClient:   apiCfg.HTTPClient,
		majorVersion: 4,
	}
	if !opts.SkipVersionCheck {
		ctl.detectAndWarnVersion(ctx, opts.errOut())
	}
	return ctl, nil
}

// WazctlClientFactory loads configuration from default locations and returns
// an authenticated WazctlClient.
func WazctlClientFactory() (*WazctlClient, error) {
	cfg, err := config.New()
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	return NewWazctlClient(context.Background(), cfg, ClientOptions{})
}

// GetServerInfo queries the Wazuh manager's root info endpoint (GET /) and
// updates the client's detected server version.
func (ctl *WazctlClient) GetServerInfo(ctx context.Context) (*apiv4.BasicInfo, error) {
	if ctl.IsV5() {
		info, httpResp, err := ctl.ClientV5.APIInfoAPI.
			ApiControllersDefaultControllerDefaultInfo(ctl.AuthContextV5(ctx)).
			Execute()
		if err != nil {
			return nil, apiError("get server info", httpResp, err)
		}
		data := info.GetData()
		ctl.SetServerVersion(data.GetApiVersion())
		return convertViaJSON[apiv4.BasicInfo](&data)
	}

	info, httpResp, err := ctl.Client.APIInfoAPI.
		ApiControllersDefaultControllerDefaultInfo(ctl.AuthContext(ctx)).
		Execute()
	if err != nil {
		return nil, apiError("get server info", httpResp, err)
	}
	data := info.GetData()
	ctl.SetServerVersion(data.GetApiVersion())
	return &data, nil
}

// detectAndWarnVersion probes GET / to detect the server major version (4 vs 5)
// and prints a warning to errOut when the version falls outside supported ranges.
// Best effort: failures never block a command.
func (ctl *WazctlClient) detectAndWarnVersion(ctx context.Context, errOut io.Writer) {
	info, err := ctl.GetServerInfo(ctx)
	if err != nil {
		return
	}
	if w := CompatibilityWarning(info.GetApiVersion()); w != "" {
		fmt.Fprintln(errOut, "warning:", w)
	}
}
