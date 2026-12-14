package actions

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	api "github.com/adversitydotdev/wasabi/v4"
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

// WazctlClient wraps an authenticated wasabi API client.
type WazctlClient struct {
	Client     *api.APIClient
	token      string
	serverURL  string
	httpClient *http.Client
}

// AuthContext returns a context derived from ctx carrying the Wazuh API JWT.
func (ctl *WazctlClient) AuthContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, api.ContextAccessToken, ctl.token)
}

// Token returns the JWT obtained during authentication.
func (ctl *WazctlClient) Token() string {
	return ctl.token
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

// BuildWazuhAPIConfig validates cfg and returns an initialized wasabi
// Configuration without re-reading config from disk.
func BuildWazuhAPIConfig(cfg *configurations.WazuhCtlConfig, opts ClientOptions) (*api.Configuration, error) {
	serverURL, err := wazuhServerURL(cfg)
	if err != nil {
		return nil, err
	}

	wc := cfg.WazuhInstanceConfigurations
	apiCfg := api.NewConfiguration()
	apiCfg.Servers = api.ServerConfigurations{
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

// NewWazctlClient authenticates against the Wazuh manager described by cfg and
// returns a ready-to-use client.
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
		Client:     api.NewAPIClient(apiCfg),
		token:      token,
		serverURL:  apiCfg.Servers[0].URL,
		httpClient: apiCfg.HTTPClient,
	}
	if !opts.SkipVersionCheck {
		ctl.warnIfIncompatible(ctx, opts.errOut())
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

// GetServerInfo queries the Wazuh manager's root info endpoint (GET /).
func (ctl *WazctlClient) GetServerInfo(ctx context.Context) (*api.BasicInfo, error) {
	info, httpResp, err := ctl.Client.APIInfoAPI.
		ApiControllersDefaultControllerDefaultInfo(ctl.AuthContext(ctx)).
		Execute()
	if err != nil {
		return nil, apiError("get server info", httpResp, err)
	}
	data := info.GetData()
	return &data, nil
}

// warnIfIncompatible prints a warning to errOut when the server's Wazuh
// version falls outside what this build supports. Best effort: failures to
// query the version are ignored so they never block a command.
func (ctl *WazctlClient) warnIfIncompatible(ctx context.Context, errOut io.Writer) {
	info, err := ctl.GetServerInfo(ctx)
	if err != nil {
		return
	}
	if w := CompatibilityWarning(info.GetApiVersion()); w != "" {
		fmt.Fprintln(errOut, "warning:", w)
	}
}
