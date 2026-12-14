package opensearch

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/adversitydotdev/wazctl/models/configurations"
)

// DefaultTimeout is applied to indexer HTTP requests when no timeout is specified.
const DefaultTimeout = 30 * time.Second

// IndexerClientConfig holds connection settings for the Wazuh OpenSearch indexer.
type IndexerClientConfig struct {
	Address  string
	Username string
	Password string
	Client   *http.Client
}

// NewClientConfig validates the indexer section of cfg and constructs an
// IndexerClientConfig. If httpClient is nil, a default client with timeout
// and cfg's TLS setting is created.
func NewClientConfig(cfg *configurations.WazuhCtlConfig, timeout time.Duration, httpClient *http.Client) (*IndexerClientConfig, error) {
	if cfg == nil {
		return nil, fmt.Errorf("indexer config is nil")
	}
	ic := cfg.IndexerInstanceConfiguration
	if strings.TrimSpace(ic.Endpoint) == "" {
		return nil, fmt.Errorf("indexer endpoint is empty")
	}
	if ic.Protocol != "http" && ic.Protocol != "https" {
		return nil, fmt.Errorf("invalid indexer protocol %q: must be http or https", ic.Protocol)
	}
	if strings.TrimSpace(ic.Port) == "" {
		return nil, fmt.Errorf("indexer port is empty")
	}

	if httpClient == nil {
		if timeout <= 0 {
			timeout = DefaultTimeout
		}
		httpClient = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: ic.SkipTlsVerify,
				},
			},
		}
	}

	return &IndexerClientConfig{
		Client:   httpClient,
		Address:  fmt.Sprintf("%s://%s:%s", ic.Protocol, ic.Endpoint, ic.Port),
		Username: ic.IndexerUsername,
		Password: ic.IndexerPassword,
	}, nil
}

// NewRequest builds an authenticated JSON HTTP request against the indexer API.
func (c *IndexerClientConfig) NewRequest(ctx context.Context, method, uri string, payload any) (*http.Request, error) {
	jsonData, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling indexer request payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, method, uri, bytes.NewReader(jsonData))
	if err != nil {
		return nil, fmt.Errorf("creating indexer request: %w", err)
	}

	req.SetBasicAuth(c.Username, c.Password)
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}
