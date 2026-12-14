package actions

import (
	"fmt"

	"github.com/adversitydotdev/wazctl/models/configurations"
	"github.com/adversitydotdev/wazctl/pkg/opensearch"
)

// IndexerClient communicates with the Wazuh OpenSearch indexer security API.
type IndexerClient struct {
	oSConfig *opensearch.IndexerClientConfig
}

// NewIndexerClient validates the indexer section of cfg and constructs an
// IndexerClient without calling os.Exit on error.
func NewIndexerClient(cfg *configurations.WazuhCtlConfig, opts ClientOptions) (*IndexerClient, error) {
	osCfg, err := opensearch.NewClientConfig(cfg, opts.effectiveTimeout(), opts.HTTPClient)
	if err != nil {
		return nil, fmt.Errorf("configuring indexer client: %w", err)
	}
	return &IndexerClient{oSConfig: osCfg}, nil
}
