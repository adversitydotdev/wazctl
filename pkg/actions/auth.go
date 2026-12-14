package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/adversitydotdev/wazctl/models/configurations"
)

type authResponse struct {
	Data struct {
		Token string `json:"token"`
	} `json:"data"`
	Error int `json:"error"`
}

// AuthWithUsernameAndPassword authenticates against the Wazuh manager API and
// returns the JWT using a background context and default client options.
func AuthWithUsernameAndPassword(cfg configurations.WazuhCtlConfig) (string, error) {
	return Authenticate(context.Background(), &cfg, ClientOptions{})
}

// Authenticate exchanges basic credentials against /security/user/authenticate
// for a Wazuh API JWT.
func Authenticate(ctx context.Context, cfg *configurations.WazuhCtlConfig, opts ClientOptions) (string, error) {
	serverURL, err := wazuhServerURL(cfg)
	if err != nil {
		return "", err
	}

	wc := cfg.WazuhInstanceConfigurations
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/security/user/authenticate", nil)
	if err != nil {
		return "", fmt.Errorf("creating auth request: %w", err)
	}
	req.SetBasicAuth(wc.WuiUsername, wc.WuiPassword)

	client := opts.httpClient(wc.SkipTlsVerify)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("sending auth request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading auth response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("authentication failed: %s: %s",
			resp.Status, strings.TrimSpace(string(body)))
	}

	var parsed authResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("parsing auth response: %w", err)
	}

	token := strings.TrimSpace(parsed.Data.Token)
	if token == "" {
		return "", fmt.Errorf("authentication response contained no token")
	}

	return token, nil
}
