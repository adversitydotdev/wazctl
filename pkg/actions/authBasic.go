package actions

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/adversitydotdev/wazctl/models/configurations"
)

type Response struct {
	Data struct {
		Token string `json:"token"`
	} `json:"data"`
	Error int `json:"error"`
}

// AuthWithUsernameAndPassword authenticates against the Wazuh manager API and
// returns the JWT.
func AuthWithUsernameAndPassword(config configurations.WazuhCtlConfig) (string, error) {
	wc := config.WazuhInstanceConfigurations

	url := fmt.Sprintf("%s://%s:%s/security/user/authenticate",
		wc.Protocol, wc.Endpoint, wc.Port)

	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		return "", fmt.Errorf("creating auth request: %w", err)
	}

	req.SetBasicAuth(wc.WuiUsername, wc.WuiPassword)

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: wc.SkipTlsVerify},
		},
	}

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

	var response Response
	if err := json.Unmarshal(body, &response); err != nil {
		return "", fmt.Errorf("parsing auth response: %w", err)
	}

	token := strings.TrimSpace(response.Data.Token)
	if token == "" {
		return "", fmt.Errorf("authentication response contained no token")
	}

	return token, nil
}
