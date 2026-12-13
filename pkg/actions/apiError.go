package actions

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

// apiError wraps an error from the Wazuh API, appending the response body
// when one is available since it usually holds the useful detail.
func apiError(op string, httpResp *http.Response, err error) error {
	if httpResp == nil || httpResp.Body == nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer httpResp.Body.Close()

	body, readErr := io.ReadAll(httpResp.Body)
	if readErr != nil || len(body) == 0 {
		return fmt.Errorf("%s: %w", op, err)
	}

	return fmt.Errorf("%s: %w: %s", op, err, strings.TrimSpace(string(body)))
}
