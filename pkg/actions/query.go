package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// QueryOptions holds pagination, search, sorting, and Wazuh filter query params
// shared across collection endpoints.
type QueryOptions struct {
	Limit  int32
	Offset int32
	Search string
	Sort   string
	Q      string
}

// RawRequestOptions describes a direct authenticated request to the Wazuh API.
type RawRequestOptions struct {
	Method      string
	Path        string
	Query       url.Values
	Body        []byte
	ContentType string
	Accept      string
}

// RawRequest executes an authenticated HTTP request against the Wazuh manager
// API, returning the response body and Content-Type header.
func (ctl *WazctlClient) RawRequest(ctx context.Context, opts RawRequestOptions) ([]byte, string, error) {
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodGet
	}

	reqPath := strings.TrimSpace(opts.Path)
	if reqPath == "" {
		return nil, "", fmt.Errorf("request path is required")
	}
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}

	u, err := url.Parse(ctl.serverURL + reqPath)
	if err != nil {
		return nil, "", fmt.Errorf("building request URL: %w", err)
	}
	if len(opts.Query) > 0 {
		q := u.Query()
		for k, vals := range opts.Query {
			for _, v := range vals {
				q.Add(k, v)
			}
		}
		u.RawQuery = q.Encode()
	}

	var bodyReader io.Reader
	if len(opts.Body) > 0 {
		bodyReader = bytes.NewReader(opts.Body)
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, "", fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+ctl.token)
	if opts.ContentType != "" {
		req.Header.Set("Content-Type", opts.ContentType)
	} else if len(opts.Body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if opts.Accept != "" {
		req.Header.Set("Accept", opts.Accept)
	}

	resp, err := ctl.httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("%s %s: %w", method, reqPath, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", fmt.Errorf("%s %s: reading response: %w", method, reqPath, err)
	}
	if resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("%s %s: %s: %s", method, reqPath, resp.Status, strings.TrimSpace(string(respBody)))
	}
	return respBody, resp.Header.Get("Content-Type"), nil
}

// decodeJSONOrRaw converts raw bytes into json.RawMessage if valid JSON, or a
// JSON string otherwise, for consistent structured output.
func decodeJSONOrRaw(b []byte) json.RawMessage {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		return json.RawMessage(trimmed)
	}
	quoted, _ := json.Marshal(string(b))
	return json.RawMessage(quoted)
}
