package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	api "github.com/adversitydotdev/wasabi/v4"
)

// GetManagerStatus returns the running status of Wazuh manager daemons.
func (ctl *WazctlClient) GetManagerStatus(ctx context.Context) (map[string]string, error) {
	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method: http.MethodGet,
		Path:   "/manager/status",
	})
	if err != nil {
		return nil, fmt.Errorf("get manager status: %w", err)
	}

	var envelope struct {
		Data struct {
			AffectedItems []map[string]string `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("parsing manager status: %w", err)
	}
	if len(envelope.Data.AffectedItems) > 0 {
		return envelope.Data.AffectedItems[0], nil
	}

	// Fallback if a server/test returns a flat map under data directly.
	var flat struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &flat); err == nil && len(flat.Data) > 0 {
		return flat.Data, nil
	}
	return map[string]string{}, nil
}

// GetManagerInfo returns basic Wazuh manager metadata (version, path, type, etc.).
func (ctl *WazctlClient) GetManagerInfo(ctx context.Context) (*api.ApiControllersClusterControllerGetInfoNode200Response, error) {
	resp, httpResp, err := ctl.Client.ManagerAPI.
		ApiControllersManagerControllerGetInfo(ctl.AuthContext(ctx)).
		Pretty(true).
		Execute()
	if err != nil {
		return nil, apiError("get manager info", httpResp, err)
	}
	return resp, nil
}

// ManagerLogsOptions filters Wazuh manager log queries.
type ManagerLogsOptions struct {
	QueryOptions
	Tag   string
	Level string
}

// GetManagerLogs retrieves recent log entries from ossec.log.
func (ctl *WazctlClient) GetManagerLogs(ctx context.Context, opts ManagerLogsOptions) (*api.AllItemsResponseWazuhLogs, error) {
	req := ctl.Client.ManagerAPI.
		ApiControllersManagerControllerGetLog(ctl.AuthContext(ctx)).
		Pretty(true)
	if opts.Tag != "" {
		req = req.Tag(opts.Tag)
	}
	if opts.Level != "" {
		req = req.Level(opts.Level)
	}
	if opts.Limit > 0 {
		req = req.Limit(opts.Limit)
	}
	if opts.Offset > 0 {
		req = req.Offset(opts.Offset)
	}
	if opts.Search != "" {
		req = req.Search(opts.Search)
	}
	if opts.Sort != "" {
		req = req.Sort(opts.Sort)
	}
	if opts.Q != "" {
		req = req.Q(opts.Q)
	}

	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("get manager logs", httpResp, err)
	}
	return resp.Data, nil
}

// ManagerConfigOptions selects a section/field or raw ossec.conf XML.
type ManagerConfigOptions struct {
	Section string
	Field   string
	Raw     bool
}

// GetManagerConfig retrieves ossec.conf in raw XML (when Raw is true) or JSON.
func (ctl *WazctlClient) GetManagerConfig(ctx context.Context, opts ManagerConfigOptions) ([]byte, error) {
	q := url.Values{}
	if opts.Raw {
		q.Set("raw", "true")
	}
	if opts.Section != "" {
		q.Set("section", opts.Section)
	}
	if opts.Field != "" {
		q.Set("field", opts.Field)
	}
	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method: http.MethodGet,
		Path:   "/manager/configuration",
		Query:  q,
	})
	return body, err
}

// ValidateManagerConfig checks whether the current manager configuration is valid.
func (ctl *WazctlClient) ValidateManagerConfig(ctx context.Context) (json.RawMessage, error) {
	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method: http.MethodGet,
		Path:   "/manager/configuration/validation",
		Query:  url.Values{"wait_for_complete": {"true"}},
	})
	if err != nil {
		return nil, fmt.Errorf("validate manager configuration: %w", err)
	}
	return decodeJSONOrRaw(body), nil
}

// UpdateManagerConfig uploads a new ossec.conf XML document to the manager.
func (ctl *WazctlClient) UpdateManagerConfig(ctx context.Context, content []byte) (json.RawMessage, error) {
	if len(content) == 0 {
		return nil, fmt.Errorf("update manager configuration: content is empty")
	}
	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method:      http.MethodPut,
		Path:        "/manager/configuration",
		Body:        content,
		ContentType: "application/octet-stream",
	})
	if err != nil {
		return nil, err
	}
	return decodeJSONOrRaw(body), nil
}

// RestartManager restarts the Wazuh manager.
func (ctl *WazctlClient) RestartManager(ctx context.Context) (*api.ApiResponse, error) {
	resp, httpResp, err := ctl.Client.ManagerAPI.
		ApiControllersManagerControllerPutRestart(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		Execute()
	if err != nil {
		return nil, apiError("restart manager", httpResp, err)
	}
	return resp, nil
}
