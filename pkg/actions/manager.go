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
// On Wazuh 5.x, maps to GET /cluster/{node_id}/status.
func (ctl *WazctlClient) GetManagerStatus(ctx context.Context) (map[string]string, error) {
	path := "/manager/status"
	if ctl.IsV5() {
		nodeID, err := ctl.localNodeID(ctx)
		if err != nil {
			return nil, fmt.Errorf("get manager status: %w", err)
		}
		path = "/cluster/" + url.PathEscape(nodeID) + "/status"
	}

	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method: http.MethodGet,
		Path:   path,
	})
	if err != nil {
		return nil, fmt.Errorf("get manager status: %w", err)
	}

	var envelope struct {
		Data struct {
			AffectedItems []map[string]any `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("parsing manager status: %w", err)
	}
	if len(envelope.Data.AffectedItems) > 0 {
		return flattenDaemonStatus(envelope.Data.AffectedItems[0]), nil
	}

	// Fallback if a server/test returns a flat map under data directly.
	var flat struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &flat); err == nil && len(flat.Data) > 0 {
		return flattenDaemonStatus(flat.Data), nil
	}
	return map[string]string{}, nil
}

// flattenDaemonStatus normalizes both Wazuh 4.x string statuses ("running")
// and Wazuh 5.x structured readiness objects ({"running": true, "ready": true})
// into human-readable status strings.
func flattenDaemonStatus(raw map[string]any) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		switch val := v.(type) {
		case string:
			out[k] = val
		case bool:
			if val {
				out[k] = "true"
			} else {
				out[k] = "false"
			}
		case map[string]any:
			running, hasRun := val["running"].(bool)
			ready, hasReady := val["ready"].(bool)
			reason, _ := val["reason"].(string)
			switch {
			case hasRun && !running:
				out[k] = "stopped"
			case hasRun && running && hasReady && ready:
				out[k] = "running (ready)"
			case hasRun && running && reason != "":
				out[k] = "running (" + reason + ")"
			case hasRun && running && hasReady && !ready:
				out[k] = "running (not ready)"
			case hasRun && running:
				out[k] = "running"
			default:
				if b, err := json.Marshal(val); err == nil {
					out[k] = string(b)
				}
			}
		}
	}
	return out
}

// GetManagerInfo returns basic Wazuh manager metadata (version, path, type, etc.).
// On Wazuh 5.x, maps to GET /cluster/{node_id}/info.
func (ctl *WazctlClient) GetManagerInfo(ctx context.Context) (*api.ApiControllersClusterControllerGetInfoNode200Response, error) {
	if ctl.IsV5() {
		nodeID, err := ctl.localNodeID(ctx)
		if err != nil {
			return nil, fmt.Errorf("get manager info: %w", err)
		}
		resp, httpResp, err := ctl.ClientV5.ClusterAPI.
			ApiControllersClusterControllerGetInfoNode(ctl.AuthContextV5(ctx), nodeID).
			Pretty(true).
			Execute()
		if err != nil {
			return nil, apiError("get manager info", httpResp, err)
		}
		return convertViaJSON[api.ApiControllersClusterControllerGetInfoNode200Response](resp)
	}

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

// GetManagerLogs retrieves recent log entries from ossec.log (or wazuh-manager.log on 5.x).
// On Wazuh 5.x, maps to GET /cluster/{node_id}/logs.
func (ctl *WazctlClient) GetManagerLogs(ctx context.Context, opts ManagerLogsOptions) (*api.AllItemsResponseWazuhLogs, error) {
	if ctl.IsV5() {
		nodeID, err := ctl.localNodeID(ctx)
		if err != nil {
			return nil, fmt.Errorf("get manager logs: %w", err)
		}
		req := ctl.ClientV5.ClusterAPI.
			ApiControllersClusterControllerGetLogNode(ctl.AuthContextV5(ctx), nodeID).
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
		return convertViaJSON[api.AllItemsResponseWazuhLogs](resp.Data)
	}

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

// ManagerConfigOptions selects a section/field or raw configuration XML.
type ManagerConfigOptions struct {
	Section string
	Field   string
	Raw     bool
}

// GetManagerConfig retrieves manager configuration in raw XML (when Raw is true) or JSON.
// On Wazuh 5.x, maps to GET /cluster/{node_id}/configuration.
func (ctl *WazctlClient) GetManagerConfig(ctx context.Context, opts ManagerConfigOptions) ([]byte, error) {
	path := "/manager/configuration"
	if ctl.IsV5() {
		nodeID, err := ctl.localNodeID(ctx)
		if err != nil {
			return nil, fmt.Errorf("get manager configuration: %w", err)
		}
		path = "/cluster/" + url.PathEscape(nodeID) + "/configuration"
	}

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
		Path:   path,
		Query:  q,
	})
	return body, err
}

// ValidateManagerConfig checks whether the current manager configuration is valid.
// On Wazuh 5.x, maps to GET /cluster/configuration/validation?nodes_list={node_id}.
func (ctl *WazctlClient) ValidateManagerConfig(ctx context.Context) (json.RawMessage, error) {
	path := "/manager/configuration/validation"
	q := url.Values{"wait_for_complete": {"true"}}
	if ctl.IsV5() {
		nodeID, err := ctl.localNodeID(ctx)
		if err != nil {
			return nil, fmt.Errorf("validate manager configuration: %w", err)
		}
		path = "/cluster/configuration/validation"
		q.Set("nodes_list", nodeID)
	}

	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method: http.MethodGet,
		Path:   path,
		Query:  q,
	})
	if err != nil {
		return nil, fmt.Errorf("validate manager configuration: %w", err)
	}
	return decodeJSONOrRaw(body), nil
}

// UpdateManagerConfig uploads a new manager XML configuration document.
// On Wazuh 5.x, maps to PUT /cluster/{node_id}/configuration.
func (ctl *WazctlClient) UpdateManagerConfig(ctx context.Context, content []byte) (json.RawMessage, error) {
	if len(content) == 0 {
		return nil, fmt.Errorf("update manager configuration: content is empty")
	}
	path := "/manager/configuration"
	if ctl.IsV5() {
		nodeID, err := ctl.localNodeID(ctx)
		if err != nil {
			return nil, fmt.Errorf("update manager configuration: %w", err)
		}
		path = "/cluster/" + url.PathEscape(nodeID) + "/configuration"
	}

	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method:      http.MethodPut,
		Path:        path,
		Body:        content,
		ContentType: "application/octet-stream",
	})
	if err != nil {
		return nil, err
	}
	return decodeJSONOrRaw(body), nil
}

// RestartManager restarts the Wazuh manager.
// On Wazuh 5.x, maps to PUT /cluster/restart?nodes_list={node_id}.
func (ctl *WazctlClient) RestartManager(ctx context.Context) (*api.ApiResponse, error) {
	if ctl.IsV5() {
		nodeID, err := ctl.localNodeID(ctx)
		if err != nil {
			return nil, fmt.Errorf("restart manager: %w", err)
		}
		resp, httpResp, err := ctl.ClientV5.ClusterAPI.
			ApiControllersClusterControllerPutRestart(ctl.AuthContextV5(ctx)).
			NodesList([]string{nodeID}).
			Pretty(true).
			Execute()
		if err != nil {
			return nil, apiError("restart manager", httpResp, err)
		}
		return convertViaJSON[api.ApiResponse](resp)
	}

	resp, httpResp, err := ctl.Client.ManagerAPI.
		ApiControllersManagerControllerPutRestart(ctl.AuthContext(ctx)).
		Pretty(true).
		Execute()
	if err != nil {
		return nil, apiError("restart manager", httpResp, err)
	}
	return resp, nil
}
