package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	api "github.com/adversitydotdev/wasabi/v4"
)

// ListAgentsOptions configures filtering and pagination when listing agents.
type ListAgentsOptions struct {
	QueryOptions
	Status []string
	Group  string
}

// ListAgents fetches agents enrolled in the Wazuh manager.
func (ctl *WazctlClient) ListAgents(ctx context.Context, opts ListAgentsOptions) (*api.AllItemsResponseAgents, error) {
	req := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerGetAgents(ctl.AuthContext(ctx)).
		Pretty(true)

	if len(opts.Status) > 0 {
		req = req.Status(opts.Status)
	}
	if opts.Group != "" {
		req = req.Group(opts.Group)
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
	if opts.Limit > 0 {
		req = req.Limit(opts.Limit)
	}
	if opts.Offset > 0 {
		req = req.Offset(opts.Offset)
	}

	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("get agents", httpResp, err)
	}
	return resp.Data, nil
}

// AgentsSummary bundles connection/configuration status and OS distribution.
type AgentsSummary struct {
	Status *api.AgentsSummaryStatus `json:"status,omitempty"`
	OS     any                      `json:"os,omitempty"`
}

// GetAgentsSummary fetches the fleet connection/config summary and OS breakdown.
func (ctl *WazctlClient) GetAgentsSummary(ctx context.Context) (*AgentsSummary, error) {
	statusResp, httpResp, err := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerGetAgentSummaryStatus(ctl.AuthContext(ctx)).
		Pretty(true).
		Execute()
	if err != nil {
		return nil, apiError("get agents status summary", httpResp, err)
	}

	summary := &AgentsSummary{Status: statusResp.Data}

	osResp, _, osErr := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerGetAgentSummaryOs(ctl.AuthContext(ctx)).
		Pretty(true).
		Execute()
	if osErr == nil && osResp != nil {
		if d, ok := osResp.AdditionalProperties["data"]; ok {
			summary.OS = d
		} else {
			summary.OS = osResp
		}
	}
	return summary, nil
}

// ListOutdatedAgents lists agents running a Wazuh version older than the manager.
func (ctl *WazctlClient) ListOutdatedAgents(ctx context.Context, opts QueryOptions) (*api.AllItemsResponseAgents, error) {
	req := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerGetAgentOutdated(ctl.AuthContext(ctx)).
		Pretty(true)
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
		return nil, apiError("get outdated agents", httpResp, err)
	}
	return resp.Data, nil
}

// GetAgentsUpgradeStatus fetches WPK upgrade task results for the given agents
// (or all agents when agentIDs is empty).
func (ctl *WazctlClient) GetAgentsUpgradeStatus(ctx context.Context, agentIDs []string) (*api.ApiResponse, error) {
	req := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerGetAgentUpgrade(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true)
	if len(agentIDs) > 0 {
		req = req.AgentsList(agentIDs)
	}

	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("get agent upgrade status", httpResp, err)
	}
	return resp, nil
}

// AddAgentOptions specifies parameters for enrolling a new Wazuh agent.
type AddAgentOptions struct {
	Name string
	IP   string
}

// AddAgent registers a new agent in the Wazuh manager and returns its ID and key.
func (ctl *WazctlClient) AddAgent(ctx context.Context, opts AddAgentOptions) (*api.ApiControllersAgentControllerAddAgent200Response, error) {
	if strings.TrimSpace(opts.Name) == "" {
		return nil, fmt.Errorf("add agent: name is required")
	}
	body := api.NewAgentAddBody(opts.Name)
	if strings.TrimSpace(opts.IP) != "" {
		body.SetIp(opts.IP)
	}

	resp, httpResp, err := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerAddAgent(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		AgentAddBody(*body).
		Execute()
	if err != nil {
		return nil, apiError("add agent", httpResp, err)
	}
	return resp, nil
}

// GetAgentKey retrieves the enrollment key for a single agent ID.
func (ctl *WazctlClient) GetAgentKey(ctx context.Context, agentID string) (*api.ApiControllersAgentControllerGetAgentKey200Response, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, fmt.Errorf("get agent key: agent ID is required")
	}
	resp, httpResp, err := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerGetAgentKey(ctl.AuthContext(ctx), agentID).
		Pretty(true).
		Execute()
	if err != nil {
		return nil, apiError("get agent key", httpResp, err)
	}
	return resp, nil
}

// RemoveAgentsOptions configures agent removal filters.
type RemoveAgentsOptions struct {
	AgentIDs  []string
	Status    []string
	OlderThan string
	Purge     bool
	Q         string
}

// RemoveAgents deletes agents matching the supplied IDs/filters.
// When explicit AgentIDs are passed without OlderThan, older_than defaults to
// "0s" so newly registered agents can be removed without hitting Wazuh's 7d
// bulk-cleanup guard.
func (ctl *WazctlClient) RemoveAgents(ctx context.Context, opts RemoveAgentsOptions) (json.RawMessage, error) {
	agents := opts.AgentIDs
	olderThan := opts.OlderThan
	if len(agents) == 0 {
		agents = []string{"all"}
	} else if olderThan == "" {
		olderThan = "0s"
	}

	status := opts.Status
	if len(status) == 0 {
		status = []string{"all"}
	}

	q := url.Values{
		"agents_list":       {strings.Join(agents, ",")},
		"status":            {strings.Join(status, ",")},
		"purge":             {fmt.Sprintf("%t", opts.Purge)},
		"wait_for_complete": {"true"},
	}
	if olderThan != "" {
		q.Set("older_than", olderThan)
	}
	if opts.Q != "" {
		q.Set("q", opts.Q)
	}

	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method: http.MethodDelete,
		Path:   "/agents",
		Query:  q,
	})
	if err != nil {
		return nil, fmt.Errorf("remove agents: %w", err)
	}
	return decodeJSONOrRaw(body), nil
}

// ReconnectAgents forces agents to reconnect to the manager. Empty list targets all.
func (ctl *WazctlClient) ReconnectAgents(ctx context.Context, agentIDs []string) (*api.ApiControllersAgentControllerReconnectAgents200Response, error) {
	req := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerReconnectAgents(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true)
	if len(agentIDs) > 0 {
		req = req.AgentsList(agentIDs)
	}

	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("reconnect agents", httpResp, err)
	}
	return resp, nil
}

// RestartAgents restarts the given agents. An empty list restarts all agents,
// so callers must decide that explicitly.
func (ctl *WazctlClient) RestartAgents(ctx context.Context, agentIDs []string) (*api.ApiControllersAgentControllerRestartAgents200Response, error) {
	req := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerRestartAgents(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true)
	if len(agentIDs) > 0 {
		req = req.AgentsList(agentIDs)
	}

	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("restart agents", httpResp, err)
	}
	return resp, nil
}

// RestartAgentsByGroup restarts all agents belonging to groupID.
func (ctl *WazctlClient) RestartAgentsByGroup(ctx context.Context, groupID string) (*api.ApiControllersAgentControllerRestartAgentsByGroup200Response, error) {
	resp, httpResp, err := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerRestartAgentsByGroup(ctl.AuthContext(ctx), groupID).
		Pretty(true).
		WaitForComplete(true).
		Execute()
	if err != nil {
		return nil, apiError("restart agents in group", httpResp, err)
	}
	return resp, nil
}

// RestartAgentsByNode restarts all agents reporting to cluster nodeID.
func (ctl *WazctlClient) RestartAgentsByNode(ctx context.Context, nodeID string) (*api.ApiControllersAgentControllerRestartAgentsByNode200Response, error) {
	resp, httpResp, err := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerRestartAgentsByNode(ctl.AuthContext(ctx), nodeID).
		Pretty(true).
		WaitForComplete(true).
		Execute()
	if err != nil {
		return nil, apiError("restart agents on node", httpResp, err)
	}
	return resp, nil
}

// UpgradeAgentsOptions configures an agent WPK upgrade operation.
type UpgradeAgentsOptions struct {
	// AgentIDs to upgrade. Empty means all agents.
	AgentIDs []string
	// Version to upgrade to. Empty means latest.
	Version string
	// Force the upgrade even if the agent is already at the target version.
	Force bool
}

// UpgradeAgents starts an upgrade task on the given agents via WPK.
func (ctl *WazctlClient) UpgradeAgents(ctx context.Context, opts UpgradeAgentsOptions) (*api.ApiResponse, error) {
	agents := opts.AgentIDs
	if len(agents) == 0 {
		agents = []string{"all"}
	}

	req := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerPutUpgradeAgents(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		AgentsList(agents).
		Force(opts.Force)
	if opts.Version != "" {
		req = req.UpgradeVersion(opts.Version)
	}

	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("upgrade agents", httpResp, err)
	}
	return resp, nil
}
