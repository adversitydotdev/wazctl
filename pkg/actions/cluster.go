package actions

import (
	"context"

	api "github.com/adversitydotdev/wasabi/v4"
)

// GetClusterStatus returns whether clustering is enabled and running.
func (ctl *WazctlClient) GetClusterStatus(ctx context.Context) (*api.ClusterStatusData, error) {
	resp, httpResp, err := ctl.Client.ClusterAPI.
		ApiControllersClusterControllerGetStatus(ctl.AuthContext(ctx)).
		Pretty(true).
		Execute()
	if err != nil {
		return nil, apiError("get cluster status", httpResp, err)
	}
	return resp.Data, nil
}

// ListClusterNodesOptions filters cluster node queries.
type ListClusterNodesOptions struct {
	QueryOptions
	NodeType  string
	NodesList []string
}

// ListClusterNodes returns nodes participating in the Wazuh cluster.
func (ctl *WazctlClient) ListClusterNodes(ctx context.Context, opts ListClusterNodesOptions) (*api.AllItemsResponseClusterNodes, error) {
	req := ctl.Client.ClusterAPI.
		ApiControllersClusterControllerGetClusterNodes(ctl.AuthContext(ctx)).
		Pretty(true)
	if opts.NodeType != "" {
		req = req.Type_(opts.NodeType)
	}
	if len(opts.NodesList) > 0 {
		req = req.NodesList(opts.NodesList)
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
		return nil, apiError("get cluster nodes", httpResp, err)
	}
	return resp.Data, nil
}

// GetClusterHealthcheck returns healthcheck details for all or selected cluster nodes.
func (ctl *WazctlClient) GetClusterHealthcheck(ctx context.Context, nodes []string) (*api.ApiControllersClusterControllerGetHealthcheck200Response, error) {
	req := ctl.Client.ClusterAPI.
		ApiControllersClusterControllerGetHealthcheck(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true)
	if len(nodes) > 0 {
		req = req.NodesList(nodes)
	}
	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("get cluster healthcheck", httpResp, err)
	}
	return resp, nil
}

// GetClusterRulesetSyncStatus returns whether worker nodes have synced the ruleset.
func (ctl *WazctlClient) GetClusterRulesetSyncStatus(ctx context.Context, nodes []string) (*api.ApiControllersClusterControllerGetNodesRulesetSyncStatus200Response, error) {
	req := ctl.Client.ClusterAPI.
		ApiControllersClusterControllerGetNodesRulesetSyncStatus(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true)
	if len(nodes) > 0 {
		req = req.NodesList(nodes)
	}
	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("get cluster ruleset sync status", httpResp, err)
	}
	return resp, nil
}

// RestartCluster restarts all or selected nodes in the Wazuh cluster.
func (ctl *WazctlClient) RestartCluster(ctx context.Context, nodes []string) (*api.ApiControllersClusterControllerPutRestart200Response, error) {
	req := ctl.Client.ClusterAPI.
		ApiControllersClusterControllerPutRestart(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true)
	if len(nodes) > 0 {
		req = req.NodesList(nodes)
	}
	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("restart cluster", httpResp, err)
	}
	return resp, nil
}
