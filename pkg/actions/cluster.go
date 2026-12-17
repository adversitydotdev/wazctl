package actions

import (
	"context"

	api "github.com/adversitydotdev/wasabi/v4"
	apiv5 "github.com/adversitydotdev/wasabi/v5"
)

// GetClusterStatus returns whether clustering is enabled and running.
func (ctl *WazctlClient) GetClusterStatus(ctx context.Context) (*api.ClusterStatusData, error) {
	if ctl.IsV5() {
		resp, httpResp, err := ctl.ClientV5.ClusterAPI.
			ApiControllersClusterControllerGetStatus(ctl.AuthContextV5(ctx)).
			Pretty(true).
			Execute()
		if err != nil {
			return nil, apiError("get cluster status", httpResp, err)
		}
		return convertViaJSON[api.ClusterStatusData](resp.Data)
	}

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
	if ctl.IsV5() {
		req := ctl.ClientV5.ClusterAPI.
			ApiControllersClusterControllerGetClusterNodes(ctl.AuthContextV5(ctx)).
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
		return convertViaJSON[api.AllItemsResponseClusterNodes](resp.Data)
	}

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
	if ctl.IsV5() {
		req := ctl.ClientV5.ClusterAPI.
			ApiControllersClusterControllerGetHealthcheck(ctl.AuthContextV5(ctx)).
			Pretty(true).
			WaitForComplete(true)
		if len(nodes) > 0 {
			req = req.NodesList(nodes)
		}
		resp, httpResp, err := req.Execute()
		if err != nil {
			return nil, apiError("get cluster healthcheck", httpResp, err)
		}
		return convertViaJSON[api.ApiControllersClusterControllerGetHealthcheck200Response](resp)
	}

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
	if err := ctl.requireV4("cluster sync-status", "XML ruleset synchronization was replaced by the Wazuh 5.0 Engine"); err != nil {
		return nil, err
	}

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
func (ctl *WazctlClient) RestartCluster(ctx context.Context, nodes []string) (*api.ApiControllersClusterControllerPutRestart202Response, error) {
	if ctl.IsV5() {
		req := ctl.ClientV5.ClusterAPI.
			ApiControllersClusterControllerPutRestart(ctl.AuthContextV5(ctx)).
			Pretty(true)
		if len(nodes) > 0 {
			req = req.NodesList(nodes)
		}
		resp, httpResp, err := req.Execute()
		if err != nil {
			return nil, apiError("restart cluster", httpResp, err)
		}
		return convertViaJSON[api.ApiControllersClusterControllerPutRestart202Response](resp)
	}

	req := ctl.Client.ClusterAPI.
		ApiControllersClusterControllerPutRestart(ctl.AuthContext(ctx)).
		Pretty(true)
	if len(nodes) > 0 {
		req = req.NodesList(nodes)
	}
	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("restart cluster", httpResp, err)
	}
	return resp, nil
}

// ReloadCluster reloads all or selected nodes in the Wazuh 5.x cluster (PUT /cluster/reload).
func (ctl *WazctlClient) ReloadCluster(ctx context.Context, nodes []string) (*apiv5.ApiControllersClusterControllerPutReload202Response, error) {
	if err := ctl.requireV5("cluster reload"); err != nil {
		return nil, err
	}

	req := ctl.ClientV5.ClusterAPI.
		ApiControllersClusterControllerPutReload(ctl.AuthContextV5(ctx)).
		Pretty(true)
	if len(nodes) > 0 {
		req = req.NodesList(nodes)
	}
	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("reload cluster", httpResp, err)
	}
	return resp, nil
}
