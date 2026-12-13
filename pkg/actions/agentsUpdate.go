package actions

type UpgradeAgentsOptions struct {
	// AgentIDs to upgrade. Empty means all agents.
	AgentIDs []string
	// Version to upgrade to. Empty means latest.
	Version string
	// Force the upgrade even if the agent is already at the target version.
	Force bool
}

// UpgradeAgents starts an upgrade task on the given agents via WPK.
func (ctl *WazctlClient) UpgradeAgents(opts UpgradeAgentsOptions) ([]byte, error) {
	agents := opts.AgentIDs
	if len(agents) == 0 {
		agents = []string{"all"}
	}

	req := ctl.Client.AgentsAPI.ApiControllersAgentControllerPutUpgradeAgents(ctl.Ctx).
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

	return resp.MarshalJSON()
}
