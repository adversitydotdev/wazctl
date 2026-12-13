package actions

// RestartAgents restarts the given agents. An empty list restarts all agents,
// so callers must decide that explicitly.
func (ctl *WazctlClient) RestartAgents(agentIDs []string) ([]byte, error) {
	req := ctl.Client.AgentsAPI.ApiControllersAgentControllerRestartAgents(ctl.Ctx).
		Pretty(true).
		WaitForComplete(true)
	if len(agentIDs) > 0 {
		req = req.AgentsList(agentIDs)
	}

	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("restart agents", httpResp, err)
	}

	return resp.MarshalJSON()
}
