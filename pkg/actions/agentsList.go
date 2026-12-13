package actions

func (ctl *WazctlClient) GetAllAgentsFromWazuhManager() ([]byte, error) {

	resp, httpResp, err := ctl.Client.AgentsAPI.ApiControllersAgentControllerGetAgents(ctl.Ctx).
		Pretty(true).
		Execute()
	if err != nil {
		return nil, apiError("get agents", httpResp, err)
	}

	return resp.Data.MarshalJSON()
}
