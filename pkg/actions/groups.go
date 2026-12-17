package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	api "github.com/adversitydotdev/wasabi/v4"
	apiv5 "github.com/adversitydotdev/wasabi/v5"
)

// ListGroupsOptions filters Wazuh agent group listings.
type ListGroupsOptions struct {
	QueryOptions
	GroupsList []string
}

// ListGroups fetches agent groups configured on the Wazuh manager.
func (ctl *WazctlClient) ListGroups(ctx context.Context, opts ListGroupsOptions) (*api.AllItemsResponseGroups, error) {
	if ctl.IsV5() {
		req := ctl.ClientV5.GroupsAPI.
			ApiControllersAgentControllerGetListGroup(ctl.AuthContextV5(ctx)).
			Pretty(true)
		if len(opts.GroupsList) > 0 {
			req = req.GroupsList(opts.GroupsList)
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
			return nil, apiError("list groups", httpResp, err)
		}
		return convertViaJSON[api.AllItemsResponseGroups](resp.Data)
	}

	req := ctl.Client.GroupsAPI.
		ApiControllersAgentControllerGetListGroup(ctl.AuthContext(ctx)).
		Pretty(true)
	if len(opts.GroupsList) > 0 {
		req = req.GroupsList(opts.GroupsList)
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
		return nil, apiError("list groups", httpResp, err)
	}
	return resp.Data, nil
}

// CreateGroup creates a new agent group.
func (ctl *WazctlClient) CreateGroup(ctx context.Context, groupID string) (*api.ApiResponse, error) {
	if strings.TrimSpace(groupID) == "" {
		return nil, fmt.Errorf("create group: group ID is required")
	}
	if ctl.IsV5() {
		body := apiv5.NewCreateGroupBody(groupID)
		resp, httpResp, err := ctl.ClientV5.GroupsAPI.
			ApiControllersAgentControllerPostGroup(ctl.AuthContextV5(ctx)).
			Pretty(true).
			WaitForComplete(true).
			CreateGroupBody(*body).
			Execute()
		if err != nil {
			return nil, apiError("create group", httpResp, err)
		}
		return convertViaJSON[api.ApiResponse](resp)
	}

	body := api.NewCreateGroupBody(groupID)
	resp, httpResp, err := ctl.Client.GroupsAPI.
		ApiControllersAgentControllerPostGroup(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		CreateGroupBody(*body).
		Execute()
	if err != nil {
		return nil, apiError("create group", httpResp, err)
	}
	return resp, nil
}

// DeleteGroups deletes one or more agent groups.
func (ctl *WazctlClient) DeleteGroups(ctx context.Context, groupIDs []string) (*api.ApiControllersAgentControllerDeleteGroups200Response, error) {
	if len(groupIDs) == 0 {
		return nil, fmt.Errorf("delete groups: at least one group ID is required")
	}
	if ctl.IsV5() {
		resp, httpResp, err := ctl.ClientV5.GroupsAPI.
			ApiControllersAgentControllerDeleteGroups(ctl.AuthContextV5(ctx)).
			Pretty(true).
			WaitForComplete(true).
			GroupsList(groupIDs).
			Execute()
		if err != nil {
			return nil, apiError("delete groups", httpResp, err)
		}
		return convertViaJSON[api.ApiControllersAgentControllerDeleteGroups200Response](resp)
	}

	resp, httpResp, err := ctl.Client.GroupsAPI.
		ApiControllersAgentControllerDeleteGroups(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		GroupsList(groupIDs).
		Execute()
	if err != nil {
		return nil, apiError("delete groups", httpResp, err)
	}
	return resp, nil
}

// ListGroupAgents returns all agents belonging to groupID.
func (ctl *WazctlClient) ListGroupAgents(ctx context.Context, groupID string, opts ListAgentsOptions) (*api.AllItemsResponseAgents, error) {
	if strings.TrimSpace(groupID) == "" {
		return nil, fmt.Errorf("list group agents: group ID is required")
	}
	if ctl.IsV5() {
		req := ctl.ClientV5.GroupsAPI.
			ApiControllersAgentControllerGetAgentsInGroup(ctl.AuthContextV5(ctx), groupID).
			Pretty(true)
		if len(opts.Status) > 0 {
			req = req.Status(opts.Status)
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
			return nil, apiError("list group agents", httpResp, err)
		}
		return convertViaJSON[api.AllItemsResponseAgents](resp.Data)
	}

	req := ctl.Client.GroupsAPI.
		ApiControllersAgentControllerGetAgentsInGroup(ctl.AuthContext(ctx), groupID).
		Pretty(true)
	if len(opts.Status) > 0 {
		req = req.Status(opts.Status)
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
		return nil, apiError("list group agents", httpResp, err)
	}
	return resp.Data, nil
}

// AssignAgentsToGroup assigns one or more agents to groupID.
func (ctl *WazctlClient) AssignAgentsToGroup(ctx context.Context, groupID string, agentIDs []string, forceSingleGroup bool) (any, error) {
	if strings.TrimSpace(groupID) == "" || len(agentIDs) == 0 {
		return nil, fmt.Errorf("assign agents to group: group ID and at least one agent ID are required")
	}
	if ctl.IsV5() {
		if len(agentIDs) == 1 {
			resp, httpResp, err := ctl.ClientV5.AgentsAPI.
				ApiControllersAgentControllerPutAgentSingleGroup(ctl.AuthContextV5(ctx), agentIDs[0], groupID).
				Pretty(true).
				WaitForComplete(true).
				ForceSingleGroup(forceSingleGroup).
				Execute()
			if err != nil {
				return nil, apiError("assign agent to group", httpResp, err)
			}
			return resp, nil
		}

		resp, httpResp, err := ctl.ClientV5.AgentsAPI.
			ApiControllersAgentControllerPutMultipleAgentSingleGroup(ctl.AuthContextV5(ctx)).
			Pretty(true).
			WaitForComplete(true).
			GroupId(groupID).
			AgentsList(agentIDs).
			ForceSingleGroup(forceSingleGroup).
			Execute()
		if err != nil {
			return nil, apiError("assign agents to group", httpResp, err)
		}
		return resp, nil
	}

	if len(agentIDs) == 1 {
		resp, httpResp, err := ctl.Client.AgentsAPI.
			ApiControllersAgentControllerPutAgentSingleGroup(ctl.AuthContext(ctx), agentIDs[0], groupID).
			Pretty(true).
			WaitForComplete(true).
			ForceSingleGroup(forceSingleGroup).
			Execute()
		if err != nil {
			return nil, apiError("assign agent to group", httpResp, err)
		}
		return resp, nil
	}

	resp, httpResp, err := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerPutMultipleAgentSingleGroup(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		GroupId(groupID).
		AgentsList(agentIDs).
		ForceSingleGroup(forceSingleGroup).
		Execute()
	if err != nil {
		return nil, apiError("assign agents to group", httpResp, err)
	}
	return resp, nil
}

// RemoveAgentsFromGroup removes one or more agents from groupID.
func (ctl *WazctlClient) RemoveAgentsFromGroup(ctx context.Context, groupID string, agentIDs []string) (any, error) {
	if strings.TrimSpace(groupID) == "" || len(agentIDs) == 0 {
		return nil, fmt.Errorf("remove agents from group: group ID and at least one agent ID are required")
	}
	if ctl.IsV5() {
		if len(agentIDs) == 1 {
			resp, httpResp, err := ctl.ClientV5.AgentsAPI.
				ApiControllersAgentControllerDeleteSingleAgentSingleGroup(ctl.AuthContextV5(ctx), agentIDs[0], groupID).
				Pretty(true).
				WaitForComplete(true).
				Execute()
			if err != nil {
				return nil, apiError("remove agent from group", httpResp, err)
			}
			return resp, nil
		}

		resp, httpResp, err := ctl.ClientV5.AgentsAPI.
			ApiControllersAgentControllerDeleteMultipleAgentSingleGroup(ctl.AuthContextV5(ctx)).
			Pretty(true).
			WaitForComplete(true).
			GroupId(groupID).
			AgentsList(agentIDs).
			Execute()
		if err != nil {
			return nil, apiError("remove agents from group", httpResp, err)
		}
		return resp, nil
	}

	if len(agentIDs) == 1 {
		resp, httpResp, err := ctl.Client.AgentsAPI.
			ApiControllersAgentControllerDeleteSingleAgentSingleGroup(ctl.AuthContext(ctx), agentIDs[0], groupID).
			Pretty(true).
			WaitForComplete(true).
			Execute()
		if err != nil {
			return nil, apiError("remove agent from group", httpResp, err)
		}
		return resp, nil
	}

	resp, httpResp, err := ctl.Client.AgentsAPI.
		ApiControllersAgentControllerDeleteMultipleAgentSingleGroup(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		GroupId(groupID).
		AgentsList(agentIDs).
		Execute()
	if err != nil {
		return nil, apiError("remove agents from group", httpResp, err)
	}
	return resp, nil
}

// GetGroupConfig retrieves a group's centralized agent.conf configuration.
func (ctl *WazctlClient) GetGroupConfig(ctx context.Context, groupID string, raw bool) ([]byte, error) {
	if strings.TrimSpace(groupID) == "" {
		return nil, fmt.Errorf("get group config: group ID is required")
	}
	if raw {
		body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
			Method: http.MethodGet,
			Path:   "/groups/" + url.PathEscape(groupID) + "/files/agent.conf",
			Query:  url.Values{"raw": {"true"}},
		})
		return body, err
	}

	if ctl.IsV5() {
		resp, httpResp, err := ctl.ClientV5.GroupsAPI.
			ApiControllersAgentControllerGetGroupConfig(ctl.AuthContextV5(ctx), groupID).
			Pretty(true).
			Execute()
		if err != nil {
			return nil, apiError("get group config", httpResp, err)
		}
		return json.Marshal(resp)
	}

	resp, httpResp, err := ctl.Client.GroupsAPI.
		ApiControllersAgentControllerGetGroupConfig(ctl.AuthContext(ctx), groupID).
		Pretty(true).
		Execute()
	if err != nil {
		return nil, apiError("get group config", httpResp, err)
	}
	return json.Marshal(resp)
}

// PutGroupConfig updates a group's centralized agent.conf XML configuration.
func (ctl *WazctlClient) PutGroupConfig(ctx context.Context, groupID string, xmlContent []byte) (json.RawMessage, error) {
	if strings.TrimSpace(groupID) == "" {
		return nil, fmt.Errorf("update group config: group ID is required")
	}
	if len(xmlContent) == 0 {
		return nil, fmt.Errorf("update group config: XML content is empty")
	}
	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method:      http.MethodPut,
		Path:        "/groups/" + url.PathEscape(groupID) + "/configuration",
		Body:        xmlContent,
		ContentType: "application/xml",
	})
	if err != nil {
		return nil, err
	}
	return decodeJSONOrRaw(body), nil
}
