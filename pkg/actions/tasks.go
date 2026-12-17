package actions

import (
	"context"

	api "github.com/adversitydotdev/wasabi/v4"
)

// ListTasksOptions filters Wazuh async task status queries.
type ListTasksOptions struct {
	QueryOptions
	TasksList  []string
	AgentsList []string
	Command    string
	Node       string
	Module     string
	Status     string
}

// ListTasks queries the status of Wazuh manager tasks (e.g. agent upgrades).
func (ctl *WazctlClient) ListTasks(ctx context.Context, opts ListTasksOptions) (*api.ApiResponse, error) {
	if err := ctl.requireV4("tasks list", "GET /tasks/status was removed in Wazuh 5.0"); err != nil {
		return nil, err
	}
	req := ctl.Client.TasksAPI.
		ApiControllersTaskControllerGetTasksStatus(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true)

	if len(opts.TasksList) > 0 {
		req = req.TasksList(opts.TasksList)
	}
	if len(opts.AgentsList) > 0 {
		req = req.AgentsList(opts.AgentsList)
	}
	if opts.Command != "" {
		req = req.Command(opts.Command)
	}
	if opts.Node != "" {
		req = req.Node(opts.Node)
	}
	if opts.Module != "" {
		req = req.Module(opts.Module)
	}
	if opts.Status != "" {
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
		return nil, apiError("get tasks status", httpResp, err)
	}
	return resp, nil
}
