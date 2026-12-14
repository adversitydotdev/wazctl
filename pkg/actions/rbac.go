package actions

import (
	"context"
	"fmt"
	"strings"

	api "github.com/adversitydotdev/wasabi/v4"
)

// ListRBACOptions filters RBAC role or policy queries.
type ListRBACOptions struct {
	QueryOptions
	IDs []string
}

// ListRoles fetches Wazuh RBAC roles.
func (ctl *WazctlClient) ListRoles(ctx context.Context, opts ListRBACOptions) (*api.AllItemsResponseRoles, error) {
	req := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerGetRoles(ctl.AuthContext(ctx)).
		Pretty(true)
	if len(opts.IDs) > 0 {
		req = req.RoleIds(opts.IDs)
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
		return nil, apiError("list roles", httpResp, err)
	}
	return resp.Data, nil
}

// CreateRole creates a new RBAC role.
func (ctl *WazctlClient) CreateRole(ctx context.Context, name string) (*api.ApiControllersSecurityControllerGetRoles200Response, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("create role: name is required")
	}
	body := api.NewRolesRequest(name)
	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerAddRole(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		RolesRequest(*body).
		Execute()
	if err != nil {
		return nil, apiError("create role", httpResp, err)
	}
	return resp, nil
}

// DeleteRoles removes one or more RBAC roles by ID.
func (ctl *WazctlClient) DeleteRoles(ctx context.Context, roleIDs []string) (*api.ApiControllersSecurityControllerGetRoles200Response, error) {
	if len(roleIDs) == 0 {
		return nil, fmt.Errorf("delete roles: at least one role ID is required")
	}
	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerRemoveRoles(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		RoleIds(roleIDs).
		Execute()
	if err != nil {
		return nil, apiError("delete roles", httpResp, err)
	}
	return resp, nil
}

// AssignRolePolicies attaches policies to an RBAC role.
func (ctl *WazctlClient) AssignRolePolicies(ctx context.Context, roleID string, policyIDs []string) (*api.ApiResponse, error) {
	if strings.TrimSpace(roleID) == "" || len(policyIDs) == 0 {
		return nil, fmt.Errorf("assign role policies: role ID and at least one policy ID are required")
	}
	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerSetRolePolicy(ctl.AuthContext(ctx), roleID).
		Pretty(true).
		WaitForComplete(true).
		PolicyIds(policyIDs).
		Execute()
	if err != nil {
		return nil, apiError("assign role policies", httpResp, err)
	}
	return resp, nil
}

// RemoveRolePolicies detaches policies from an RBAC role.
func (ctl *WazctlClient) RemoveRolePolicies(ctx context.Context, roleID string, policyIDs []string) (*api.ApiResponse, error) {
	if strings.TrimSpace(roleID) == "" || len(policyIDs) == 0 {
		return nil, fmt.Errorf("remove role policies: role ID and at least one policy ID are required")
	}
	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerRemoveRolePolicy(ctl.AuthContext(ctx), roleID).
		Pretty(true).
		WaitForComplete(true).
		PolicyIds(policyIDs).
		Execute()
	if err != nil {
		return nil, apiError("remove role policies", httpResp, err)
	}
	return resp, nil
}

// ListPolicies fetches Wazuh RBAC policies.
func (ctl *WazctlClient) ListPolicies(ctx context.Context, opts ListRBACOptions) (*api.AllItemsResponsePolicies, error) {
	req := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerGetPolicies(ctl.AuthContext(ctx)).
		Pretty(true)
	if len(opts.IDs) > 0 {
		req = req.PolicyIds(opts.IDs)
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
		return nil, apiError("list policies", httpResp, err)
	}
	return resp.Data, nil
}

// CreatePolicyOptions defines a new RBAC policy.
type CreatePolicyOptions struct {
	Name      string
	Actions   []string
	Resources []string
	Effect    string // "allow" or "deny"
}

// CreatePolicy creates a new RBAC policy.
func (ctl *WazctlClient) CreatePolicy(ctx context.Context, opts CreatePolicyOptions) (*api.ApiControllersSecurityControllerGetPolicies200Response, error) {
	if strings.TrimSpace(opts.Name) == "" {
		return nil, fmt.Errorf("create policy: name is required")
	}
	if len(opts.Actions) == 0 || len(opts.Resources) == 0 {
		return nil, fmt.Errorf("create policy: actions and resources are required")
	}
	effect := strings.ToLower(strings.TrimSpace(opts.Effect))
	if effect == "" {
		effect = "allow"
	}
	if effect != "allow" && effect != "deny" {
		return nil, fmt.Errorf("create policy: effect must be allow or deny, got %q", opts.Effect)
	}

	pol := api.NewPoliciesRequestPolicy(opts.Actions, opts.Resources, effect)
	body := api.NewPoliciesRequest(opts.Name, *pol)
	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerAddPolicy(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		PoliciesRequest(*body).
		Execute()
	if err != nil {
		return nil, apiError("create policy", httpResp, err)
	}
	return resp, nil
}

// DeletePolicies deletes one or more RBAC policies by ID.
func (ctl *WazctlClient) DeletePolicies(ctx context.Context, policyIDs []string) (*api.ApiControllersSecurityControllerGetPolicies200Response, error) {
	if len(policyIDs) == 0 {
		return nil, fmt.Errorf("delete policies: at least one policy ID is required")
	}
	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerRemovePolicies(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		PolicyIds(policyIDs).
		Execute()
	if err != nil {
		return nil, apiError("delete policies", httpResp, err)
	}
	return resp, nil
}
