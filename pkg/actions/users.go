package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	apiv5 "github.com/adversitydotdev/wasabi/v5"
	"github.com/adversitydotdev/wazctl/pkg/opensearch"
)

// CreateWazuhUserOptions specifies credentials for creating a Wazuh manager user.
type CreateWazuhUserOptions struct {
	Username string
	Password string
}

// CreateIndexerUserOptions specifies credentials and roles for an OpenSearch internal user.
type CreateIndexerUserOptions struct {
	Username     string
	Password     string
	BackendRoles []string
}

// ListWazuhUsersOptions filters Wazuh security user queries.
type ListWazuhUsersOptions struct {
	QueryOptions
	UserIDs []string
}

// ListWazuhUsers fetches users defined in the Wazuh manager RBAC system.
func (ctl *WazctlClient) ListWazuhUsers(ctx context.Context, opts ListWazuhUsersOptions) (*wasabi.AllItemsResponseUsers, error) {
	if ctl.IsV5() {
		req := ctl.ClientV5.SecurityAPI.
			ApiControllersSecurityControllerGetUsers(ctl.AuthContextV5(ctx)).
			Pretty(true)
		if len(opts.UserIDs) > 0 {
			req = req.UserIds(opts.UserIDs)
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
			return nil, apiError("list wazuh users", httpResp, err)
		}
		return convertViaJSON[wasabi.AllItemsResponseUsers](resp.Data)
	}

	req := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerGetUsers(ctl.AuthContext(ctx)).
		Pretty(true)
	if len(opts.UserIDs) > 0 {
		req = req.UserIds(opts.UserIDs)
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
		return nil, apiError("list wazuh users", httpResp, err)
	}
	return resp.Data, nil
}

// CreateWazuhUser creates a new user in the Wazuh manager.
func (ctl *WazctlClient) CreateWazuhUser(ctx context.Context, opts CreateWazuhUserOptions) (*wasabi.ApiControllersSecurityControllerCreateUser200Response, error) {
	if strings.TrimSpace(opts.Username) == "" {
		return nil, fmt.Errorf("create wazuh user: username is required")
	}
	if opts.Password == "" {
		return nil, fmt.Errorf("create wazuh user: password is required")
	}

	if ctl.IsV5() {
		newUser := apiv5.NewApiControllersSecurityControllerCreateUserRequest(opts.Username, opts.Password)
		resp, httpResp, err := ctl.ClientV5.SecurityAPI.
			ApiControllersSecurityControllerCreateUser(ctl.AuthContextV5(ctx)).
			Pretty(true).
			WaitForComplete(true).
			ApiControllersSecurityControllerCreateUserRequest(*newUser).
			Execute()
		if err != nil {
			return nil, apiError("create wazuh user", httpResp, err)
		}
		return convertViaJSON[wasabi.ApiControllersSecurityControllerCreateUser200Response](resp)
	}

	newUser := wasabi.NewApiControllersSecurityControllerCreateUserRequest(opts.Username, opts.Password)
	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerCreateUser(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		ApiControllersSecurityControllerCreateUserRequest(*newUser).
		Execute()
	if err != nil {
		return nil, apiError("create wazuh user", httpResp, err)
	}
	return resp, nil
}

// UpdateWazuhUser updates an existing Wazuh user's password.
func (ctl *WazctlClient) UpdateWazuhUser(ctx context.Context, userID, password string) (*wasabi.ApiControllersSecurityControllerUpdateUser200Response, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("update wazuh user: user ID is required")
	}
	if password == "" {
		return nil, fmt.Errorf("update wazuh user: password is required")
	}

	if ctl.IsV5() {
		body := apiv5.NewApiControllersSecurityControllerUpdateUserRequest()
		body.SetPassword(password)
		resp, httpResp, err := ctl.ClientV5.SecurityAPI.
			ApiControllersSecurityControllerUpdateUser(ctl.AuthContextV5(ctx), userID).
			Pretty(true).
			WaitForComplete(true).
			ApiControllersSecurityControllerUpdateUserRequest(*body).
			Execute()
		if err != nil {
			return nil, apiError("update wazuh user", httpResp, err)
		}
		return convertViaJSON[wasabi.ApiControllersSecurityControllerUpdateUser200Response](resp)
	}

	body := wasabi.NewApiControllersSecurityControllerUpdateUserRequest()
	body.SetPassword(password)
	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerUpdateUser(ctl.AuthContext(ctx), userID).
		Pretty(true).
		WaitForComplete(true).
		ApiControllersSecurityControllerUpdateUserRequest(*body).
		Execute()
	if err != nil {
		return nil, apiError("update wazuh user", httpResp, err)
	}
	return resp, nil
}

// DeleteWazuhUsers removes one or more Wazuh users by numeric ID.
func (ctl *WazctlClient) DeleteWazuhUsers(ctx context.Context, userIDs []string) (*wasabi.ApiControllersSecurityControllerDeleteUsers200Response, error) {
	if len(userIDs) == 0 {
		return nil, fmt.Errorf("delete wazuh users: at least one user ID is required")
	}
	if ctl.IsV5() {
		resp, httpResp, err := ctl.ClientV5.SecurityAPI.
			ApiControllersSecurityControllerDeleteUsers(ctl.AuthContextV5(ctx)).
			Pretty(true).
			WaitForComplete(true).
			UserIds(userIDs).
			Execute()
		if err != nil {
			return nil, apiError("delete wazuh users", httpResp, err)
		}
		return convertViaJSON[wasabi.ApiControllersSecurityControllerDeleteUsers200Response](resp)
	}

	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerDeleteUsers(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		UserIds(userIDs).
		Execute()
	if err != nil {
		return nil, apiError("delete wazuh users", httpResp, err)
	}
	return resp, nil
}

// CurrentUserRole represents an expanded RBAC role returned by /security/users/me.
type CurrentUserRole struct {
	ID   int32  `json:"id"`
	Name string `json:"name"`
}

// CurrentUser represents the authenticated user profile from /security/users/me.
type CurrentUser struct {
	ID         int32             `json:"id"`
	Username   string            `json:"username"`
	AllowRunAs bool              `json:"allow_run_as"`
	Roles      []CurrentUserRole `json:"roles,omitempty"`
}

// CurrentUserInfo bundles the authenticated user's profile and effective policies.
type CurrentUserInfo struct {
	User     json.RawMessage `json:"user,omitempty"`
	Users    []CurrentUser   `json:"-"`
	Policies json.RawMessage `json:"policies,omitempty"`
}

// GetCurrentUser returns the currently authenticated Wazuh user and optionally
// their effective RBAC policies.
func (ctl *WazctlClient) GetCurrentUser(ctx context.Context, includePolicies bool) (*CurrentUserInfo, error) {
	meBody, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method: http.MethodGet,
		Path:   "/security/users/me",
	})
	if err != nil {
		return nil, fmt.Errorf("get current user: %w", err)
	}

	var envelope struct {
		Data struct {
			AffectedItems []CurrentUser `json:"affected_items"`
		} `json:"data"`
	}
	_ = json.Unmarshal(meBody, &envelope)

	info := &CurrentUserInfo{
		User:  decodeJSONOrRaw(meBody),
		Users: envelope.Data.AffectedItems,
	}

	if includePolicies {
		polBody, _, polErr := ctl.RawRequest(ctx, RawRequestOptions{
			Method: http.MethodGet,
			Path:   "/security/users/me/policies",
		})
		if polErr != nil {
			return nil, fmt.Errorf("get current user policies: %w", polErr)
		}
		info.Policies = decodeJSONOrRaw(polBody)
	}
	return info, nil
}

// AssignUserRoles attaches one or more role IDs to a Wazuh user.
func (ctl *WazctlClient) AssignUserRoles(ctx context.Context, userID string, roleIDs []string) (*wasabi.ApiControllersSecurityControllerSetUserRole200Response, error) {
	if strings.TrimSpace(userID) == "" || len(roleIDs) == 0 {
		return nil, fmt.Errorf("assign user roles: user ID and at least one role ID are required")
	}
	if ctl.IsV5() {
		resp, httpResp, err := ctl.ClientV5.SecurityAPI.
			ApiControllersSecurityControllerSetUserRole(ctl.AuthContextV5(ctx), userID).
			Pretty(true).
			WaitForComplete(true).
			RoleIds(roleIDs).
			Execute()
		if err != nil {
			return nil, apiError("assign user roles", httpResp, err)
		}
		return convertViaJSON[wasabi.ApiControllersSecurityControllerSetUserRole200Response](resp)
	}

	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerSetUserRole(ctl.AuthContext(ctx), userID).
		Pretty(true).
		WaitForComplete(true).
		RoleIds(roleIDs).
		Execute()
	if err != nil {
		return nil, apiError("assign user roles", httpResp, err)
	}
	return resp, nil
}

// RemoveUserRoles detaches one or more role IDs from a Wazuh user.
func (ctl *WazctlClient) RemoveUserRoles(ctx context.Context, userID string, roleIDs []string) (*wasabi.ApiControllersSecurityControllerSetUserRole200Response, error) {
	if strings.TrimSpace(userID) == "" || len(roleIDs) == 0 {
		return nil, fmt.Errorf("remove user roles: user ID and at least one role ID are required")
	}
	if ctl.IsV5() {
		resp, httpResp, err := ctl.ClientV5.SecurityAPI.
			ApiControllersSecurityControllerRemoveUserRole(ctl.AuthContextV5(ctx), userID).
			Pretty(true).
			WaitForComplete(true).
			RoleIds(roleIDs).
			Execute()
		if err != nil {
			return nil, apiError("remove user roles", httpResp, err)
		}
		return convertViaJSON[wasabi.ApiControllersSecurityControllerSetUserRole200Response](resp)
	}

	resp, httpResp, err := ctl.Client.SecurityAPI.
		ApiControllersSecurityControllerRemoveUserRole(ctl.AuthContext(ctx), userID).
		Pretty(true).
		WaitForComplete(true).
		RoleIds(roleIDs).
		Execute()
	if err != nil {
		return nil, apiError("remove user roles", httpResp, err)
	}
	return resp, nil
}

// CreateIndexerUser creates an internal user in the Wazuh OpenSearch indexer.
func (ctl *IndexerClient) CreateIndexerUser(ctx context.Context, opts CreateIndexerUserOptions) (json.RawMessage, error) {
	if strings.TrimSpace(opts.Username) == "" {
		return nil, fmt.Errorf("create indexer user: username is required")
	}
	if opts.Password == "" {
		return nil, fmt.Errorf("create indexer user: password is required")
	}

	payload := opensearch.NewUserPayload{
		BackendRoles: opts.BackendRoles,
		Password:     opts.Password,
	}

	uri := fmt.Sprintf("%s/%s/%s",
		ctl.oSConfig.Address,
		opensearch.InternalUsersEndpoint,
		url.PathEscape(opts.Username))

	req, err := ctl.oSConfig.NewRequest(ctx, http.MethodPut, uri, payload)
	if err != nil {
		return nil, fmt.Errorf("create indexer user: %w", err)
	}

	resp, err := ctl.oSConfig.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("create indexer user: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("create indexer user: reading response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("create indexer user: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	return decodeJSONOrRaw(body), nil
}
