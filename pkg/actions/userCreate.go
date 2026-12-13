package actions

import (
	"fmt"
	"io"
	"net/http"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/adversitydotdev/wazctl/pkg/opensearch"
)

type CreateNewWazuhUserOptions struct {
	Username string
	Password string
}

type CreateIndexerUserPayload struct {
	Password string `json:"password"`
}

type IndexerRoleMappingPayload struct {
	Users        []string `json:"users,omitempty"`
	BackendRoles []string `json:"backend_roles,omitempty"`
}
type CreateNewIndexerUserOptions struct {
	CreateIndexerUserPayload
	IndexerRoleMappingPayload
}

// Creates a new user in the wazuh instance
func (ctl *WazctlClient) CreateNewUserInWazuhManager(opts *CreateNewWazuhUserOptions) ([]byte, error) {

	pretty := true
	waitForComplete := true
	newUser := wasabi.NewApiControllersSecurityControllerCreateUserRequest(opts.Username, opts.Password)

	resp, httpResp, err := ctl.Client.SecurityAPI.ApiControllersSecurityControllerCreateUser(ctl.Ctx).
		Pretty(pretty).
		WaitForComplete(waitForComplete).
		ApiControllersSecurityControllerCreateUserRequest(*newUser).
		Execute()
	if err != nil {
		return nil, apiError("create wazuh user", httpResp, err)
	}

	return resp.MarshalJSON()
}

func (ctl *IndexerClient) CreateNewUserInOSIndexer(opts *CreateNewIndexerUserOptions) ([]byte, error) {
	if len(opts.Users) == 0 {
		return nil, fmt.Errorf("create indexer user: no username provided")
	}

	userPayload := opensearch.NewUserPayload{
		Attributes: struct {
			Attribute1 string "json:\"attribute1,omitzero\""
			Attribute2 string "json:\"attribute2,omitzero\""
		}{},
		BackendRoles: opts.BackendRoles,
		Password:     opts.Password,
	}

	uri := fmt.Sprintf("%s/%s/%s",
		ctl.oSConfig.Address,
		opensearch.CreateNewIdexerUserURI,
		opts.Users[0])

	request, err := ctl.oSConfig.IndexerApiRequest(userPayload, uri, http.MethodPut)
	if err != nil {
		return nil, fmt.Errorf("create indexer user: %w", err)
	}

	resp, err := ctl.oSConfig.Client.Do(request)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("create indexer user: %s: %s", resp.Status, body)
	}

	return body, nil
}
