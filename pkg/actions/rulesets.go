package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	api "github.com/adversitydotdev/wasabi/v4"
)

// ListRulesOptions filters Wazuh rule queries.
type ListRulesOptions struct {
	QueryOptions
	RuleIDs         []int32
	Status          string
	Group           string
	Level           string
	Filename        []string
	RelativeDirname string
}

const rulesetsV5Hint = "XML rules, decoders, and CDB lists APIs were replaced by the Wazuh 5.0 Engine"

// ListRules fetches rules loaded in the Wazuh manager.
func (ctl *WazctlClient) ListRules(ctx context.Context, opts ListRulesOptions) (*api.AllItemsResponseRules, error) {
	if err := ctl.requireV4("rules list", rulesetsV5Hint); err != nil {
		return nil, err
	}
	req := ctl.Client.RulesAPI.
		ApiControllersRuleControllerGetRules(ctl.AuthContext(ctx)).
		Pretty(true)
	if len(opts.RuleIDs) > 0 {
		req = req.RuleIds(opts.RuleIDs)
	}
	if opts.Status != "" {
		req = req.Status(opts.Status)
	}
	if opts.Group != "" {
		req = req.Group(opts.Group)
	}
	if opts.Level != "" {
		req = req.Level(opts.Level)
	}
	if len(opts.Filename) > 0 {
		req = req.Filename(opts.Filename)
	}
	if opts.RelativeDirname != "" {
		req = req.RelativeDirname(opts.RelativeDirname)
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
		return nil, apiError("get rules", httpResp, err)
	}
	return resp.Data, nil
}

// RulesetFilesOptions filters rule, decoder, or CDB list file listings.
type RulesetFilesOptions struct {
	QueryOptions
	Status          string
	Filename        []string
	RelativeDirname string
}

// ListRuleFiles lists rule files installed on the Wazuh manager.
func (ctl *WazctlClient) ListRuleFiles(ctx context.Context, opts RulesetFilesOptions) (*api.AllItemsResponseRulesFiles, error) {
	if err := ctl.requireV4("rules files", rulesetsV5Hint); err != nil {
		return nil, err
	}
	req := ctl.Client.RulesAPI.
		ApiControllersRuleControllerGetRulesFiles(ctl.AuthContext(ctx)).
		Pretty(true)
	if opts.Status != "" {
		req = req.Status(opts.Status)
	}
	if len(opts.Filename) > 0 {
		req = req.Filename(opts.Filename)
	}
	if opts.RelativeDirname != "" {
		req = req.RelativeDirname(opts.RelativeDirname)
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
		return nil, apiError("get rule files", httpResp, err)
	}
	return resp.Data, nil
}

// GetRuleFile fetches a rule file's content. When raw is true, raw XML bytes
// are returned; otherwise the parsed JSON payload from Wazuh is returned.
func (ctl *WazctlClient) GetRuleFile(ctx context.Context, filename, relativeDirname string, raw bool) ([]byte, error) {
	return ctl.getRulesetFile(ctx, "/rules/files/"+url.PathEscape(filename), relativeDirname, raw)
}

// PutRuleFile uploads a custom rule XML file to the Wazuh manager.
func (ctl *WazctlClient) PutRuleFile(ctx context.Context, filename string, content []byte, relativeDirname string, overwrite bool) (json.RawMessage, error) {
	return ctl.putRulesetFile(ctx, "/rules/files/"+url.PathEscape(filename), content, relativeDirname, overwrite)
}

// DeleteRuleFile removes a custom rule file from the Wazuh manager.
func (ctl *WazctlClient) DeleteRuleFile(ctx context.Context, filename, relativeDirname string) (*api.ApiControllersMitreControllerGetGroups200Response, error) {
	if err := ctl.requireV4("rules delete", rulesetsV5Hint); err != nil {
		return nil, err
	}
	req := ctl.Client.RulesAPI.
		ApiControllersRuleControllerDeleteFile(ctl.AuthContext(ctx), filename).
		Pretty(true).
		WaitForComplete(true)
	if relativeDirname != "" {
		req = req.RelativeDirname(relativeDirname)
	}
	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("delete rule file", httpResp, err)
	}
	return resp, nil
}

// ListDecodersOptions filters Wazuh decoder queries.
type ListDecodersOptions struct {
	QueryOptions
	Names           []string
	Status          string
	Filename        []string
	RelativeDirname string
}

// ListDecoders fetches decoders loaded in the Wazuh manager.
func (ctl *WazctlClient) ListDecoders(ctx context.Context, opts ListDecodersOptions) (*api.AllItemsResponseDecoders, error) {
	if err := ctl.requireV4("decoders list", rulesetsV5Hint); err != nil {
		return nil, err
	}
	req := ctl.Client.DecodersAPI.
		ApiControllersDecoderControllerGetDecoders(ctl.AuthContext(ctx)).
		Pretty(true)
	if len(opts.Names) > 0 {
		req = req.DecoderNames(opts.Names)
	}
	if opts.Status != "" {
		req = req.Status(opts.Status)
	}
	if len(opts.Filename) > 0 {
		req = req.Filename(opts.Filename)
	}
	if opts.RelativeDirname != "" {
		req = req.RelativeDirname(opts.RelativeDirname)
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
		return nil, apiError("get decoders", httpResp, err)
	}
	return resp.Data, nil
}

// ListDecoderFiles lists decoder files installed on the Wazuh manager.
func (ctl *WazctlClient) ListDecoderFiles(ctx context.Context, opts RulesetFilesOptions) (*api.AllItemsResponseDecodersFiles, error) {
	if err := ctl.requireV4("decoders files", rulesetsV5Hint); err != nil {
		return nil, err
	}
	req := ctl.Client.DecodersAPI.
		ApiControllersDecoderControllerGetDecodersFiles(ctl.AuthContext(ctx)).
		Pretty(true)
	if opts.Status != "" {
		req = req.Status(opts.Status)
	}
	if len(opts.Filename) > 0 {
		req = req.Filename(opts.Filename)
	}
	if opts.RelativeDirname != "" {
		req = req.RelativeDirname(opts.RelativeDirname)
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
		return nil, apiError("get decoder files", httpResp, err)
	}
	return resp.Data, nil
}

// GetDecoderFile fetches a decoder file's content.
func (ctl *WazctlClient) GetDecoderFile(ctx context.Context, filename, relativeDirname string, raw bool) ([]byte, error) {
	return ctl.getRulesetFile(ctx, "/decoders/files/"+url.PathEscape(filename), relativeDirname, raw)
}

// PutDecoderFile uploads a custom decoder XML file to the Wazuh manager.
func (ctl *WazctlClient) PutDecoderFile(ctx context.Context, filename string, content []byte, relativeDirname string, overwrite bool) (json.RawMessage, error) {
	return ctl.putRulesetFile(ctx, "/decoders/files/"+url.PathEscape(filename), content, relativeDirname, overwrite)
}

// DeleteDecoderFile removes a custom decoder file from the Wazuh manager.
func (ctl *WazctlClient) DeleteDecoderFile(ctx context.Context, filename, relativeDirname string) (*api.ApiControllersMitreControllerGetGroups200Response, error) {
	if err := ctl.requireV4("decoders delete", rulesetsV5Hint); err != nil {
		return nil, err
	}
	req := ctl.Client.DecodersAPI.
		ApiControllersDecoderControllerDeleteFile(ctl.AuthContext(ctx), filename).
		Pretty(true).
		WaitForComplete(true)
	if relativeDirname != "" {
		req = req.RelativeDirname(relativeDirname)
	}
	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("delete decoder file", httpResp, err)
	}
	return resp, nil
}

// ListCDBLists fetches CDB lists and their key/value pairs.
func (ctl *WazctlClient) ListCDBLists(ctx context.Context, opts RulesetFilesOptions) (*api.AllItemsResponseLists, error) {
	if err := ctl.requireV4("lists list", rulesetsV5Hint); err != nil {
		return nil, err
	}
	req := ctl.Client.ListsAPI.
		ApiControllersCdbListControllerGetLists(ctl.AuthContext(ctx)).
		Pretty(true)
	if len(opts.Filename) > 0 {
		req = req.Filename(opts.Filename)
	}
	if opts.RelativeDirname != "" {
		req = req.RelativeDirname(opts.RelativeDirname)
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
		return nil, apiError("get CDB lists", httpResp, err)
	}
	return resp.Data, nil
}

// ListCDBListFiles lists CDB list files stored on the Wazuh manager.
func (ctl *WazctlClient) ListCDBListFiles(ctx context.Context, opts RulesetFilesOptions) (*api.AllItemsResponseListsFiles, error) {
	if err := ctl.requireV4("lists files", rulesetsV5Hint); err != nil {
		return nil, err
	}
	req := ctl.Client.ListsAPI.
		ApiControllersCdbListControllerGetListsFiles(ctl.AuthContext(ctx)).
		Pretty(true)
	if len(opts.Filename) > 0 {
		req = req.Filename(opts.Filename)
	}
	if opts.RelativeDirname != "" {
		req = req.RelativeDirname(opts.RelativeDirname)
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

	resp, httpResp, err := req.Execute()
	if err != nil {
		return nil, apiError("get CDB list files", httpResp, err)
	}
	return resp.Data, nil
}

// GetCDBListFile fetches a CDB list file's content.
func (ctl *WazctlClient) GetCDBListFile(ctx context.Context, filename string, raw bool) ([]byte, error) {
	return ctl.getRulesetFile(ctx, "/lists/files/"+url.PathEscape(filename), "", raw)
}

// PutCDBListFile uploads a CDB list file to the Wazuh manager.
func (ctl *WazctlClient) PutCDBListFile(ctx context.Context, filename string, content []byte, overwrite bool) (json.RawMessage, error) {
	return ctl.putRulesetFile(ctx, "/lists/files/"+url.PathEscape(filename), content, "", overwrite)
}

// DeleteCDBListFile removes a CDB list file from the Wazuh manager.
func (ctl *WazctlClient) DeleteCDBListFile(ctx context.Context, filename string) (*api.ApiControllersClusterControllerUpdateConfiguration200Response, error) {
	if err := ctl.requireV4("lists delete", rulesetsV5Hint); err != nil {
		return nil, err
	}
	resp, httpResp, err := ctl.Client.ListsAPI.
		ApiControllersCdbListControllerDeleteFile(ctl.AuthContext(ctx), filename).
		Pretty(true).
		WaitForComplete(true).
		Execute()
	if err != nil {
		return nil, apiError("delete CDB list file", httpResp, err)
	}
	return resp, nil
}

func (ctl *WazctlClient) getRulesetFile(ctx context.Context, path, relativeDirname string, raw bool) ([]byte, error) {
	if err := ctl.requireV4("ruleset file get", rulesetsV5Hint); err != nil {
		return nil, err
	}
	if strings.HasSuffix(path, "/") {
		return nil, fmt.Errorf("filename is required")
	}
	q := url.Values{}
	if raw {
		q.Set("raw", "true")
	}
	if relativeDirname != "" {
		q.Set("relative_dirname", relativeDirname)
	}
	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method: http.MethodGet,
		Path:   path,
		Query:  q,
	})
	return body, err
}

func (ctl *WazctlClient) putRulesetFile(ctx context.Context, path string, content []byte, relativeDirname string, overwrite bool) (json.RawMessage, error) {
	if err := ctl.requireV4("ruleset file put", rulesetsV5Hint); err != nil {
		return nil, err
	}
	if strings.HasSuffix(path, "/") {
		return nil, fmt.Errorf("filename is required")
	}
	if len(content) == 0 {
		return nil, fmt.Errorf("file content is empty")
	}
	q := url.Values{}
	q.Set("overwrite", fmt.Sprintf("%t", overwrite))
	if relativeDirname != "" {
		q.Set("relative_dirname", relativeDirname)
	}
	body, _, err := ctl.RawRequest(ctx, RawRequestOptions{
		Method:      http.MethodPut,
		Path:        path,
		Query:       q,
		Body:        content,
		ContentType: "application/octet-stream",
	})
	if err != nil {
		return nil, err
	}
	return decodeJSONOrRaw(body), nil
}
