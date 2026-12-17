package actions

import (
	"context"
	"fmt"
	"strings"

	api "github.com/adversitydotdev/wasabi/v4"
)

// LogtestOptions specifies an event and context for Wazuh logtest evaluation.
type LogtestOptions struct {
	Event     string
	LogFormat string
	Location  string
	Token     string
}

const logtestV5Hint = "the /logtest API was replaced by the Wazuh 5.0 Engine"

// RunLogtest evaluates a log event through Wazuh's logtest engine.
func (ctl *WazctlClient) RunLogtest(ctx context.Context, opts LogtestOptions) (*api.ApiResponse, error) {
	if err := ctl.requireV4("logtest run", logtestV5Hint); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.Event) == "" {
		return nil, fmt.Errorf("logtest: event is required")
	}
	logFormat := strings.TrimSpace(opts.LogFormat)
	if logFormat == "" {
		logFormat = "syslog"
	}
	location := strings.TrimSpace(opts.Location)
	if location == "" {
		location = "wazctl"
	}

	reqBody := api.NewLogtestRequest(logFormat, location, opts.Event)
	if strings.TrimSpace(opts.Token) != "" {
		reqBody.SetToken(strings.TrimSpace(opts.Token))
	}

	resp, httpResp, err := ctl.Client.LogtestAPI.
		ApiControllersLogtestControllerRunLogtestTool(ctl.AuthContext(ctx)).
		Pretty(true).
		WaitForComplete(true).
		LogtestRequest(*reqBody).
		Execute()
	if err != nil {
		return nil, apiError("run logtest", httpResp, err)
	}
	return resp, nil
}

// EndLogtestSession closes a stateful logtest session identified by token.
func (ctl *WazctlClient) EndLogtestSession(ctx context.Context, token string) (*api.ApiResponse, error) {
	if err := ctl.requireV4("logtest end", logtestV5Hint); err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("end logtest session: token is required")
	}
	resp, httpResp, err := ctl.Client.LogtestAPI.
		ApiControllersLogtestControllerEndLogtestSession(ctl.AuthContext(ctx), token).
		Pretty(true).
		WaitForComplete(true).
		Execute()
	if err != nil {
		return nil, apiError("end logtest session", httpResp, err)
	}
	return resp, nil
}
