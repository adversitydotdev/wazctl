package cmd

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newAPICmd(app *App) *cobra.Command {
	apiCmd := &cobra.Command{
		Use:   "api",
		Short: "Work with the Wazuh API directly or via resource subcommands",
	}
	// Construct a dedicated agents subtree so its parent pointer is apiCmd.
	apiCmd.AddCommand(
		newAgentsCmd(app),
		newAPIRequestCmd(app),
	)
	return apiCmd
}

func newAPIRequestCmd(app *App) *cobra.Command {
	var (
		queryParams []string
		data        string
		filePath    string
		contentType string
		raw         bool
	)

	cmd := &cobra.Command{
		Use:   "request <METHOD> <path>",
		Short: "Send an authenticated raw HTTP request to any Wazuh API endpoint",
		Example: strings.TrimSpace(`
  wazctl api request GET /mitre/techniques -q limit=5
  wazctl api request POST /events -d '{"events":["test"]}'
  wazctl api request GET /rules/files/local_rules.xml -q raw=true --raw
`),
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			method, reqPath := args[0], args[1]

			q := url.Values{}
			for _, kv := range queryParams {
				k, v, ok := strings.Cut(kv, "=")
				if !ok || strings.TrimSpace(k) == "" {
					return fmt.Errorf("invalid query parameter %q: expected key=value", kv)
				}
				q.Add(strings.TrimSpace(k), v)
			}

			var body []byte
			if filePath != "" {
				var err error
				body, err = readInputBytes(cmd, filePath)
				if err != nil {
					return err
				}
			} else if data != "" {
				body = []byte(data)
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}

			respBody, _, err := client.RawRequest(cmd.Context(), actions.RawRequestOptions{
				Method:      method,
				Path:        reqPath,
				Query:       q,
				Body:        body,
				ContentType: contentType,
			})
			if err != nil {
				return err
			}

			return writeRawOrStructured(app, cmd, respBody, raw)
		},
	}

	f := cmd.Flags()
	f.StringArrayVarP(&queryParams, "query", "q", nil, "query parameter in key=value form (repeatable)")
	f.StringVarP(&data, "data", "d", "", "inline request body string")
	f.StringVarP(&filePath, "file", "f", "", "read request body from file (use - for stdin)")
	f.StringVar(&contentType, "content-type", "", "request Content-Type header (default: application/json when body is set)")
	f.BoolVar(&raw, "raw", false, "write response body verbatim without JSON/YAML formatting")
	cmd.MarkFlagsMutuallyExclusive("data", "file")
	return cmd
}
