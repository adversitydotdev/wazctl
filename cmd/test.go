package cmd

import (
	"fmt"

	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newTestCmd(app *App) *cobra.Command {
	testCmd := &cobra.Command{
		Use:   "test",
		Short: "Test connectivity and authentication against Wazuh",
	}
	testCmd.AddCommand(newTestAuthCmd(app))
	return testCmd
}

func newTestAuthCmd(app *App) *cobra.Command {
	var info bool

	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Authenticate against the configured Wazuh endpoint and print the JWT",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !info && !cmd.Flags().Changed("output") {
				cfg, err := app.LoadConfig(app.ConfigPath)
				if err != nil {
					return err
				}
				token, err := actions.Authenticate(cmd.Context(), cfg, app.clientOptions(cmd))
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), token)
				return nil
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			serverInfo, err := client.GetServerInfo(cmd.Context())
			if err != nil {
				return err
			}
			summary := map[string]any{
				"authenticated":     true,
				"api_version":       serverInfo.GetApiVersion(),
				"supported_version": actions.SupportedWazuhVersion,
				"hostname":          serverInfo.GetHostname(),
			}
			if w := actions.CompatibilityWarning(serverInfo.GetApiVersion()); w != "" {
				summary["warning"] = w
			}
			return app.print(cmd, summary, nil)
		},
	}

	cmd.Flags().BoolVar(&info, "info", false, "print structured connection and server version info instead of the raw JWT")
	return cmd
}
