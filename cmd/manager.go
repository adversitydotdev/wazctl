package cmd

import (
	"fmt"
	"sort"
	"time"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/adversitydotdev/wazctl/internal/printers"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newManagerCmd(app *App) *cobra.Command {
	managerCmd := &cobra.Command{
		Use:   "manager",
		Short: "Inspect and manage the Wazuh manager",
	}
	managerCmd.AddCommand(
		newManagerStatusCmd(app),
		newManagerInfoCmd(app),
		newManagerLogsCmd(app),
		newManagerConfigCmd(app),
		newManagerRestartCmd(app),
	)
	return managerCmd
}

func newManagerStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show Wazuh manager daemon statuses",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.GetManagerStatus(cmd.Context())
			if err != nil {
				return err
			}
			return app.print(cmd, data, daemonStatusTable(data))
		},
	}
}

func newManagerInfoCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "Show Wazuh manager metadata and version info",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.GetManagerInfo(cmd.Context())
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}
}

func newManagerLogsCmd(app *App) *cobra.Command {
	var opts actions.ManagerLogsOptions

	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Fetch recent Wazuh manager log entries (ossec.log)",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.GetManagerLogs(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, managerLogsTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringVar(&opts.Tag, "tag", "", "filter logs by daemon/component tag")
	cmd.Flags().StringVar(&opts.Level, "level", "", "filter logs by level (info, error, warning, debug)")
	return cmd
}

func newManagerConfigCmd(app *App) *cobra.Command {
	cfgCmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect, validate, or update Wazuh manager configuration (ossec.conf)",
	}
	cfgCmd.AddCommand(
		newManagerConfigGetCmd(app),
		newManagerConfigValidateCmd(app),
		newManagerConfigUpdateCmd(app),
	)
	return cfgCmd
}

func newManagerConfigGetCmd(app *App) *cobra.Command {
	var opts actions.ManagerConfigOptions

	cmd := &cobra.Command{
		Use:   "get",
		Short: "Fetch manager configuration (ossec.conf)",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.GetManagerConfig(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return writeRawOrStructured(app, cmd, data, opts.Raw)
		},
	}

	cmd.Flags().StringVar(&opts.Section, "section", "", "ossec.conf section name (e.g. global, ruleset)")
	cmd.Flags().StringVar(&opts.Field, "field", "", "specific field within --section")
	cmd.Flags().BoolVar(&opts.Raw, "raw", false, "output raw ossec.conf XML")
	return cmd
}

func newManagerConfigValidateCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "validate",
		Short: "Validate the current Wazuh manager configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.ValidateManagerConfig(cmd.Context())
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}
}

func newManagerConfigUpdateCmd(app *App) *cobra.Command {
	var (
		filePath string
		yes      bool
	)

	cmd := &cobra.Command{
		Use:   "update",
		Short: "Upload a new ossec.conf XML configuration to the manager",
		RunE: func(cmd *cobra.Command, args []string) error {
			content, err := readInputBytes(cmd, filePath)
			if err != nil {
				return err
			}
			ok, err := confirmAction(cmd, "Replace Wazuh manager ossec.conf?", yes)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("aborted")
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.UpdateManagerConfig(cmd.Context(), content)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "local ossec.conf XML file to upload (use - for stdin)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newManagerRestartCmd(app *App) *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:   "restart",
		Short: "Restart the Wazuh manager",
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := confirmAction(cmd, "Restart the Wazuh manager?", yes)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("aborted")
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.RestartManager(cmd.Context())
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func daemonStatusTable(data map[string]string) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"DAEMON", "STATUS"},
	}
	names := make([]string, 0, len(data))
	for k := range data {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		tbl.Rows = append(tbl.Rows, []string{k, data[k]})
	}
	return tbl
}

func managerLogsTable(data *wasabi.AllItemsResponseWazuhLogs) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"TIMESTAMP", "LEVEL", "TAG", "DESCRIPTION"},
	}
	if data == nil {
		return tbl
	}
	for _, entry := range data.GetAffectedItems() {
		ts := ""
		if entry.Timestamp != nil {
			ts = entry.Timestamp.Format(time.RFC3339)
		}
		tbl.Rows = append(tbl.Rows, []string{
			ts,
			entry.GetLevel(),
			entry.GetTag(),
			entry.GetDescription(),
		})
	}
	return tbl
}
