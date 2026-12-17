package cmd

import (
	"fmt"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/adversitydotdev/wazctl/internal/printers"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newClusterCmd(app *App) *cobra.Command {
	clusterCmd := &cobra.Command{
		Use:   "cluster",
		Short: "Inspect and manage the Wazuh cluster",
	}
	clusterCmd.AddCommand(
		newClusterStatusCmd(app),
		newClusterNodesCmd(app),
		newClusterHealthCmd(app),
		newClusterSyncStatusCmd(app),
		newClusterReloadCmd(app),
		newClusterRestartCmd(app),
	)
	return clusterCmd
}

func newClusterStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show whether Wazuh clustering is enabled and running",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.GetClusterStatus(cmd.Context())
			if err != nil {
				return err
			}
			return app.print(cmd, data, nil)
		},
	}
}

func newClusterNodesCmd(app *App) *cobra.Command {
	var opts actions.ListClusterNodesOptions

	cmd := &cobra.Command{
		Use:   "nodes",
		Short: "List nodes in the Wazuh cluster",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListClusterNodes(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, clusterNodesTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringVar(&opts.NodeType, "type", "", "filter by node type (master, worker)")
	cmd.Flags().StringSliceVar(&opts.NodesList, "nodes", nil, "filter by node name(s)")
	return cmd
}

func newClusterHealthCmd(app *App) *cobra.Command {
	var nodes []string

	cmd := &cobra.Command{
		Use:   "health",
		Short: "Run a cluster healthcheck across all or selected nodes",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.GetClusterHealthcheck(cmd.Context(), nodes)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringSliceVar(&nodes, "nodes", nil, "limit healthcheck to node name(s)")
	return cmd
}

func newClusterSyncStatusCmd(app *App) *cobra.Command {
	var nodes []string

	cmd := &cobra.Command{
		Use:   "sync-status",
		Short: "Check ruleset synchronization status across cluster nodes",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.GetClusterRulesetSyncStatus(cmd.Context(), nodes)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringSliceVar(&nodes, "nodes", nil, "limit check to node name(s)")
	return cmd
}

func newClusterRestartCmd(app *App) *cobra.Command {
	var (
		nodes []string
		yes   bool
	)

	cmd := &cobra.Command{
		Use:   "restart",
		Short: "Restart all or selected nodes in the Wazuh cluster",
		RunE: func(cmd *cobra.Command, args []string) error {
			prompt := "Restart ALL nodes in the Wazuh cluster?"
			if len(nodes) > 0 {
				prompt = fmt.Sprintf("Restart cluster nodes %v?", nodes)
			}
			ok, err := confirmAction(cmd, prompt, yes)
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
			resp, err := client.RestartCluster(cmd.Context(), nodes)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringSliceVar(&nodes, "nodes", nil, "node name(s) to restart (default: all)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func newClusterReloadCmd(app *App) *cobra.Command {
	var (
		nodes []string
		yes   bool
	)

	cmd := &cobra.Command{
		Use:   "reload",
		Short: "Reload all or selected nodes in the Wazuh cluster (Wazuh 5.x)",
		RunE: func(cmd *cobra.Command, args []string) error {
			prompt := "Reload ALL nodes in the Wazuh cluster?"
			if len(nodes) > 0 {
				prompt = fmt.Sprintf("Reload cluster nodes %v?", nodes)
			}
			ok, err := confirmAction(cmd, prompt, yes)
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
			resp, err := client.ReloadCluster(cmd.Context(), nodes)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringSliceVar(&nodes, "nodes", nil, "node name(s) to reload (default: all)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func clusterNodesTable(data *wasabi.AllItemsResponseClusterNodes) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"NAME", "TYPE", "IP", "VERSION"},
	}
	if data == nil {
		return tbl
	}
	for _, n := range data.GetAffectedItems() {
		tbl.Rows = append(tbl.Rows, []string{
			n.GetName(),
			n.GetType(),
			n.GetIp(),
			n.GetVersion(),
		})
	}
	return tbl
}
