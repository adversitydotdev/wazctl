package cmd

import (
	"fmt"
	"strconv"
	"strings"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/adversitydotdev/wazctl/internal/printers"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newAgentsCmd(app *App) *cobra.Command {
	agentsCmd := &cobra.Command{
		Use:     "agents",
		Aliases: []string{"agent"},
		Short:   "Manage Wazuh agents",
	}

	agentsCmd.AddCommand(
		newAgentsListCmd(app),
		newAgentsSummaryCmd(app),
		newAgentsOutdatedCmd(app),
		newAgentsUpgradeStatusCmd(app),
		newAgentsAddCmd(app),
		newAgentsKeyCmd(app),
		newAgentsRemoveCmd(app),
		newAgentsReconnectCmd(app),
		newAgentsRestartCmd(app),
		newAgentsUpgradeCmd(app),
	)
	return agentsCmd
}

func newAgentsListCmd(app *App) *cobra.Command {
	var opts actions.ListAgentsOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List agents enrolled in the Wazuh manager",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}

			data, err := client.ListAgents(cmd.Context(), opts)
			if err != nil {
				return err
			}

			return app.print(cmd, data, agentsTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	f := cmd.Flags()
	f.StringSliceVar(&opts.Status, "status", nil, "filter by agent status (e.g. active,disconnected,never_connected,pending)")
	f.StringVar(&opts.Group, "group", "", "filter by agent group")
	return cmd
}

func newAgentsSummaryCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "summary",
		Short: "Show fleet agent connection, config sync, and OS summary",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			summary, err := client.GetAgentsSummary(cmd.Context())
			if err != nil {
				return err
			}
			return app.print(cmd, summary, agentsSummaryTable(summary))
		},
	}
}

func newAgentsOutdatedCmd(app *App) *cobra.Command {
	var q actions.QueryOptions

	cmd := &cobra.Command{
		Use:   "outdated",
		Short: "List agents running a Wazuh version older than the manager",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListOutdatedAgents(cmd.Context(), q)
			if err != nil {
				return err
			}
			return app.print(cmd, data, agentsTable(data))
		},
	}

	bindQueryFlags(cmd, &q)
	return cmd
}

func newAgentsUpgradeStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "upgrade-status [agent-id...]",
		Short: "Check WPK upgrade task results for agents",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.GetAgentsUpgradeStatus(cmd.Context(), args)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}
}

func newAgentsAddCmd(app *App) *cobra.Command {
	var opts actions.AddAgentOptions

	cmd := &cobra.Command{
		Use:   "add",
		Short: "Register a new agent in the Wazuh manager",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.AddAgent(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVarP(&opts.Name, "name", "n", "", "agent name (required)")
	cmd.Flags().StringVar(&opts.IP, "ip", "", "agent IP, CIDR, or ANY (optional)")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newAgentsKeyCmd(app *App) *cobra.Command {
	var raw bool

	cmd := &cobra.Command{
		Use:   "key <agent-id>",
		Short: "Fetch the registration key for an agent",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.GetAgentKey(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if raw && resp.Data != nil && len(resp.Data.GetAffectedItems()) > 0 {
				fmt.Fprintln(cmd.OutOrStdout(), resp.Data.GetAffectedItems()[0].GetKey())
				return nil
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVar(&raw, "raw", false, "print only the raw base64 registration key")
	return cmd
}

func newAgentsRemoveCmd(app *App) *cobra.Command {
	var (
		all       bool
		yes       bool
		status    []string
		olderThan string
		purge     bool
		q         string
	)

	cmd := &cobra.Command{
		Use:     "remove [agent-id...]",
		Aliases: []string{"delete", "rm"},
		Short:   "Remove agents by ID, or matching filters with --all",
		Args:    requireIDsOrAll,
		RunE: func(cmd *cobra.Command, args []string) error {
			prompt := fmt.Sprintf("Remove agents %v?", args)
			if all {
				prompt = "Remove ALL matching Wazuh agents?"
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
			resp, err := client.RemoveAgents(cmd.Context(), actions.RemoveAgentsOptions{
				AgentIDs:  args,
				Status:    status,
				OlderThan: olderThan,
				Purge:     purge,
				Q:         q,
			})
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	f := cmd.Flags()
	f.BoolVar(&all, "all", false, "target all agents matching filters")
	f.StringSliceVar(&status, "status", []string{"all"}, "status filter (e.g. disconnected,never_connected,all)")
	f.StringVar(&olderThan, "older-than", "", "only remove agents disconnected longer than this duration (e.g. 7d, 12h)")
	f.BoolVar(&purge, "purge", false, "permanently remove agent from the key store")
	f.StringVar(&q, "q", "", "Wazuh query filter expression")
	f.BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func newAgentsReconnectCmd(app *App) *cobra.Command {
	var (
		all bool
		yes bool
	)

	cmd := &cobra.Command{
		Use:   "reconnect [agent-id...]",
		Short: "Force agents to reconnect to the manager",
		Args:  requireIDsOrAll,
		RunE: func(cmd *cobra.Command, args []string) error {
			if all {
				ok, err := confirmAction(cmd, "Force reconnect on ALL enrolled Wazuh agents?", yes)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("aborted")
				}
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.ReconnectAgents(cmd.Context(), args)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVar(&all, "all", false, "reconnect all agents")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func newAgentsRestartCmd(app *App) *cobra.Command {
	var (
		all   bool
		group string
		node  string
		yes   bool
	)

	cmd := &cobra.Command{
		Use:   "restart [agent-id...]",
		Short: "Restart agents by ID, --group, --node, or --all",
		Args: func(cmd *cobra.Command, args []string) error {
			targets := 0
			if len(args) > 0 {
				targets++
			}
			if all {
				targets++
			}
			if group != "" {
				targets++
			}
			if node != "" {
				targets++
			}
			if targets == 0 {
				return fmt.Errorf("pass one or more agent IDs, --group, --node, or --all")
			}
			if targets > 1 {
				return fmt.Errorf("specify only one of agent IDs, --group, --node, or --all")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if all {
				ok, err := confirmAction(cmd, "Restart ALL enrolled Wazuh agents?", yes)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("aborted")
				}
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}

			switch {
			case group != "":
				resp, err := client.RestartAgentsByGroup(cmd.Context(), group)
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)
			case node != "":
				resp, err := client.RestartAgentsByNode(cmd.Context(), node)
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)
			default:
				resp, err := client.RestartAgents(cmd.Context(), args)
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)
			}
		},
	}

	cmd.Flags().BoolVar(&all, "all", false, "restart all agents")
	cmd.Flags().StringVar(&group, "group", "", "restart all agents in the specified group")
	cmd.Flags().StringVar(&node, "node", "", "restart all agents reporting to the specified cluster node")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func newAgentsUpgradeCmd(app *App) *cobra.Command {
	var (
		all     bool
		yes     bool
		version string
		force   bool
	)

	cmd := &cobra.Command{
		Use:   "upgrade [agent-id...]",
		Short: "Upgrade agents by ID, or all agents with --all",
		Args:  requireIDsOrAll,
		RunE: func(cmd *cobra.Command, args []string) error {
			if all {
				ok, err := confirmAction(cmd, "Upgrade ALL enrolled Wazuh agents?", yes)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("aborted")
				}
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}

			resp, err := client.UpgradeAgents(cmd.Context(), actions.UpgradeAgentsOptions{
				AgentIDs: args,
				Version:  version,
				Force:    force,
			})
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVar(&all, "all", false, "upgrade all agents")
	cmd.Flags().StringVar(&version, "version", "", "target agent version (default: latest)")
	cmd.Flags().BoolVar(&force, "force", false, "force upgrade even if already at target version")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

// requireIDsOrAll guards against accidentally targeting every agent: the
// API treats an empty agent list as "all".
func requireIDsOrAll(cmd *cobra.Command, args []string) error {
	all, _ := cmd.Flags().GetBool("all")
	switch {
	case all && len(args) > 0:
		return fmt.Errorf("pass agent IDs or --all, not both")
	case !all && len(args) == 0:
		return fmt.Errorf("pass one or more agent IDs, or --all to target every agent")
	}
	return nil
}

func agentsTable(data *wasabi.AllItemsResponseAgents) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"ID", "NAME", "IP", "STATUS", "VERSION", "GROUPS"},
	}
	if data == nil {
		return tbl
	}
	for _, a := range data.GetAffectedItems() {
		tbl.Rows = append(tbl.Rows, []string{
			a.GetId(),
			a.GetName(),
			a.GetIp(),
			string(a.GetStatus()),
			a.GetVersion(),
			strings.Join(a.GetGroup(), ","),
		})
	}
	return tbl
}

func agentsSummaryTable(summary *actions.AgentsSummary) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"METRIC", "COUNT"},
	}
	if summary == nil || summary.Status == nil {
		return tbl
	}
	if summary.Status.Connection != nil {
		c := summary.Status.Connection
		tbl.Rows = append(tbl.Rows,
			[]string{"total", strconv.Itoa(int(c.GetTotal()))},
			[]string{"active", strconv.Itoa(int(c.GetActive()))},
			[]string{"disconnected", strconv.Itoa(int(c.GetDisconnected()))},
			[]string{"never_connected", strconv.Itoa(int(c.GetNeverConnected()))},
			[]string{"pending", strconv.Itoa(int(c.GetPending()))},
		)
	}
	if summary.Status.Configuration != nil {
		cfg := summary.Status.Configuration
		tbl.Rows = append(tbl.Rows,
			[]string{"config_synced", strconv.Itoa(int(cfg.GetSynced()))},
			[]string{"config_not_synced", strconv.Itoa(int(cfg.GetNotSynced()))},
		)
	}
	return tbl
}
