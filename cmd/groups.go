package cmd

import (
	"fmt"
	"strconv"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/adversitydotdev/wazctl/internal/printers"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newGroupsCmd(app *App) *cobra.Command {
	groupsCmd := &cobra.Command{
		Use:     "groups",
		Aliases: []string{"group"},
		Short:   "Manage Wazuh agent groups and centralized agent.conf",
	}
	groupsCmd.AddCommand(
		newGroupsListCmd(app),
		newGroupsCreateCmd(app),
		newGroupsDeleteCmd(app),
		newGroupsAgentsCmd(app),
		newGroupsAssignCmd(app),
		newGroupsUnassignCmd(app),
		newGroupsConfigCmd(app),
	)
	return groupsCmd
}

func newGroupsListCmd(app *App) *cobra.Command {
	var opts actions.ListGroupsOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List agent groups",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListGroups(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, groupsTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringSliceVar(&opts.GroupsList, "groups", nil, "filter by group name(s)")
	return cmd
}

func newGroupsCreateCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "create <group-id>",
		Short: "Create a new agent group",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.CreateGroup(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}
}

func newGroupsDeleteCmd(app *App) *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <group-id...>",
		Aliases: []string{"rm"},
		Short:   "Delete one or more agent groups",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := confirmAction(cmd, fmt.Sprintf("Delete agent groups %v?", args), yes)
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
			resp, err := client.DeleteGroups(cmd.Context(), args)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func newGroupsAgentsCmd(app *App) *cobra.Command {
	var opts actions.ListAgentsOptions

	cmd := &cobra.Command{
		Use:   "agents <group-id>",
		Short: "List agents belonging to a group",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListGroupAgents(cmd.Context(), args[0], opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, agentsTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringSliceVar(&opts.Status, "status", nil, "filter by agent status")
	return cmd
}

func newGroupsAssignCmd(app *App) *cobra.Command {
	var forceSingle bool

	cmd := &cobra.Command{
		Use:   "assign <group-id> <agent-id...>",
		Short: "Assign one or more agents to a group",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.AssignAgentsToGroup(cmd.Context(), args[0], args[1:], forceSingle)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVar(&forceSingle, "force-single-group", false, "replace any existing groups on the agent(s)")
	return cmd
}

func newGroupsUnassignCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "unassign <group-id> <agent-id...>",
		Short: "Remove one or more agents from a group",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.RemoveAgentsFromGroup(cmd.Context(), args[0], args[1:])
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}
}

func newGroupsConfigCmd(app *App) *cobra.Command {
	cfgCmd := &cobra.Command{
		Use:   "config",
		Short: "Read or update a group's centralized agent.conf",
	}
	cfgCmd.AddCommand(
		newGroupsConfigGetCmd(app),
		newGroupsConfigPutCmd(app),
	)
	return cfgCmd
}

func newGroupsConfigGetCmd(app *App) *cobra.Command {
	var raw bool

	cmd := &cobra.Command{
		Use:   "get <group-id>",
		Short: "Fetch a group's agent.conf configuration",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.GetGroupConfig(cmd.Context(), args[0], raw)
			if err != nil {
				return err
			}
			return writeRawOrStructured(app, cmd, data, raw)
		},
	}

	cmd.Flags().BoolVar(&raw, "raw", false, "output raw agent.conf XML")
	return cmd
}

func newGroupsConfigPutCmd(app *App) *cobra.Command {
	var filePath string

	cmd := &cobra.Command{
		Use:   "put <group-id>",
		Short: "Upload a group's agent.conf XML configuration",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			content, err := readInputBytes(cmd, filePath)
			if err != nil {
				return err
			}
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.PutGroupConfig(cmd.Context(), args[0], content)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "local agent.conf XML file to upload (use - for stdin)")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func groupsTable(data *wasabi.AllItemsResponseGroups) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"NAME", "AGENTS", "CONFIG_SUM", "MERGED_SUM"},
	}
	if data == nil {
		return tbl
	}
	for _, g := range data.GetAffectedItems() {
		tbl.Rows = append(tbl.Rows, []string{
			g.GetName(),
			strconv.Itoa(int(g.GetCount())),
			g.GetConfigSum(),
			g.GetMergedSum(),
		})
	}
	return tbl
}
