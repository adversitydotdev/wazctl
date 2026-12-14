package cmd

import (
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newTasksCmd(app *App) *cobra.Command {
	tasksCmd := &cobra.Command{
		Use:     "tasks",
		Aliases: []string{"task"},
		Short:   "Inspect Wazuh manager asynchronous tasks",
	}
	tasksCmd.AddCommand(newTasksListCmd(app))
	return tasksCmd
}

func newTasksListCmd(app *App) *cobra.Command {
	var opts actions.ListTasksOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List task statuses (e.g. agent WPK upgrades)",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.ListTasks(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	f := cmd.Flags()
	f.StringSliceVar(&opts.TasksList, "tasks", nil, "filter by task ID(s)")
	f.StringSliceVar(&opts.AgentsList, "agents", nil, "filter by agent ID(s)")
	f.StringVar(&opts.Command, "command", "", "filter by command name (e.g. upgrade, upgrade_custom)")
	f.StringVar(&opts.Node, "node", "", "filter by cluster node name")
	f.StringVar(&opts.Module, "module", "", "filter by module name (e.g. upgrade_module)")
	f.StringVar(&opts.Status, "status", "", "filter by task status (e.g. Done, In progress, Failed)")
	return cmd
}
