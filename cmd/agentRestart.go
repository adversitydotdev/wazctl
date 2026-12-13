package cmd

import (
	"fmt"

	"github.com/adversitydotdev/wazctl/internal/printers"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

var agentsRestartCmd = &cobra.Command{
	Use:   "restart [agent-id...]",
	Short: "restart agents by ID, or all agents with --all",
	Args:  requireIDsOrAll,
	Run: func(cmd *cobra.Command, args []string) {
		client, err := actions.WazctlClientFactory()
		if err != nil {
			printers.Fatal(err)
		}

		printers.PrintJsonFormattedOrError(client.RestartAgents(args))
	},
}

var agentsUpgradeCmd = &cobra.Command{
	Use:   "upgrade [agent-id...]",
	Short: "upgrade agents by ID, or all agents with --all",
	Args:  requireIDsOrAll,
	Run: func(cmd *cobra.Command, args []string) {
		version, _ := cmd.Flags().GetString("version")
		force, _ := cmd.Flags().GetBool("force")

		client, err := actions.WazctlClientFactory()
		if err != nil {
			printers.Fatal(err)
		}

		printers.PrintJsonFormattedOrError(client.UpgradeAgents(actions.UpgradeAgentsOptions{
			AgentIDs: args,
			Version:  version,
			Force:    force,
		}))
	},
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

func init() {
	agentsRestartCmd.Flags().Bool("all", false, "restart all agents")

	agentsUpgradeCmd.Flags().Bool("all", false, "upgrade all agents")
	agentsUpgradeCmd.Flags().String("version", "", "target agent version (default: latest)")
	agentsUpgradeCmd.Flags().Bool("force", false, "force upgrade even if already at target version")
}
