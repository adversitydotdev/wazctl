package cmd

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	apiv5 "github.com/adversitydotdev/wasabi/v5"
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
		newAgentsReloadCmd(app),
		newAgentsScanCmd(app),
		newAgentsTokensCmd(app),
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
	var (
		methodStr            string
		name                 string
		ip                   string
		targetOS             string
		arch                 string
		manager              string
		agentVersion         string
		groups               []string
		registrationPassword string
		raw                  bool
	)

	cmd := &cobra.Command{
		Use:   "add",
		Short: "Enroll a new agent (API pre-registration or deploy one-liner)",
		Long: `Enroll a new Wazuh agent using one of two methods selected via --method:

  api (default)
      Pre-registers the agent on the Wazuh manager via POST /agents and returns
      its assigned ID and base64 client.keys registration key. Import the key on
      the endpoint with 'manage_agents -i <key>' (no wazuh-authd / port 1515
      required).

  deploy
      Generates a Wazuh Dashboard-style one-liner install command for the target
      OS/architecture that installs wazuh-agent and auto-enrolls it via
      wazuh-authd (port 1515). Manager host and agent version default from your
      wazctl config and live manager API, or pass --manager and --version to
      generate commands offline.`,
		Example: `  # Pre-register an agent via the manager API (returns ID, base64 key, and import command)
  wazctl agents add --name web-prod-01
  wazctl agents add --name db-prod-01 --ip 10.20.30.40 -o json

  # Generate a Dashboard-style all-in-one install + auto-enrollment command
  wazctl agents add --method deploy --os macos --name test1
  wazctl agents add --method deploy --os macos --name test1 --raw
  wazctl agents add --method deploy --os deb --arch amd64 --name web-01 --group linux,prod
  wazctl agents add --method deploy --os windows --manager 10.0.0.5 --version 4.12.0 --raw`,
		RunE: func(cmd *cobra.Command, args []string) error {
			method, err := actions.ParseAgentEnrollMethod(methodStr)
			if err != nil {
				return err
			}

			switch method {
			case actions.AgentEnrollMethodAPI:
				for _, deployFlag := range []string{"os", "arch", "manager", "version", "group", "registration-password"} {
					if cmd.Flags().Changed(deployFlag) {
						return fmt.Errorf("--%s is only supported with --method deploy", deployFlag)
					}
				}
				if strings.TrimSpace(name) == "" {
					return fmt.Errorf("--name is required when using --method api")
				}

				client, err := app.wazuhClient(cmd)
				if err != nil {
					return err
				}
				resp, err := client.AddAgent(cmd.Context(), actions.AddAgentOptions{
					Name: name,
					IP:   ip,
				})
				if err != nil {
					return err
				}
				if raw && resp != nil && resp.Data != nil {
					fmt.Fprintln(cmd.OutOrStdout(), resp.Data.GetKey())
					return nil
				}
				return app.print(cmd, resp, agentAddAPITable(name, resp))

			case actions.AgentEnrollMethodDeploy:
				if cmd.Flags().Changed("ip") {
					return fmt.Errorf("--ip is only supported with --method api (pre-registration)")
				}
				if strings.TrimSpace(targetOS) == "" {
					return fmt.Errorf("--os is required when using --method deploy (supported: deb, rpm, macos, windows)")
				}
				resolvedManager, resolvedVersion, err := app.resolveDeployManagerAndVersion(cmd, manager, agentVersion)
				if err != nil {
					return err
				}
				plan, err := actions.BuildAgentDeployPlan(actions.AgentDeployOptions{
					OS:                   targetOS,
					Arch:                 arch,
					Version:              resolvedVersion,
					Manager:              resolvedManager,
					Name:                 name,
					Groups:               groups,
					RegistrationPassword: registrationPassword,
				})
				if err != nil {
					return err
				}
				if raw {
					fmt.Fprintln(cmd.OutOrStdout(), plan.Command)
					return nil
				}
				return app.print(cmd, plan, agentDeployTable(plan))

			default:
				return fmt.Errorf("unsupported enrollment method %q", method)
			}
		},
	}

	f := cmd.Flags()
	f.StringVar(&methodStr, "method", string(actions.AgentEnrollMethodAPI), "enrollment method: api (pre-register via POST /agents) or deploy (generate install + auto-enrollment command)")
	f.StringVarP(&name, "name", "n", "", "agent name (required for --method api; optional for --method deploy)")
	f.StringVar(&ip, "ip", "", "agent IP, CIDR, or ANY (--method api only)")
	f.StringVar(&targetOS, "os", "", "target OS/package format for --method deploy: deb, rpm, macos, windows")
	f.StringVar(&arch, "arch", "", "target CPU architecture for --method deploy (default per OS: amd64, x86_64, arm64)")
	f.StringVar(&manager, "manager", "", "Wazuh manager address for WAZUH_MANAGER (--method deploy; defaults to configured endpoint)")
	f.StringVar(&agentVersion, "version", "", "Wazuh agent version for --method deploy (defaults to live manager version, or built-in fallback)")
	f.StringSliceVar(&groups, "group", nil, "agent group(s) for WAZUH_AGENT_GROUP (--method deploy; comma-separated or repeatable)")
	f.StringVar(&registrationPassword, "registration-password", "", "enrollment password for WAZUH_REGISTRATION_PASSWORD (--method deploy)")
	f.BoolVar(&raw, "raw", false, "print only the raw output (install command for --method deploy, base64 key for --method api)")
	return cmd
}

func (a *App) resolveDeployManagerAndVersion(cmd *cobra.Command, managerOverride, versionOverride string) (string, string, error) {
	manager := strings.TrimSpace(managerOverride)
	ver := strings.TrimSpace(versionOverride)

	if manager != "" && ver != "" {
		return manager, ver, nil
	}

	cfg, cfgErr := a.LoadConfig(a.ConfigPath)
	if manager == "" {
		if cfgErr != nil {
			return "", "", fmt.Errorf("resolving manager address: %w (or pass --manager explicitly)", cfgErr)
		}
		if cfg == nil || strings.TrimSpace(cfg.WazuhInstanceConfigurations.Endpoint) == "" {
			return "", "", fmt.Errorf("no Wazuh manager endpoint configured (pass --manager or configure wazuh_instance.endpoint)")
		}
		manager = strings.TrimSpace(cfg.WazuhInstanceConfigurations.Endpoint)
	}

	if ver == "" {
		if cfgErr == nil && cfg != nil && strings.TrimSpace(cfg.WazuhInstanceConfigurations.Endpoint) != "" {
			clientOpts := a.clientOptions(cmd)
			clientOpts.SkipVersionCheck = true
			if client, err := a.NewWazuhClient(cmd.Context(), cfg, clientOpts); err == nil {
				if info, err := client.GetServerInfo(cmd.Context()); err == nil && strings.TrimSpace(info.GetApiVersion()) != "" {
					ver = strings.TrimSpace(info.GetApiVersion())
					if !a.SkipVersionCheck {
						if w := actions.CompatibilityWarning(ver); w != "" {
							fmt.Fprintln(cmd.ErrOrStderr(), "warning:", w)
						}
					}
				} else if err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not query Wazuh manager version (%v); falling back to %s\n", err, actions.SupportedWazuhVersion)
				}
			} else {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not connect to Wazuh manager to detect version (%v); falling back to %s\n", err, actions.SupportedWazuhVersion)
			}
		} else if a.Verbose {
			fmt.Fprintf(cmd.ErrOrStderr(), "no wazctl config loaded; defaulting agent version to %s\n", actions.SupportedWazuhVersion)
		}
		if ver == "" {
			ver = actions.SupportedWazuhVersion
		}
	}

	return manager, ver, nil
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

func newAgentsReloadCmd(app *App) *cobra.Command {
	var (
		all   bool
		group string
		yes   bool
	)

	cmd := &cobra.Command{
		Use:   "reload [agent-id...]",
		Short: "Reload agents by ID, --group, or --all (Wazuh 5.x)",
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
			if targets == 0 {
				return fmt.Errorf("pass one or more agent IDs, --group, or --all")
			}
			if targets > 1 {
				return fmt.Errorf("specify only one of agent IDs, --group, or --all")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if all {
				ok, err := confirmAction(cmd, "Reload ALL enrolled Wazuh agents?", yes)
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

			if group != "" {
				resp, err := client.ReloadAgentsByGroup(cmd.Context(), group)
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)
			}

			resp, err := client.ReloadAgents(cmd.Context(), args)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVar(&all, "all", false, "reload all agents")
	cmd.Flags().StringVar(&group, "group", "", "reload all agents in the specified group")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func newAgentsScanCmd(app *App) *cobra.Command {
	var all bool

	cmd := &cobra.Command{
		Use:   "scan [agent-id...]",
		Short: "Trigger an on-demand vulnerability scan on agents (Wazuh 5.x)",
		Args:  requireIDsOrAll,
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.ScanAgentsVulnerability(cmd.Context(), args)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVar(&all, "all", false, "scan all agents")
	return cmd
}

func newAgentsTokensCmd(app *App) *cobra.Command {
	tokensCmd := &cobra.Command{
		Use:     "tokens",
		Aliases: []string{"token"},
		Short:   "Manage agent enrollment tokens (Wazuh 5.x)",
	}
	tokensCmd.AddCommand(
		newAgentsTokensListCmd(app),
		newAgentsTokensCreateCmd(app),
		newAgentsTokensRevokeCmd(app),
	)
	return tokensCmd
}

func newAgentsTokensListCmd(app *App) *cobra.Command {
	var q actions.QueryOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List agent enrollment tokens (Wazuh 5.x)",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListEnrollmentTokens(cmd.Context(), q)
			if err != nil {
				return err
			}
			return app.print(cmd, data, enrollmentTokensTable(data))
		},
	}

	bindQueryFlags(cmd, &q)
	return cmd
}

func newAgentsTokensCreateCmd(app *App) *cobra.Command {
	var (
		opts actions.CreateEnrollmentTokenOptions
		raw  bool
	)

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Mint a new agent enrollment token (Wazuh 5.x)",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.CreateEnrollmentToken(cmd.Context(), opts)
			if err != nil {
				return err
			}
			if raw && resp != nil && resp.Data != nil {
				fmt.Fprintln(cmd.OutOrStdout(), resp.Data.GetToken())
				return nil
			}
			return app.print(cmd, resp, enrollmentTokenCreatedTable(resp))
		},
	}

	f := cmd.Flags()
	f.StringVar(&opts.Address, "address", "", "manager DNS name or IP present in the remoted TLS certificate (required)")
	f.Int32Var(&opts.Port, "port", 0, "override listener port written into the token")
	f.StringVar(&opts.Prefix, "prefix", "", "override URL prefix written into the token")
	f.StringVar(&opts.TTL, "ttl", "", "token lifetime (e.g. 12h, 7d, 3600)")
	f.Int64Var(&opts.MaxUses, "max-uses", 0, "maximum enrollments allowed (0 = unlimited)")
	f.StringVar(&opts.Description, "description", "", "free-text label shown when listing tokens")
	f.BoolVar(&opts.EmbedCA, "embed-ca", false, "embed the CA certificate inside the token instead of its pin")
	f.BoolVar(&opts.NoCredential, "no-credential", false, "mint an address-and-pin-only token without an enrollment secret")
	f.BoolVar(&raw, "raw", false, "print only the raw enrollment token string")
	_ = cmd.MarkFlagRequired("address")
	return cmd
}

func newAgentsTokensRevokeCmd(app *App) *cobra.Command {
	var (
		tokenID string
		all     bool
		status  string
		yes     bool
	)

	cmd := &cobra.Command{
		Use:     "revoke [token-id]",
		Aliases: []string{"delete", "rm"},
		Short:   "Revoke an agent enrollment token by ID, or all tokens with --all (Wazuh 5.x)",
		Long: `Revoke a Wazuh 5.x enrollment token by ID, or bulk-revoke tokens with --all.

Because Wazuh enrollment token IDs are base64url strings, they may begin with
'-'. Pass --id <token-id> or separate positional arguments with '--' (for
example: wazctl agents tokens revoke -- -abc123...) to avoid flag parsing.`,
		Args: func(cmd *cobra.Command, args []string) error {
			hasID := strings.TrimSpace(tokenID) != ""
			switch {
			case all && (len(args) > 0 || hasID):
				return fmt.Errorf("pass a token ID or --all, not both")
			case hasID && len(args) > 0:
				return fmt.Errorf("pass either --id or a positional token ID, not both")
			case !all && !hasID && len(args) != 1:
				return fmt.Errorf("pass a single token ID (or --id), or --all to revoke matching tokens")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.TrimSpace(tokenID)
			if id == "" && len(args) == 1 {
				id = args[0]
			}
			prompt := ""
			if all {
				prompt = "Revoke ALL matching enrollment tokens?"
			} else {
				prompt = fmt.Sprintf("Revoke enrollment token %s?", id)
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
			if all {
				resp, err := client.RevokeEnrollmentTokens(cmd.Context(), status)
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)
			}
			resp, err := client.RevokeEnrollmentToken(cmd.Context(), id)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVar(&tokenID, "id", "", "enrollment token ID to revoke (safe for IDs starting with '-')")
	cmd.Flags().BoolVar(&all, "all", false, "revoke all tokens matching --status")
	cmd.Flags().StringVar(&status, "status", "", "filter bulk revocation by token status (e.g. active, expired, revoked)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func enrollmentTokensTable(data *apiv5.AllItemsResponseEnrollmentTokens) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"ID", "ADDRESS", "USES", "MAX_USES", "REVOKED", "EXPIRES", "DESCRIPTION"},
	}
	if data == nil {
		return tbl
	}
	for _, tok := range data.GetAffectedItems() {
		expires := ""
		if tok.Expires != nil {
			expires = tok.Expires.Format(time.RFC3339)
		}
		maxUses := "unlimited"
		if tok.GetMaxUses() > 0 {
			maxUses = strconv.Itoa(int(tok.GetMaxUses()))
		}
		tbl.Rows = append(tbl.Rows, []string{
			tok.GetId(),
			tok.GetAddress(),
			strconv.Itoa(int(tok.GetUses())),
			maxUses,
			strconv.FormatBool(tok.GetRevoked()),
			expires,
			tok.GetDescription(),
		})
	}
	return tbl
}

func enrollmentTokenCreatedTable(resp *apiv5.ApiControllersAgentControllerCreateEnrollmentToken200Response) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"FIELD", "VALUE"},
	}
	if resp == nil || resp.Data == nil {
		return tbl
	}
	d := resp.Data
	tbl.Rows = append(tbl.Rows,
		[]string{"id", d.GetId()},
		[]string{"address", d.GetAddress()},
		[]string{"expires", d.GetExpires().Format(time.RFC3339)},
		[]string{"token", d.GetToken()},
	)
	if pin := d.GetPinHex(); pin != "" {
		tbl.Rows = append(tbl.Rows, []string{"pin_hex", pin})
	}
	return tbl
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

func agentAddAPITable(name string, resp *wasabi.ApiControllersAgentControllerAddAgent200Response) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"FIELD", "VALUE"},
	}
	if resp == nil || resp.Data == nil {
		return tbl
	}
	key := resp.Data.GetKey()
	tbl.Rows = append(tbl.Rows,
		[]string{"method", string(actions.AgentEnrollMethodAPI)},
		[]string{"id", resp.Data.GetId()},
		[]string{"name", name},
		[]string{"key", key},
		[]string{"import_cmd", fmt.Sprintf("sudo /var/ossec/bin/manage_agents -i '%s'", key)},
	)
	return tbl
}

func agentDeployTable(plan *actions.AgentDeployPlan) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"FIELD", "VALUE"},
	}
	if plan == nil {
		return tbl
	}
	tbl.Rows = append(tbl.Rows,
		[]string{"method", plan.Method},
		[]string{"os", plan.OS},
		[]string{"arch", plan.Arch},
		[]string{"version", plan.Version},
		[]string{"manager", plan.Manager},
	)
	if plan.Name != "" {
		tbl.Rows = append(tbl.Rows, []string{"name", plan.Name})
	}
	if plan.Groups != "" {
		tbl.Rows = append(tbl.Rows, []string{"groups", plan.Groups})
	}
	tbl.Rows = append(tbl.Rows,
		[]string{"package_url", plan.PackageURL},
		[]string{"command", plan.Command},
		[]string{"start_command", plan.StartCommand},
	)
	return tbl
}
