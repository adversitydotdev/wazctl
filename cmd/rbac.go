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

func newRBACCmd(app *App) *cobra.Command {
	rbacCmd := &cobra.Command{
		Use:   "rbac",
		Short: "Manage Wazuh RBAC roles and policies",
	}
	rbacCmd.AddCommand(
		newRBACRolesCmd(app),
		newRBACPoliciesCmd(app),
	)
	return rbacCmd
}

func newRBACRolesCmd(app *App) *cobra.Command {
	rolesCmd := &cobra.Command{
		Use:     "roles",
		Aliases: []string{"role"},
		Short:   "Manage Wazuh RBAC roles",
	}
	rolesCmd.AddCommand(
		newRBACRolesListCmd(app),
		newRBACRolesCreateCmd(app),
		newRBACRolesDeleteCmd(app),
		newRBACRolePolicyCmd(app),
	)
	return rolesCmd
}

func newRBACRolesListCmd(app *App) *cobra.Command {
	var opts actions.ListRBACOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List RBAC roles",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListRoles(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, rolesTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringSliceVar(&opts.IDs, "ids", nil, "filter by role ID(s)")
	return cmd
}

func newRBACRolesCreateCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "create <name>",
		Short: "Create a new RBAC role",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.CreateRole(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}
}

func newRBACRolesDeleteCmd(app *App) *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <role-id...>",
		Aliases: []string{"rm"},
		Short:   "Delete one or more RBAC roles by ID",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := confirmAction(cmd, fmt.Sprintf("Delete RBAC roles %v?", args), yes)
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
			resp, err := client.DeleteRoles(cmd.Context(), args)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func newRBACRolePolicyCmd(app *App) *cobra.Command {
	polCmd := &cobra.Command{
		Use:   "policy",
		Short: "Attach or detach policies on an RBAC role",
	}

	polCmd.AddCommand(
		&cobra.Command{
			Use:   "assign <role-id> <policy-id...>",
			Short: "Attach one or more policies to a role",
			Args:  cobra.MinimumNArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				client, err := app.wazuhClient(cmd)
				if err != nil {
					return err
				}
				resp, err := client.AssignRolePolicies(cmd.Context(), args[0], args[1:])
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)
			},
		},
		&cobra.Command{
			Use:   "remove <role-id> <policy-id...>",
			Short: "Detach one or more policies from a role",
			Args:  cobra.MinimumNArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				client, err := app.wazuhClient(cmd)
				if err != nil {
					return err
				}
				resp, err := client.RemoveRolePolicies(cmd.Context(), args[0], args[1:])
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)
			},
		},
	)
	return polCmd
}

func newRBACPoliciesCmd(app *App) *cobra.Command {
	policiesCmd := &cobra.Command{
		Use:     "policies",
		Aliases: []string{"policy"},
		Short:   "Manage Wazuh RBAC policies",
	}
	policiesCmd.AddCommand(
		newRBACPoliciesListCmd(app),
		newRBACPoliciesCreateCmd(app),
		newRBACPoliciesDeleteCmd(app),
	)
	return policiesCmd
}

func newRBACPoliciesListCmd(app *App) *cobra.Command {
	var opts actions.ListRBACOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List RBAC policies",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListPolicies(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, policiesTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringSliceVar(&opts.IDs, "ids", nil, "filter by policy ID(s)")
	return cmd
}

func newRBACPoliciesCreateCmd(app *App) *cobra.Command {
	var opts actions.CreatePolicyOptions

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new RBAC policy",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.CreatePolicy(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	f := cmd.Flags()
	f.StringVar(&opts.Name, "name", "", "policy name (required)")
	f.StringSliceVar(&opts.Actions, "actions", nil, "RBAC action(s) (e.g. agent:read,agent:restart)")
	f.StringSliceVar(&opts.Resources, "resources", nil, "RBAC resource(s) (e.g. agent:id:*)")
	f.StringVar(&opts.Effect, "effect", "allow", "policy effect: allow or deny")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("actions")
	_ = cmd.MarkFlagRequired("resources")
	return cmd
}

func newRBACPoliciesDeleteCmd(app *App) *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <policy-id...>",
		Aliases: []string{"rm"},
		Short:   "Delete one or more RBAC policies by ID",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := confirmAction(cmd, fmt.Sprintf("Delete RBAC policies %v?", args), yes)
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
			resp, err := client.DeletePolicies(cmd.Context(), args)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func rolesTable(data *wasabi.AllItemsResponseRoles) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"ID", "NAME"},
	}
	if data == nil {
		return tbl
	}
	for _, r := range data.GetAffectedItems() {
		tbl.Rows = append(tbl.Rows, []string{
			strconv.Itoa(int(r.GetId())),
			r.GetName(),
		})
	}
	return tbl
}

func policiesTable(data *wasabi.AllItemsResponsePolicies) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"ID", "NAME", "EFFECT", "ACTIONS", "RESOURCES"},
	}
	if data == nil {
		return tbl
	}
	for _, item := range data.GetAffectedItems() {
		if item.PoliciesResponse == nil {
			continue
		}
		p := item.PoliciesResponse
		var effect, acts, res string
		if p.Policy != nil {
			effect = p.Policy.GetEffect()
			acts = strings.Join(p.Policy.GetActions(), ",")
			res = strings.Join(p.Policy.GetResources(), ",")
		}
		tbl.Rows = append(tbl.Rows, []string{
			strconv.Itoa(int(p.GetId())),
			p.GetName(),
			effect,
			acts,
			res,
		})
	}
	return tbl
}
