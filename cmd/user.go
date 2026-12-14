package cmd

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	wasabi "github.com/adversitydotdev/wasabi/v4"
	"github.com/adversitydotdev/wazctl/internal/printers"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newUserCmd(app *App) *cobra.Command {
	userCmd := &cobra.Command{
		Use:     "user",
		Aliases: []string{"users"},
		Short:   "Manage users in the Wazuh manager or indexer",
	}
	userCmd.AddCommand(
		newUserListCmd(app),
		newUserAddCmd(app),
		newUserUpdateCmd(app),
		newUserDeleteCmd(app),
		newUserWhoamiCmd(app),
		newUserRoleCmd(app),
	)
	return userCmd
}

func newUserListCmd(app *App) *cobra.Command {
	var opts actions.ListWazuhUsersOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List users in the Wazuh manager",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListWazuhUsers(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, usersTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringSliceVar(&opts.UserIDs, "ids", nil, "filter by user ID(s)")
	return cmd
}

func newUserAddCmd(app *App) *cobra.Command {
	var (
		username      string
		password      string
		passwordStdin bool
		component     string
		roles         []string
	)

	cmd := &cobra.Command{
		Use:   "add",
		Short: "Create a new user in Wazuh or the OpenSearch indexer",
		RunE: func(cmd *cobra.Command, args []string) error {
			pw, err := resolvePassword(cmd, password, passwordStdin)
			if err != nil {
				return err
			}

			switch strings.ToLower(strings.TrimSpace(component)) {
			case "wazuh":
				client, err := app.wazuhClient(cmd)
				if err != nil {
					return err
				}
				resp, err := client.CreateWazuhUser(cmd.Context(), actions.CreateWazuhUserOptions{
					Username: username,
					Password: pw,
				})
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)

			case "indexer":
				if len(roles) == 0 {
					return fmt.Errorf("no role provided: use -r/--role to define at least one backend role for the indexer user")
				}
				client, err := app.indexerClient(cmd)
				if err != nil {
					return err
				}
				resp, err := client.CreateIndexerUser(cmd.Context(), actions.CreateIndexerUserOptions{
					Username:     username,
					Password:     pw,
					BackendRoles: roles,
				})
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)

			default:
				return fmt.Errorf("component %q not recognized: must be one of [wazuh, indexer]", component)
			}
		},
	}

	f := cmd.Flags()
	f.StringVarP(&username, "username", "u", "", "username of the new user")
	f.StringVarP(&password, "password", "p", "", "password of the new user (prefer --password-stdin to avoid shell history exposure)")
	f.BoolVar(&passwordStdin, "password-stdin", false, "read the password from stdin")
	f.StringVarP(&component, "component", "c", "", "target component: wazuh or indexer")
	f.StringSliceVarP(&roles, "role", "r", nil, "indexer backend role(s) to assign (repeatable or comma-separated; required when component=indexer)")

	_ = cmd.MarkFlagRequired("username")
	_ = cmd.MarkFlagRequired("component")
	cmd.MarkFlagsMutuallyExclusive("password", "password-stdin")
	return cmd
}

func newUserUpdateCmd(app *App) *cobra.Command {
	var (
		password      string
		passwordStdin bool
	)

	cmd := &cobra.Command{
		Use:   "update <user-id>",
		Short: "Update a Wazuh user's password",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pw, err := resolvePassword(cmd, password, passwordStdin)
			if err != nil {
				return err
			}
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.UpdateWazuhUser(cmd.Context(), args[0], pw)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVarP(&password, "password", "p", "", "new password (prefer --password-stdin)")
	cmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the new password from stdin")
	cmd.MarkFlagsMutuallyExclusive("password", "password-stdin")
	return cmd
}

func newUserDeleteCmd(app *App) *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <user-id...>",
		Aliases: []string{"rm"},
		Short:   "Delete one or more Wazuh users by ID",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := confirmAction(cmd, fmt.Sprintf("Delete Wazuh users %v?", args), yes)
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
			resp, err := client.DeleteWazuhUsers(cmd.Context(), args)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func newUserWhoamiCmd(app *App) *cobra.Command {
	var includePolicies bool

	cmd := &cobra.Command{
		Use:   "whoami",
		Short: "Show the currently authenticated Wazuh user and optionally their RBAC policies",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			info, err := client.GetCurrentUser(cmd.Context(), includePolicies)
			if err != nil {
				return err
			}
			if includePolicies {
				return app.print(cmd, info, nil)
			}
			return app.print(cmd, info, currentUserTable(info))
		},
	}

	cmd.Flags().BoolVar(&includePolicies, "policies", false, "include effective RBAC policies")
	return cmd
}

func newUserRoleCmd(app *App) *cobra.Command {
	roleCmd := &cobra.Command{
		Use:   "role",
		Short: "Assign or remove RBAC roles on a Wazuh user",
	}

	roleCmd.AddCommand(
		&cobra.Command{
			Use:   "assign <user-id> <role-id...>",
			Short: "Assign one or more RBAC role IDs to a user",
			Args:  cobra.MinimumNArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				client, err := app.wazuhClient(cmd)
				if err != nil {
					return err
				}
				resp, err := client.AssignUserRoles(cmd.Context(), args[0], args[1:])
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)
			},
		},
		&cobra.Command{
			Use:   "remove <user-id> <role-id...>",
			Short: "Remove one or more RBAC role IDs from a user",
			Args:  cobra.MinimumNArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				client, err := app.wazuhClient(cmd)
				if err != nil {
					return err
				}
				resp, err := client.RemoveUserRoles(cmd.Context(), args[0], args[1:])
				if err != nil {
					return err
				}
				return app.print(cmd, resp, nil)
			},
		},
	)
	return roleCmd
}

func resolvePassword(cmd *cobra.Command, flagPassword string, fromStdin bool) (string, error) {
	if fromStdin {
		raw, err := io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return "", fmt.Errorf("reading password from stdin: %w", err)
		}
		pw := strings.TrimRight(string(raw), "\r\n")
		if pw == "" {
			return "", fmt.Errorf("password read from stdin is empty")
		}
		return pw, nil
	}
	if flagPassword == "" {
		return "", fmt.Errorf("password is required: pass --password-stdin or -p/--password")
	}
	return flagPassword, nil
}

func currentUserTable(info *actions.CurrentUserInfo) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"ID", "USERNAME", "ALLOW_RUN_AS", "ROLES"},
	}
	if info == nil {
		return tbl
	}
	for _, u := range info.Users {
		roleNames := make([]string, 0, len(u.Roles))
		for _, r := range u.Roles {
			if r.Name != "" {
				roleNames = append(roleNames, fmt.Sprintf("%s(%d)", r.Name, r.ID))
			} else {
				roleNames = append(roleNames, strconv.Itoa(int(r.ID)))
			}
		}
		tbl.Rows = append(tbl.Rows, []string{
			strconv.Itoa(int(u.ID)),
			u.Username,
			strconv.FormatBool(u.AllowRunAs),
			strings.Join(roleNames, ","),
		})
	}
	return tbl
}

func usersTable(data *wasabi.AllItemsResponseUsers) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"ID", "USERNAME", "ALLOW_RUN_AS", "ROLES"},
	}
	if data == nil {
		return tbl
	}
	for _, u := range data.GetAffectedItems() {
		roleStrs := make([]string, 0, len(u.GetRoles()))
		for _, r := range u.GetRoles() {
			roleStrs = append(roleStrs, strconv.Itoa(int(r)))
		}
		tbl.Rows = append(tbl.Rows, []string{
			strconv.Itoa(int(u.GetId())),
			u.GetUsername(),
			strconv.FormatBool(u.GetAllowRunAs()),
			strings.Join(roleStrs, ","),
		})
	}
	return tbl
}
