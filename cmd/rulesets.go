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

// --- Rules ---

func newRulesCmd(app *App) *cobra.Command {
	rulesCmd := &cobra.Command{
		Use:   "rules",
		Short: "Inspect and manage Wazuh detection rules",
	}
	rulesCmd.AddCommand(
		newRulesListCmd(app),
		newRulesFilesCmd(app),
		newRulesGetCmd(app),
		newRulesPutCmd(app),
		newRulesDeleteCmd(app),
	)
	return rulesCmd
}

func newRulesListCmd(app *App) *cobra.Command {
	var opts actions.ListRulesOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List loaded Wazuh rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListRules(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, rulesTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	f := cmd.Flags()
	f.Int32SliceVar(&opts.RuleIDs, "id", nil, "filter by rule ID(s)")
	f.StringVar(&opts.Status, "status", "", "filter by status (enabled, disabled, all)")
	f.StringVar(&opts.Group, "group", "", "filter by rule group")
	f.StringVar(&opts.Level, "level", "", "filter by rule level or range (e.g. 10 or 7-12)")
	f.StringSliceVar(&opts.Filename, "filename", nil, "filter by rule filename(s)")
	f.StringVar(&opts.RelativeDirname, "dir", "", "filter by relative directory")
	return cmd
}

func newRulesFilesCmd(app *App) *cobra.Command {
	var opts actions.RulesetFilesOptions

	cmd := &cobra.Command{
		Use:   "files",
		Short: "List Wazuh rule files",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListRuleFiles(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, ruleFilesTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringVar(&opts.Status, "status", "", "filter by status (enabled, disabled, all)")
	cmd.Flags().StringSliceVar(&opts.Filename, "filename", nil, "filter by filename(s)")
	cmd.Flags().StringVar(&opts.RelativeDirname, "dir", "", "filter by relative directory")
	return cmd
}

func newRulesGetCmd(app *App) *cobra.Command {
	var (
		dir string
		raw bool
	)

	cmd := &cobra.Command{
		Use:   "get <filename>",
		Short: "Fetch the contents of a rule file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.GetRuleFile(cmd.Context(), args[0], dir, raw)
			if err != nil {
				return err
			}
			return writeRawOrStructured(app, cmd, data, raw)
		},
	}

	cmd.Flags().StringVar(&dir, "dir", "", "relative directory path (e.g. etc/rules)")
	cmd.Flags().BoolVar(&raw, "raw", false, "output raw XML instead of JSON")
	return cmd
}

func newRulesPutCmd(app *App) *cobra.Command {
	var (
		filePath  string
		dir       string
		overwrite bool
	)

	cmd := &cobra.Command{
		Use:   "put <filename>",
		Short: "Upload a custom rule XML file to the Wazuh manager",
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
			resp, err := client.PutRuleFile(cmd.Context(), args[0], content, dir, overwrite)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "local XML file to upload (use - for stdin)")
	cmd.Flags().StringVar(&dir, "dir", "", "relative destination directory (default: etc/rules)")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "overwrite existing rule file")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newRulesDeleteCmd(app *App) *cobra.Command {
	var (
		dir string
		yes bool
	)

	cmd := &cobra.Command{
		Use:     "delete <filename>",
		Aliases: []string{"rm"},
		Short:   "Delete a custom rule file from the Wazuh manager",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := confirmAction(cmd, fmt.Sprintf("Delete rule file %q?", args[0]), yes)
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
			resp, err := client.DeleteRuleFile(cmd.Context(), args[0], dir)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVar(&dir, "dir", "", "relative directory path")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

// --- Decoders ---

func newDecodersCmd(app *App) *cobra.Command {
	decodersCmd := &cobra.Command{
		Use:     "decoders",
		Aliases: []string{"decoder"},
		Short:   "Inspect and manage Wazuh log decoders",
	}
	decodersCmd.AddCommand(
		newDecodersListCmd(app),
		newDecodersFilesCmd(app),
		newDecodersGetCmd(app),
		newDecodersPutCmd(app),
		newDecodersDeleteCmd(app),
	)
	return decodersCmd
}

func newDecodersListCmd(app *App) *cobra.Command {
	var opts actions.ListDecodersOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List loaded Wazuh decoders",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListDecoders(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, decodersTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	f := cmd.Flags()
	f.StringSliceVar(&opts.Names, "name", nil, "filter by decoder name(s)")
	f.StringVar(&opts.Status, "status", "", "filter by status (enabled, disabled, all)")
	f.StringSliceVar(&opts.Filename, "filename", nil, "filter by filename(s)")
	f.StringVar(&opts.RelativeDirname, "dir", "", "filter by relative directory")
	return cmd
}

func newDecodersFilesCmd(app *App) *cobra.Command {
	var opts actions.RulesetFilesOptions

	cmd := &cobra.Command{
		Use:   "files",
		Short: "List Wazuh decoder files",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListDecoderFiles(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, decoderFilesTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringVar(&opts.Status, "status", "", "filter by status (enabled, disabled, all)")
	cmd.Flags().StringSliceVar(&opts.Filename, "filename", nil, "filter by filename(s)")
	cmd.Flags().StringVar(&opts.RelativeDirname, "dir", "", "filter by relative directory")
	return cmd
}

func newDecodersGetCmd(app *App) *cobra.Command {
	var (
		dir string
		raw bool
	)

	cmd := &cobra.Command{
		Use:   "get <filename>",
		Short: "Fetch the contents of a decoder file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.GetDecoderFile(cmd.Context(), args[0], dir, raw)
			if err != nil {
				return err
			}
			return writeRawOrStructured(app, cmd, data, raw)
		},
	}

	cmd.Flags().StringVar(&dir, "dir", "", "relative directory path (e.g. etc/decoders)")
	cmd.Flags().BoolVar(&raw, "raw", false, "output raw XML instead of JSON")
	return cmd
}

func newDecodersPutCmd(app *App) *cobra.Command {
	var (
		filePath  string
		dir       string
		overwrite bool
	)

	cmd := &cobra.Command{
		Use:   "put <filename>",
		Short: "Upload a custom decoder XML file to the Wazuh manager",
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
			resp, err := client.PutDecoderFile(cmd.Context(), args[0], content, dir, overwrite)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "local XML file to upload (use - for stdin)")
	cmd.Flags().StringVar(&dir, "dir", "", "relative destination directory (default: etc/decoders)")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "overwrite existing decoder file")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newDecodersDeleteCmd(app *App) *cobra.Command {
	var (
		dir string
		yes bool
	)

	cmd := &cobra.Command{
		Use:     "delete <filename>",
		Aliases: []string{"rm"},
		Short:   "Delete a custom decoder file from the Wazuh manager",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := confirmAction(cmd, fmt.Sprintf("Delete decoder file %q?", args[0]), yes)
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
			resp, err := client.DeleteDecoderFile(cmd.Context(), args[0], dir)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVar(&dir, "dir", "", "relative directory path")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

// --- CDB Lists ---

func newListsCmd(app *App) *cobra.Command {
	listsCmd := &cobra.Command{
		Use:     "lists",
		Aliases: []string{"cdb-lists"},
		Short:   "Inspect and manage Wazuh CDB lookup lists",
	}
	listsCmd.AddCommand(
		newListsListCmd(app),
		newListsFilesCmd(app),
		newListsGetCmd(app),
		newListsPutCmd(app),
		newListsDeleteCmd(app),
	)
	return listsCmd
}

func newListsListCmd(app *App) *cobra.Command {
	var opts actions.RulesetFilesOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List CDB lists and their entries",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListCDBLists(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, cdbListsTable(data))
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringSliceVar(&opts.Filename, "filename", nil, "filter by filename(s)")
	cmd.Flags().StringVar(&opts.RelativeDirname, "dir", "", "filter by relative directory")
	return cmd
}

func newListsFilesCmd(app *App) *cobra.Command {
	var opts actions.RulesetFilesOptions

	cmd := &cobra.Command{
		Use:   "files",
		Short: "List CDB list files on the Wazuh manager",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.ListCDBListFiles(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return app.print(cmd, data, nil)
		},
	}

	bindQueryFlags(cmd, &opts.QueryOptions)
	cmd.Flags().StringSliceVar(&opts.Filename, "filename", nil, "filter by filename(s)")
	cmd.Flags().StringVar(&opts.RelativeDirname, "dir", "", "filter by relative directory")
	return cmd
}

func newListsGetCmd(app *App) *cobra.Command {
	var raw bool

	cmd := &cobra.Command{
		Use:   "get <filename>",
		Short: "Fetch the contents of a CDB list file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			data, err := client.GetCDBListFile(cmd.Context(), args[0], raw)
			if err != nil {
				return err
			}
			return writeRawOrStructured(app, cmd, data, raw)
		},
	}

	cmd.Flags().BoolVar(&raw, "raw", false, "output raw CDB list text instead of JSON")
	return cmd
}

func newListsPutCmd(app *App) *cobra.Command {
	var (
		filePath  string
		overwrite bool
	)

	cmd := &cobra.Command{
		Use:   "put <filename>",
		Short: "Upload a CDB list file to the Wazuh manager",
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
			resp, err := client.PutCDBListFile(cmd.Context(), args[0], content, overwrite)
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "local CDB list file to upload (use - for stdin)")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "overwrite existing CDB list file")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newListsDeleteCmd(app *App) *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <filename>",
		Aliases: []string{"rm"},
		Short:   "Delete a CDB list file from the Wazuh manager",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := confirmAction(cmd, fmt.Sprintf("Delete CDB list file %q?", args[0]), yes)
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
			resp, err := client.DeleteCDBListFile(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

// --- Table formatters ---

func rulesTable(data *wasabi.AllItemsResponseRules) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"ID", "LEVEL", "GROUPS", "FILENAME", "DESCRIPTION"},
	}
	if data == nil {
		return tbl
	}
	for _, r := range data.GetAffectedItems() {
		tbl.Rows = append(tbl.Rows, []string{
			strconv.Itoa(int(r.GetId())),
			strconv.Itoa(int(r.GetLevel())),
			strings.Join(r.GetGroups(), ","),
			r.GetFilename(),
			r.GetDescription(),
		})
	}
	return tbl
}

func ruleFilesTable(data *wasabi.AllItemsResponseRulesFiles) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"FILENAME", "DIR", "STATUS"},
	}
	if data == nil {
		return tbl
	}
	for _, f := range data.GetAffectedItems() {
		tbl.Rows = append(tbl.Rows, []string{
			f.GetFilename(),
			f.GetRelativeDirname(),
			f.GetStatus(),
		})
	}
	return tbl
}

func decodersTable(data *wasabi.AllItemsResponseDecoders) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"NAME", "POSITION", "STATUS", "FILENAME"},
	}
	if data == nil {
		return tbl
	}
	for _, d := range data.GetAffectedItems() {
		tbl.Rows = append(tbl.Rows, []string{
			d.GetName(),
			strconv.Itoa(int(d.GetPosition())),
			d.GetStatus(),
			d.GetFilename(),
		})
	}
	return tbl
}

func decoderFilesTable(data *wasabi.AllItemsResponseDecodersFiles) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"FILENAME", "DIR", "STATUS"},
	}
	if data == nil {
		return tbl
	}
	for _, f := range data.GetAffectedItems() {
		tbl.Rows = append(tbl.Rows, []string{
			f.GetFilename(),
			f.GetRelativeDirname(),
			f.GetStatus(),
		})
	}
	return tbl
}

func cdbListsTable(data *wasabi.AllItemsResponseLists) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"FILENAME", "DIR", "ENTRIES"},
	}
	if data == nil {
		return tbl
	}
	for _, l := range data.GetAffectedItems() {
		tbl.Rows = append(tbl.Rows, []string{
			l.GetFilename(),
			l.GetRelativeDirname(),
			strconv.Itoa(len(l.GetItems())),
		})
	}
	return tbl
}
