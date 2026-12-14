package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	configtmpl "github.com/adversitydotdev/wazctl/internal/templates/config"
	ruletmpl "github.com/adversitydotdev/wazctl/internal/templates/rules"
	v2 "github.com/adversitydotdev/wazctl/models/schemas/rules/v2"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newInitCmd(app *App) *cobra.Command {
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Scaffold config or rule test files",
	}
	initCmd.AddCommand(newInitConfigCmd(), newInitRuleCmd(app))
	return initCmd
}

func newInitConfigCmd() *cobra.Command {
	var (
		filePath string
		force    bool
	)

	cmd := &cobra.Command{
		Use:   "config",
		Short: "Create a wazctl config file (.wazctl.yaml)",
		RunE: func(cmd *cobra.Command, args []string) error {
			// Mode 0600 protects credentials stored in the config file.
			if err := writeFileSafe(filePath, configtmpl.ScaffoldFromTempl(), 0o600, force); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created %s (mode 0600)\n", filePath)
			return nil
		},
	}

	cmd.Flags().StringVarP(&filePath, "path", "p", ".wazctl.yaml", "destination path for the config file")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config file")
	return cmd
}

func newInitRuleCmd(app *App) *cobra.Command {
	var (
		name       string
		dir        string
		tmpl       string
		author     string
		ruleID     string
		fromFile   string
		fromRuleID int32
		stdout     bool
		printJSON  bool
		force      bool
	)

	cmd := &cobra.Command{
		Use:   "rule [name]",
		Short: "Create a wazctl v2 rule test suite YAML file",
		Long: strings.TrimSpace(`
Create a v2 Wazuh rule test suite YAML file ready to validate offline
('wazctl test validate') and execute against wazuh-logtest ('wazctl test rule').

Templates:
  basic        Custom SSH invalid-user rule with positive and negative cases (default)
  correlation  Stateful multi-event frequency/correlation rule test
  json         Custom JSON-decoded log detection rule test
  windows      Windows Eventchannel (JSON) rule test with dot-path assertions
`),
		Example: strings.TrimSpace(`
  wazctl init rule ssh_invalid_user
  wazctl init rule --name ssh_bruteforce --template correlation --dir tests/
  wazctl init rule --from-file ./rules/100100-custom.xml --name custom_test
  wazctl init rule --from-rule 5710 --name sshd_5710_test
  wazctl init rule --schema
`),
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if printJSON {
				_, err := cmd.OutOrStdout().Write(v2.SchemaBytes)
				if err == nil && len(v2.SchemaBytes) > 0 && v2.SchemaBytes[len(v2.SchemaBytes)-1] != '\n' {
					_, err = fmt.Fprintln(cmd.OutOrStdout())
				}
				return err
			}

			if len(args) == 1 {
				if name != "" {
					return fmt.Errorf("specify the rule test name either as a positional argument or with -n/--name, not both")
				}
				name = args[0]
			}

			var filename string
			if !stdout {
				if strings.TrimSpace(name) == "" {
					return fmt.Errorf("rule test name is required (pass <name> or -n/--name, or use --stdout / --schema)")
				}
				var err error
				filename, err = ruleFilename(name, dir)
				if err != nil {
					return err
				}
			}

			suiteName := deriveSuiteName(name)
			opts := ruletmpl.Options{
				Name:     suiteName,
				Template: tmpl,
				Author:   author,
				RuleID:   ruleID,
			}

			if fromFile != "" {
				xmlBytes, err := os.ReadFile(fromFile)
				if err != nil {
					return fmt.Errorf("reading --from-file %s: %w", fromFile, err)
				}
				parsed, err := v2.ParseWazuhRuleXML(xmlBytes)
				if err != nil {
					return fmt.Errorf("parsing --from-file %s: %w", fromFile, err)
				}
				refPath := fromFile
				if filename != "" {
					if absOut, err1 := filepath.Abs(filepath.Dir(filename)); err1 == nil {
						if absIn, err2 := filepath.Abs(fromFile); err2 == nil {
							if rel, err3 := filepath.Rel(absOut, absIn); err3 == nil {
								refPath = filepath.ToSlash(rel)
							}
						}
					}
				}
				opts.RuleFile = refPath
				opts.ParsedRules = parsed
				if opts.Name == "" {
					opts.Name = deriveSuiteName(filepath.Base(fromFile))
				}
			} else if fromRuleID > 0 {
				client, err := app.wazuhClient(cmd)
				if err != nil {
					return err
				}
				res, err := client.ListRules(cmd.Context(), actions.ListRulesOptions{
					RuleIDs: []int32{fromRuleID},
				})
				if err != nil {
					return err
				}
				items := res.GetAffectedItems()
				if len(items) == 0 {
					return fmt.Errorf("rule %d not found on the Wazuh manager", fromRuleID)
				}
				r := items[0]
				lvl := int(r.GetLevel())
				opts.ExistingOnMgr = true
				opts.RuleID = strconv.Itoa(int(r.GetId()))
				opts.RuleLevel = &lvl
				opts.RuleGroups = r.GetGroups()
				opts.Description = r.GetDescription()
				if opts.Name == "" {
					opts.Name = fmt.Sprintf("rule_%d", r.GetId())
				}
			}

			content, err := ruletmpl.Scaffold(opts)
			if err != nil {
				return err
			}

			if stdout {
				_, err = cmd.OutOrStdout().Write(content)
				return err
			}

			if err := writeFileSafe(filename, content, 0o644, force); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created %s\n", filename)
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVarP(&name, "name", "n", "", "name or path of the new rule test file")
	f.StringVarP(&dir, "dir", "d", "", "destination directory for the generated file (created if missing)")
	f.StringVarP(&tmpl, "template", "t", ruletmpl.TemplateBasic, "starter template: basic, correlation, json, or windows")
	f.StringVar(&author, "author", "", "author metadata for the rule test suite")
	f.StringVar(&ruleID, "rule-id", "", "custom Wazuh rule ID for the scaffolded inline rule (e.g. 100100)")
	f.StringVar(&fromFile, "from-file", "", "scaffold tests from a local Wazuh rule XML file")
	f.Int32Var(&fromRuleID, "from-rule", 0, "scaffold tests from an existing rule ID on the configured Wazuh manager")
	f.BoolVar(&stdout, "stdout", false, "write scaffolded YAML to stdout instead of a file")
	f.BoolVar(&printJSON, "schema", false, "print the embedded v2 rule test JSON Schema to stdout")
	f.BoolVar(&force, "force", false, "overwrite existing rule test file")
	cmd.MarkFlagsMutuallyExclusive("from-file", "from-rule")
	return cmd
}

// ruleFilename validates the requested name, joins an optional directory, and
// ensures a .yaml/.yml extension without duplicating it.
func ruleFilename(name, dir string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("rule test name cannot be empty")
	}
	if strings.HasSuffix(trimmed, "/") || strings.HasSuffix(trimmed, string(os.PathSeparator)) {
		return "", fmt.Errorf("rule test name %q cannot end with a path separator", name)
	}
	base := filepath.Base(trimmed)
	ext := strings.ToLower(filepath.Ext(base))
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if base == "." || base == ".." || (ext != "" && stem == "") {
		return "", fmt.Errorf("invalid rule test filename %q", name)
	}

	out := trimmed
	if ext != ".yaml" && ext != ".yml" {
		out += ".yaml"
	}
	if strings.TrimSpace(dir) != "" && !filepath.IsAbs(out) {
		out = filepath.Join(dir, out)
	}
	return out, nil
}

func deriveSuiteName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ""
	}
	base := filepath.Base(trimmed)
	ext := strings.ToLower(filepath.Ext(base))
	if ext == ".yaml" || ext == ".yml" || ext == ".xml" {
		base = strings.TrimSuffix(base, filepath.Ext(base))
	}
	return strings.TrimSpace(base)
}
