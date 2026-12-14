package cmd

import (
	"fmt"
	"path/filepath"
	"strings"

	configtmpl "github.com/adversitydotdev/wazctl/internal/templates/config"
	ruletmpl "github.com/adversitydotdev/wazctl/internal/templates/rules"
	"github.com/spf13/cobra"
)

func newInitCmd() *cobra.Command {
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Scaffold config or rule test files",
	}
	initCmd.AddCommand(newInitConfigCmd(), newInitRuleCmd())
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

func newInitRuleCmd() *cobra.Command {
	var (
		name  string
		force bool
	)

	cmd := &cobra.Command{
		Use:   "rule",
		Short: "Create a wazctl rule test file",
		RunE: func(cmd *cobra.Command, args []string) error {
			filename := ruleFilename(name)
			if err := writeFileSafe(filename, ruletmpl.ScaffoldFromTempl(), 0o644, force); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created %s\n", filename)
			return nil
		},
	}

	cmd.Flags().StringVarP(&name, "name", "n", "", "name of the new rule test file")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing rule file")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

// ruleFilename ensures the output file has a .yaml/.yml extension without
// duplicating it when the caller already passed one.
func ruleFilename(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	if ext == ".yaml" || ext == ".yml" {
		return name
	}
	return name + ".yaml"
}
