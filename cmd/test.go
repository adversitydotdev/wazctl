package cmd

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/adversitydotdev/wazctl/internal/printers"
	v2 "github.com/adversitydotdev/wazctl/models/schemas/rules/v2"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/adversitydotdev/wazctl/pkg/ruletest"
	"github.com/spf13/cobra"
)

func newTestCmd(app *App) *cobra.Command {
	testCmd := &cobra.Command{
		Use:   "test",
		Short: "Test connectivity, validate rule test files, and run Wazuh rule test suites",
	}
	testCmd.AddCommand(
		newTestAuthCmd(app),
		newTestRuleCmd(app),
		newTestValidateCmd(app),
	)
	return testCmd
}

func newTestAuthCmd(app *App) *cobra.Command {
	var info bool

	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Authenticate against the configured Wazuh endpoint and print the JWT",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !info && !cmd.Flags().Changed("output") {
				cfg, err := app.LoadConfig(app.ConfigPath)
				if err != nil {
					return err
				}
				token, err := actions.Authenticate(cmd.Context(), cfg, app.clientOptions(cmd))
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), token)
				return nil
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			serverInfo, err := client.GetServerInfo(cmd.Context())
			if err != nil {
				return err
			}
			summary := map[string]any{
				"authenticated":     true,
				"api_version":       serverInfo.GetApiVersion(),
				"supported_version": actions.SupportedWazuhVersion,
				"supported_range":   actions.SupportedWazuhRange(),
				"hostname":          serverInfo.GetHostname(),
			}
			if w := actions.CompatibilityWarning(serverInfo.GetApiVersion()); w != "" {
				summary["warning"] = w
			}
			return app.print(cmd, summary, nil)
		},
	}

	cmd.Flags().BoolVar(&info, "info", false, "print structured connection and server version info instead of the raw JWT")
	return cmd
}

type validationEntry struct {
	File     string `json:"file" yaml:"file"`
	Suite    string `json:"suite,omitempty" yaml:"suite,omitempty"`
	Cases    int    `json:"cases" yaml:"cases"`
	Fixtures int    `json:"fixtures" yaml:"fixtures"`
	Valid    bool   `json:"valid" yaml:"valid"`
	Error    string `json:"error,omitempty" yaml:"error,omitempty"`
}

type validationReport struct {
	Files   []validationEntry `json:"files" yaml:"files"`
	Valid   int               `json:"valid" yaml:"valid"`
	Invalid int               `json:"invalid" yaml:"invalid"`
}

func newTestValidateCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "validate <file|dir...>",
		Short: "Validate rule test YAML files and referenced XML/CDB fixtures offline",
		Example: strings.TrimSpace(`
  wazctl test validate ssh_invalid_user.yaml
  wazctl test validate ./tests/ -o table
`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runValidate(app, cmd, args)
		},
	}
	return cmd
}

func runValidate(app *App, cmd *cobra.Command, paths []string) error {
	files, err := ruletest.DiscoverFiles(paths)
	if err != nil {
		return err
	}

	rep := &validationReport{}
	for _, f := range files {
		entry := validationEntry{File: f}
		suite, err := v2.LoadFile(f)
		if err != nil {
			entry.Error = err.Error()
			rep.Invalid++
		} else {
			entry.Suite = suite.Name
			entry.Cases = len(suite.Cases)
			entry.Fixtures = len(suite.Rules) + len(suite.Decoders) + len(suite.Lists)
			if err := v2.ValidateFixtures(suite, filepath.Dir(f)); err != nil {
				entry.Error = err.Error()
				rep.Invalid++
			} else {
				entry.Valid = true
				rep.Valid++
			}
		}
		rep.Files = append(rep.Files, entry)
	}

	if err := app.print(cmd, rep, validationTable(rep)); err != nil {
		return err
	}
	if rep.Invalid > 0 {
		return fmt.Errorf("%d rule test file(s) failed validation", rep.Invalid)
	}
	return nil
}

func newTestRuleCmd(app *App) *cobra.Command {
	var (
		deploy       bool
		validateOnly bool
		filterExpr   string
		failFast     bool
		junitPath    string
	)

	cmd := &cobra.Command{
		Use:     "rule <file|dir...>",
		Aliases: []string{"rules"},
		Short:   "Run v2 rule test suites against Wazuh logtest",
		Long: strings.TrimSpace(`
Execute one or more v2 rule test YAML files (or directories of test files)
against the configured Wazuh manager's logtest API.

Pass --deploy to upload each suite's declared rules, decoders, and CDB lists
before running its cases and automatically remove them afterward.
`),
		Example: strings.TrimSpace(`
  wazctl test rule ssh_invalid_user.yaml -o table
  wazctl test rule ./tests/ --deploy -o table
  wazctl test rule ./tests/ --deploy --junit report.xml
  wazctl test rule ./tests/ --validate-only
`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if validateOnly {
				return runValidate(app, cmd, args)
			}

			var filterRe *regexp.Regexp
			if strings.TrimSpace(filterExpr) != "" {
				var err error
				filterRe, err = regexp.Compile(filterExpr)
				if err != nil {
					return fmt.Errorf("invalid --filter regex %q: %w", filterExpr, err)
				}
			}

			files, err := ruletest.DiscoverFiles(args)
			if err != nil {
				return err
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}

			runner := ruletest.NewRunner(client)
			report, err := runner.RunFiles(cmd.Context(), files, ruletest.RunOptions{
				DeployFixtures: deploy,
				Filter:         filterRe,
				FailFast:       failFast,
				ErrOut:         cmd.ErrOrStderr(),
			})
			if err != nil {
				return err
			}

			if strings.TrimSpace(junitPath) != "" {
				var xmlBuf bytes.Buffer
				if err := ruletest.WriteJUnitXML(&xmlBuf, report); err != nil {
					return fmt.Errorf("generating JUnit XML: %w", err)
				}
				if err := writeFileSafe(junitPath, xmlBuf.Bytes(), 0o644, true); err != nil {
					return fmt.Errorf("writing JUnit report: %w", err)
				}
			}

			if err := app.print(cmd, report, ruleTestTable(report)); err != nil {
				return err
			}
			if !report.Success() {
				return fmt.Errorf("rule tests failed: %d passed, %d failed, %d errored, %d skipped",
					report.Passed, report.Failed, report.Errors, report.Skipped)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.BoolVar(&deploy, "deploy", false, "upload suite rule/decoder/list fixtures before running and delete them afterward")
	f.BoolVar(&validateOnly, "validate-only", false, "validate schema and XML/CDB fixtures offline without calling Wazuh")
	f.StringVar(&filterExpr, "filter", "", "only run test cases whose name matches this regex")
	f.BoolVar(&failFast, "fail-fast", false, "stop after the first failing test case")
	f.StringVar(&junitPath, "junit", "", "write JUnit XML test report to this file path")
	return cmd
}

func validationTable(rep *validationReport) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"FILE", "SUITE", "CASES", "FIXTURES", "STATUS", "ERROR"},
	}
	if rep == nil {
		return tbl
	}
	for _, f := range rep.Files {
		status := "VALID"
		if !f.Valid {
			status = "INVALID"
		}
		tbl.Rows = append(tbl.Rows, []string{
			f.File,
			f.Suite,
			strconv.Itoa(f.Cases),
			strconv.Itoa(f.Fixtures),
			status,
			f.Error,
		})
	}
	return tbl
}

func ruleTestTable(rep *ruletest.Report) *printers.TableData {
	tbl := &printers.TableData{
		Headers: []string{"SUITE", "CASE", "STATUS", "RULE", "LEVEL", "DECODER", "DETAIL"},
	}
	if rep == nil {
		return tbl
	}
	for _, s := range rep.Suites {
		for _, c := range s.Cases {
			var ruleID, level, decoder, detail string
			if c.Actual != nil {
				ruleID = c.Actual.RuleID
				if ruleID != "" || c.Actual.RuleLevel > 0 {
					level = strconv.Itoa(c.Actual.RuleLevel)
				}
				decoder = c.Actual.DecoderName
			}
			switch c.Status {
			case ruletest.StatusFailed:
				msgs := make([]string, 0, len(c.Failures))
				for _, f := range c.Failures {
					msgs = append(msgs, f.Message)
				}
				detail = strings.Join(msgs, "; ")
			case ruletest.StatusError:
				detail = c.Error
			case ruletest.StatusPassed:
				detail = fmt.Sprintf("%dms", c.DurationMs)
			}
			tbl.Rows = append(tbl.Rows, []string{
				s.Name,
				c.Name,
				strings.ToUpper(string(c.Status)),
				ruleID,
				level,
				decoder,
				detail,
			})
		}
	}
	return tbl
}
