package cmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

func newLogtestCmd(app *App) *cobra.Command {
	logtestCmd := &cobra.Command{
		Use:   "logtest",
		Short: "Evaluate log events against Wazuh decoders and rules",
	}
	logtestCmd.AddCommand(
		newLogtestRunCmd(app),
		newLogtestEndCmd(app),
	)
	return logtestCmd
}

func newLogtestRunCmd(app *App) *cobra.Command {
	var (
		event     string
		filePath  string
		logFormat string
		location  string
		token     string
	)

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run a log event through Wazuh logtest (via --event, --file, or stdin)",
		Example: strings.TrimSpace(`
  wazctl logtest run -e "Dec 13 10:00:00 host sshd[123]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
  echo '{"srcip":"1.2.3.4","action":"blocked"}' | wazctl logtest run --format json
`),
		RunE: func(cmd *cobra.Command, args []string) error {
			ev := event
			if filePath != "" {
				b, err := readInputBytes(cmd, filePath)
				if err != nil {
					return err
				}
				ev = strings.TrimRight(string(b), "\r\n")
			} else if ev == "" {
				b, err := io.ReadAll(cmd.InOrStdin())
				if err != nil {
					return fmt.Errorf("reading event from stdin: %w", err)
				}
				ev = strings.TrimRight(string(b), "\r\n")
			}
			if strings.TrimSpace(ev) == "" {
				return fmt.Errorf("log event is required: pass -e/--event, -f/--file, or pipe via stdin")
			}

			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.RunLogtest(cmd.Context(), actions.LogtestOptions{
				Event:     ev,
				LogFormat: logFormat,
				Location:  location,
				Token:     token,
			})
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&event, "event", "e", "", "raw log line / event string to test")
	f.StringVarP(&filePath, "file", "f", "", "read log event from file (use - for stdin)")
	f.StringVar(&logFormat, "format", "syslog", "log format (e.g. syslog, json, audit, eventchannel)")
	f.StringVar(&location, "location", "wazctl", "source location reported to logtest")
	f.StringVar(&token, "token", "", "reuse an existing logtest session token")
	cmd.MarkFlagsMutuallyExclusive("event", "file")
	return cmd
}

func newLogtestEndCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "end <token>",
		Short: "Close a stateful logtest session",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := app.wazuhClient(cmd)
			if err != nil {
				return err
			}
			resp, err := client.EndLogtestSession(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return app.print(cmd, resp, nil)
		},
	}
}
