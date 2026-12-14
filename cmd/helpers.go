package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

// bindQueryFlags registers the standard Wazuh collection pagination and filter flags.
func bindQueryFlags(cmd *cobra.Command, q *actions.QueryOptions) {
	f := cmd.Flags()
	f.Int32Var(&q.Limit, "limit", 0, "maximum number of items to return (server default: 500)")
	f.Int32Var(&q.Offset, "offset", 0, "first element offset for pagination")
	f.StringVar(&q.Search, "search", "", "filter items containing this substring")
	f.StringVar(&q.Sort, "sort", "", "sort fields (e.g. +id,-name)")
	f.StringVar(&q.Q, "q", "", "Wazuh query filter expression (e.g. status=active)")
}

// readInputBytes reads file content from path, or from cmd stdin when path is "-".
func readInputBytes(cmd *cobra.Command, path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("input file is required (pass -f <path> or -f - for stdin)")
	}
	if path == "-" {
		data, err := io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return nil, fmt.Errorf("reading stdin: %w", err)
		}
		return data, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return data, nil
}

// writeRawOrStructured outputs raw bytes directly when raw is true; otherwise
// decodes JSON bytes and delegates to app.print.
func writeRawOrStructured(app *App, cmd *cobra.Command, data []byte, raw bool) error {
	if raw {
		_, err := cmd.OutOrStdout().Write(data)
		if err == nil && len(data) > 0 && data[len(data)-1] != '\n' {
			_, err = fmt.Fprintln(cmd.OutOrStdout())
		}
		return err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		return app.print(cmd, json.RawMessage(trimmed), nil)
	}
	return app.print(cmd, string(data), nil)
}
