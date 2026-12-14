package printers

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"
)

// Format controls how command output is rendered.
type Format string

const (
	FormatJSON  Format = "json"
	FormatYAML  Format = "yaml"
	FormatTable Format = "table"
)

// ParseFormat validates a user-supplied output format string.
func ParseFormat(s string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(s))) {
	case "", FormatJSON:
		return FormatJSON, nil
	case FormatYAML:
		return FormatYAML, nil
	case FormatTable:
		return FormatTable, nil
	default:
		return "", fmt.Errorf("invalid output format %q: must be one of json, yaml, table", s)
	}
}

// TableData holds columnar rows for human-readable table output.
type TableData struct {
	Headers []string
	Rows    [][]string
}

// Print renders value to w in the requested format. When format is FormatTable
// and table is non-nil, the tabular view is rendered; otherwise JSON is used
// as a fallback for structures without a tabular layout.
func Print(w io.Writer, format Format, value any, table *TableData) error {
	switch format {
	case FormatTable:
		if table != nil {
			return writeTable(w, table)
		}
		return writeJSON(w, value)
	case FormatYAML:
		return writeYAML(w, value)
	case "", FormatJSON:
		return writeJSON(w, value)
	default:
		return fmt.Errorf("unsupported output format %q", format)
	}
}

func writeJSON(w io.Writer, value any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

// writeYAML normalizes value through JSON first so OpenAPI-generated structs
// (which only declare json tags) render with their canonical wire field names.
func writeYAML(w io.Writer, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encoding for yaml: %w", err)
	}
	var normalized any
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return fmt.Errorf("normalizing for yaml: %w", err)
	}
	out, err := yaml.Marshal(normalized)
	if err != nil {
		return fmt.Errorf("marshaling yaml: %w", err)
	}
	_, err = w.Write(out)
	return err
}

func writeTable(w io.Writer, table *TableData) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if len(table.Headers) > 0 {
		if _, err := fmt.Fprintln(tw, strings.Join(table.Headers, "\t")); err != nil {
			return err
		}
	}
	for _, row := range table.Rows {
		if _, err := fmt.Fprintln(tw, strings.Join(row, "\t")); err != nil {
			return err
		}
	}
	return tw.Flush()
}
