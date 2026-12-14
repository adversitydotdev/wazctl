package printers

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseFormat(t *testing.T) {
	cases := []struct {
		in      string
		want    Format
		wantErr bool
	}{
		{"", FormatTable, false},
		{"json", FormatJSON, false},
		{"JSON", FormatJSON, false},
		{"yaml", FormatYAML, false},
		{"table", FormatTable, false},
		{"TABLE", FormatTable, false},
		{"xml", "", true},
	}
	for _, tc := range cases {
		got, err := ParseFormat(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseFormat(%q) err = %v, wantErr %v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Errorf("ParseFormat(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPrintFormats(t *testing.T) {
	sample := struct {
		AgentID string `json:"agent_id"`
		Status  string `json:"status"`
	}{AgentID: "001", Status: "active"}

	t.Run("json", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Print(&buf, FormatJSON, sample, nil); err != nil {
			t.Fatal(err)
		}
		var roundTrip map[string]string
		if err := json.Unmarshal(buf.Bytes(), &roundTrip); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, buf.String())
		}
		if roundTrip["agent_id"] != "001" {
			t.Errorf("got %v", roundTrip)
		}
	})

	t.Run("yaml uses json tags", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Print(&buf, FormatYAML, sample, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "agent_id: \"001\"") && !strings.Contains(buf.String(), "agent_id: '001'") {
			t.Errorf("unexpected yaml:\n%s", buf.String())
		}
	})

	t.Run("table", func(t *testing.T) {
		var buf bytes.Buffer
		tbl := &TableData{
			Headers: []string{"ID", "STATUS"},
			Rows:    [][]string{{"001", "active"}},
		}
		if err := Print(&buf, FormatTable, sample, tbl); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		if !strings.Contains(out, "ID") || !strings.Contains(out, "001") || !strings.Contains(out, "active") {
			t.Errorf("unexpected table:\n%s", out)
		}
	})

	t.Run("table falls back to json when nil", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Print(&buf, FormatTable, sample, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), `"agent_id": "001"`) {
			t.Errorf("unexpected fallback:\n%s", buf.String())
		}
	})
}
