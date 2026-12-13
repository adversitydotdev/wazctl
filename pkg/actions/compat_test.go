package actions

import (
	"fmt"
	"strings"
	"testing"
)

func TestCompatibilityWarning(t *testing.T) {
	s, ok := parseVersion(SupportedWazuhVersion)
	if !ok {
		t.Fatalf("SupportedWazuhVersion %q is not X.Y.Z", SupportedWazuhVersion)
	}
	v := func(maj, min, patch int) string { return fmt.Sprintf("%d.%d.%d", maj, min, patch) }

	tests := []struct {
		name   string
		server string
		want   string // substring; "" means no warning
	}{
		{"exact", SupportedWazuhVersion, ""},
		{"exact with v prefix", "v" + SupportedWazuhVersion, ""},
		{"newer patch", v(s[0], s[1], s[2]+1), "newer"},
		{"newer minor", v(s[0], s[1]+1, 0), "newer"},
		{"older", v(s[0], s[1], s[2]-1), "older"},
		{"next major", v(s[0]+1, 0, 0), "not supported"},
		{"previous major", v(s[0]-1, 9, 9), "not supported"},
		{"garbage", "latest", "could not parse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "older" && s[2] == 0 {
				tt.server = v(s[0], s[1]-1, 0)
			}
			got := CompatibilityWarning(tt.server)
			if tt.want == "" {
				if got != "" {
					t.Fatalf("CompatibilityWarning(%q) = %q, want none", tt.server, got)
				}
				return
			}
			if !strings.Contains(got, tt.want) {
				t.Fatalf("CompatibilityWarning(%q) = %q, want it to contain %q", tt.server, got, tt.want)
			}
		})
	}
}
