package actions

import (
	"fmt"
	"strings"
	"testing"
)

func TestCompatibilityWarning(t *testing.T) {
	minV, ok := parseVersion(MinSupportedWazuhVersion)
	if !ok {
		t.Fatalf("MinSupportedWazuhVersion %q is not X.Y.Z", MinSupportedWazuhVersion)
	}
	maxV, ok := parseVersion(MaxSupportedWazuhVersion)
	if !ok {
		t.Fatalf("MaxSupportedWazuhVersion %q is not X.Y.Z", MaxSupportedWazuhVersion)
	}
	if compareVersions(minV, maxV) > 0 {
		t.Fatalf("MinSupportedWazuhVersion %q > MaxSupportedWazuhVersion %q", MinSupportedWazuhVersion, MaxSupportedWazuhVersion)
	}
	v := func(maj, min, patch int) string { return fmt.Sprintf("%d.%d.%d", maj, min, patch) }

	older := v(minV[0], minV[1], minV[2]-1)
	if minV[2] == 0 {
		older = v(minV[0], minV[1]-1, 0)
	}

	tests := []struct {
		name   string
		server string
		want   string // substring; "" means no warning
	}{
		{"min exact", MinSupportedWazuhVersion, ""},
		{"min with v prefix", "v" + MinSupportedWazuhVersion, ""},
		{"middle of range", "4.13.0", ""},
		{"max exact", MaxSupportedWazuhVersion, ""},
		{"max with v prefix", "v" + MaxSupportedWazuhVersion, ""},
		{"newer patch above max", v(maxV[0], maxV[1], maxV[2]+1), "newer"},
		{"newer minor above max", v(maxV[0], maxV[1]+1, 0), "newer"},
		{"older than min", older, "older"},
		{"next major", v(maxV[0]+1, 0, 0), "not supported"},
		{"previous major", v(maxV[0]-1, 9, 9), "not supported"},
		{"garbage", "latest", "could not parse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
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

func TestRequireMinServerVersion(t *testing.T) {
	if err := RequireMinServerVersion("4.14.0", "4.14.0", "analysisd reload"); err != nil {
		t.Fatalf("unexpected error for exact min: %v", err)
	}
	if err := RequireMinServerVersion("v4.14.1", "4.14.0", "analysisd reload"); err != nil {
		t.Fatalf("unexpected error for newer server: %v", err)
	}
	err := RequireMinServerVersion("4.12.0", "4.14.0", "analysisd reload")
	if err == nil || !strings.Contains(err.Error(), "requires Wazuh >= 4.14.0") {
		t.Fatalf("RequireMinServerVersion(4.12.0, 4.14.0) = %v, want requires Wazuh >= 4.14.0", err)
	}
}
