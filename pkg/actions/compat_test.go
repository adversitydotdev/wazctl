package actions

import (
	"fmt"
	"strings"
	"testing"
)

func TestCompatibilityWarning(t *testing.T) {
	minV4, ok := parseVersion(MinSupportedWazuhV4Version)
	if !ok {
		t.Fatalf("MinSupportedWazuhV4Version %q is not X.Y.Z", MinSupportedWazuhV4Version)
	}
	maxV4, ok := parseVersion(MaxSupportedWazuhV4Version)
	if !ok {
		t.Fatalf("MaxSupportedWazuhV4Version %q is not X.Y.Z", MaxSupportedWazuhV4Version)
	}
	if compareVersions(minV4, maxV4) > 0 {
		t.Fatalf("MinSupportedWazuhV4Version %q > MaxSupportedWazuhV4Version %q", MinSupportedWazuhV4Version, MaxSupportedWazuhV4Version)
	}

	minV5, ok := parseVersion(MinSupportedWazuhV5Version)
	if !ok {
		t.Fatalf("MinSupportedWazuhV5Version %q is not X.Y.Z", MinSupportedWazuhV5Version)
	}
	maxV5, ok := parseVersion(MaxSupportedWazuhV5Version)
	if !ok {
		t.Fatalf("MaxSupportedWazuhV5Version %q is not X.Y.Z", MaxSupportedWazuhV5Version)
	}
	if compareVersions(minV5, maxV5) > 0 {
		t.Fatalf("MinSupportedWazuhV5Version %q > MaxSupportedWazuhV5Version %q", MinSupportedWazuhV5Version, MaxSupportedWazuhV5Version)
	}

	v := func(maj, min, patch int) string { return fmt.Sprintf("%d.%d.%d", maj, min, patch) }

	olderV4 := v(minV4[0], minV4[1], minV4[2]-1)
	if minV4[2] == 0 {
		olderV4 = v(minV4[0], minV4[1]-1, 0)
	}

	tests := []struct {
		name   string
		server string
		want   string // substring; "" means no warning
	}{
		{"v4 min exact", MinSupportedWazuhV4Version, ""},
		{"v4 min with v prefix", "v" + MinSupportedWazuhV4Version, ""},
		{"v4 middle of range", "4.13.0", ""},
		{"v4 max exact", MaxSupportedWazuhV4Version, ""},
		{"v4 max with v prefix", "v" + MaxSupportedWazuhV4Version, ""},
		{"v4 newer patch above max", v(maxV4[0], maxV4[1], maxV4[2]+1), "newer"},
		{"v4 newer minor above max", v(maxV4[0], maxV4[1]+1, 0), "newer"},
		{"v4 older than min", olderV4, "older"},
		{"v5 min exact", MinSupportedWazuhV5Version, ""},
		{"v5 max exact", MaxSupportedWazuhV5Version, ""},
		{"v5 with v prefix", "v" + MaxSupportedWazuhV5Version, ""},
		{"v5 newer patch above max", v(maxV5[0], maxV5[1], maxV5[2]+1), "newer"},
		{"next unsupported major", v(maxV5[0]+1, 0, 0), "not supported"},
		{"previous unsupported major", v(minV4[0]-1, 9, 9), "not supported"},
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

func TestSupportedWazuhRangeAndMajor(t *testing.T) {
	r := SupportedWazuhRange()
	if !strings.Contains(r, MinSupportedWazuhV4Version) || !strings.Contains(r, MaxSupportedWazuhV5Version) {
		t.Fatalf("SupportedWazuhRange() = %q, want both v4 and v5 bounds", r)
	}
	if got := ServerMajorVersion("v5.0.0"); got != 5 {
		t.Fatalf("ServerMajorVersion(v5.0.0) = %d, want 5", got)
	}
	if got := ServerMajorVersion("4.14.3"); got != 4 {
		t.Fatalf("ServerMajorVersion(4.14.3) = %d, want 4", got)
	}
	if got := ServerMajorVersion("invalid"); got != 0 {
		t.Fatalf("ServerMajorVersion(invalid) = %d, want 0", got)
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
