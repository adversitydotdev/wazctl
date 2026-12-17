package actions

import (
	"fmt"
	"strconv"
	"strings"

	apiv4 "github.com/adversitydotdev/wasabi/v4"
	apiv5 "github.com/adversitydotdev/wasabi/v5"
)

// MinSupportedWazuhV4Version is the oldest Wazuh 4.x server release verified
// against this wazctl build in CI.
const MinSupportedWazuhV4Version = "4.12.0"

// MaxSupportedWazuhV4Version is the newest Wazuh 4.x server release this wazctl
// build targets (the version wasabi/v4 was generated from).
const MaxSupportedWazuhV4Version = apiv4.WazuhAPIVersion

// MinSupportedWazuhV5Version is the oldest Wazuh 5.x server release verified
// against this wazctl build in CI.
const MinSupportedWazuhV5Version = "5.0.0"

// MaxSupportedWazuhV5Version is the newest Wazuh 5.x server release this wazctl
// build targets (the version wasabi/v5 was generated from).
const MaxSupportedWazuhV5Version = apiv5.WazuhAPIVersion

// MinSupportedWazuhVersion is the oldest Wazuh server release verified against
// this wazctl build in CI.
const MinSupportedWazuhVersion = MinSupportedWazuhV4Version

// MaxSupportedWazuhVersion is the newest Wazuh server release this wazctl build
// targets across all supported majors.
const MaxSupportedWazuhVersion = MaxSupportedWazuhV5Version

// SupportedWazuhVersion is the default Wazuh release targeted by this build
// (used as the default fallback for offline agent deployment commands).
const SupportedWazuhVersion = MaxSupportedWazuhV5Version

func formatRange(minV, maxV string) string {
	if minV == maxV {
		return maxV
	}
	return minV + "-" + maxV
}

// SupportedWazuhRange returns a human-readable string describing the supported
// Wazuh server version ranges across majors (e.g. "4.12.0-4.14.3, 5.0.0").
func SupportedWazuhRange() string {
	return formatRange(MinSupportedWazuhV4Version, MaxSupportedWazuhV4Version) +
		", " +
		formatRange(MinSupportedWazuhV5Version, MaxSupportedWazuhV5Version)
}

// ServerMajorVersion returns the parsed major version (e.g. 4 or 5) from a
// Wazuh api_version string, or 0 if it cannot be parsed.
func ServerMajorVersion(v string) int {
	parsed, ok := parseVersion(v)
	if !ok {
		return 0
	}
	return parsed[0]
}

// CompatibilityWarning returns a human-readable warning when serverVersion is
// outside the supported 4.x or 5.x ranges, or "" when supported.
func CompatibilityWarning(serverVersion string) string {
	server, ok := parseVersion(serverVersion)
	if !ok {
		return fmt.Sprintf("could not parse Wazuh server version %q; wazctl supports Wazuh %s",
			serverVersion, SupportedWazuhRange())
	}

	var minStr, maxStr string
	switch server[0] {
	case 4:
		minStr, maxStr = MinSupportedWazuhV4Version, MaxSupportedWazuhV4Version
	case 5:
		minStr, maxStr = MinSupportedWazuhV5Version, MaxSupportedWazuhV5Version
	default:
		return fmt.Sprintf("Wazuh %s is not supported: this wazctl supports Wazuh %s (majors 4 and 5). "+
			"Use a wazctl release built for Wazuh %d.x",
			serverVersion, SupportedWazuhRange(), server[0])
	}

	minVer, _ := parseVersion(minStr)
	maxVer, _ := parseVersion(maxStr)

	switch {
	case compareVersions(server, minVer) < 0:
		return fmt.Sprintf("Wazuh %s is older than the minimum %d.x version this wazctl supports (%s); "+
			"some commands may fail. Use an older wazctl release or upgrade Wazuh",
			serverVersion, server[0], minStr)
	case compareVersions(server, maxVer) > 0:
		return fmt.Sprintf("Wazuh %s is newer than the latest %d.x version this wazctl is tested against (%s); "+
			"this usually works, but Wazuh sometimes changes its API within a major. "+
			"A newer wazctl may be available",
			serverVersion, server[0], maxStr)
	default:
		return ""
	}
}

// RequireMinServerVersion returns an error if serverVersion is older than
// minVersion. Commands backed by endpoints introduced in a newer Wazuh minor
// can use this to fail with a clear message instead of a raw 404.
func RequireMinServerVersion(serverVersion, minVersion, feature string) error {
	server, ok := parseVersion(serverVersion)
	if !ok {
		return nil
	}
	req, ok := parseVersion(minVersion)
	if !ok {
		return nil
	}
	if compareVersions(server, req) < 0 {
		return fmt.Errorf("%s requires Wazuh >= %s (connected to %s)", feature, minVersion, serverVersion)
	}
	return nil
}

func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func compareVersions(a, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}
