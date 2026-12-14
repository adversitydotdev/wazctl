package actions

import (
	"fmt"
	"strconv"
	"strings"

	api "github.com/adversitydotdev/wasabi/v4"
)

// MinSupportedWazuhVersion is the oldest Wazuh server release verified against
// this wazctl build in CI.
const MinSupportedWazuhVersion = "4.12.0"

// MaxSupportedWazuhVersion is the newest Wazuh server release this wazctl build
// targets: the version wasabi (the generated API client) was generated from and
// integration-tested against.
const MaxSupportedWazuhVersion = api.WazuhAPIVersion

// SupportedWazuhVersion is the default Wazuh release targeted by this build
// (used as the default for agent deployment commands and localenv).
const SupportedWazuhVersion = MaxSupportedWazuhVersion

// SupportedWazuhRange returns a human-readable string describing the supported
// Wazuh server version range (e.g. "4.12.0-4.14.1").
func SupportedWazuhRange() string {
	if MinSupportedWazuhVersion == MaxSupportedWazuhVersion {
		return MaxSupportedWazuhVersion
	}
	return MinSupportedWazuhVersion + "-" + MaxSupportedWazuhVersion
}

// CompatibilityWarning returns a human-readable warning when serverVersion is
// outside the supported range [MinSupportedWazuhVersion, MaxSupportedWazuhVersion],
// or "" when supported.
func CompatibilityWarning(serverVersion string) string {
	server, ok := parseVersion(serverVersion)
	if !ok {
		return fmt.Sprintf("could not parse Wazuh server version %q; wazctl supports Wazuh %s",
			serverVersion, SupportedWazuhRange())
	}
	minVer, _ := parseVersion(MinSupportedWazuhVersion)
	maxVer, _ := parseVersion(MaxSupportedWazuhVersion)

	switch {
	case server[0] != maxVer[0]:
		return fmt.Sprintf("Wazuh %s is not supported: this wazctl supports Wazuh %s (major %d). "+
			"Use a wazctl release built for Wazuh %d.x",
			serverVersion, SupportedWazuhRange(), maxVer[0], server[0])
	case compareVersions(server, minVer) < 0:
		return fmt.Sprintf("Wazuh %s is older than the minimum version this wazctl supports (%s); "+
			"some commands may fail. Use an older wazctl release or upgrade Wazuh",
			serverVersion, MinSupportedWazuhVersion)
	case compareVersions(server, maxVer) > 0:
		return fmt.Sprintf("Wazuh %s is newer than the latest version this wazctl is tested against (%s); "+
			"this usually works, but Wazuh sometimes changes its API within a major. "+
			"A newer wazctl may be available",
			serverVersion, MaxSupportedWazuhVersion)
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
