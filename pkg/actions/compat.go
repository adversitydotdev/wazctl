package actions

import (
	"fmt"
	"strconv"
	"strings"

	api "github.com/adversitydotdev/wasabi/v4"
)

// SupportedWazuhVersion is the Wazuh release this wazctl build targets: the
// version wasabi (the generated API client) was generated from and
// integration-tested against.
//
// Contract (mirrors wasabi's): supported for exactly this Wazuh version;
// usually works with newer servers of the same major (Wazuh sometimes changes
// APIs within a major); not supported for older servers or other majors.
// Users should run the newest wazctl whose SupportedWazuhVersion is <= their
// server's version.
const SupportedWazuhVersion = api.WazuhAPIVersion

// CompatibilityWarning returns a human-readable warning when serverVersion is
// outside the supported contract, or "" when it matches exactly.
func CompatibilityWarning(serverVersion string) string {
	server, ok := parseVersion(serverVersion)
	if !ok {
		return fmt.Sprintf("could not parse Wazuh server version %q; wazctl is built for Wazuh %s",
			serverVersion, SupportedWazuhVersion)
	}
	supported, _ := parseVersion(SupportedWazuhVersion)

	switch cmp := compareVersions(server, supported); {
	case cmp == 0:
		return ""
	case server[0] != supported[0]:
		return fmt.Sprintf("Wazuh %s is not supported: this wazctl is built for Wazuh %s (major %d). "+
			"Use a wazctl release built for Wazuh %d.x",
			serverVersion, SupportedWazuhVersion, supported[0], server[0])
	case cmp < 0:
		return fmt.Sprintf("Wazuh %s is older than the version this wazctl is built for (%s) and is not supported; "+
			"some commands may fail. Use a wazctl release built for Wazuh <= %s",
			serverVersion, SupportedWazuhVersion, serverVersion)
	default:
		return fmt.Sprintf("Wazuh %s is newer than the version this wazctl is built for (%s); "+
			"this usually works, but Wazuh sometimes changes its API within a major. "+
			"A newer wazctl may be available",
			serverVersion, SupportedWazuhVersion)
	}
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
