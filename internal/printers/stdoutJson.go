package printers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

// PrintJsonFormattedOrError pretty-prints data as JSON, or prints the error to
// stderr and exits non-zero.
func PrintJsonFormattedOrError(data []byte, wazctlErr error) {
	if wazctlErr != nil {
		Fatal(wazctlErr)
	}

	var out bytes.Buffer
	if err := json.Indent(&out, data, "", "	"); err != nil {
		// Not JSON; print as-is rather than dropping it.
		fmt.Println(string(data))
		return
	}

	fmt.Println(out.String())
}

// Fatal prints err to stderr and exits with status 1.
func Fatal(err error) {
	fmt.Fprintln(os.Stderr, "Error:", err)
	os.Exit(1)
}
