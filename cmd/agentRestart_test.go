package cmd

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestRequireIDsOrAll(t *testing.T) {
	cases := []struct {
		name    string
		all     bool
		args    []string
		wantErr bool
	}{
		{"ids only", false, []string{"001"}, false},
		{"all only", true, nil, false},
		{"neither", false, nil, true},
		{"both", true, []string{"001"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &cobra.Command{}
			c.Flags().Bool("all", tc.all, "")
			if err := requireIDsOrAll(c, tc.args); (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
