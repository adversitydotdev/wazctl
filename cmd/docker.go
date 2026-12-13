/*
Copyright © 2025 stllr

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
package cmd

import (
	"github.com/adversitydotdev/wazctl/internal/instance/local/docker"
	"github.com/adversitydotdev/wazctl/internal/printers"
	"github.com/spf13/cobra"
)

// dockerCmd represents the docker command
var dockerCmd = &cobra.Command{
	Use:   "docker",
	Short: "create a local wazuh instance in docker",
	Long:  ``,
	Run: func(cmd *cobra.Command, args []string) {
		instance, err := docker.NewWazuhDockerManager()
		if err != nil {
			printers.Fatal(err)
		}

		switch {
		case cmd.Flag("start").Changed:
			err = instance.Start()
		case cmd.Flag("stop").Changed:
			err = instance.Stop()
		case cmd.Flag("clean").Changed:
			err = instance.Clean()
		}
		if err != nil {
			printers.Fatal(err)
		}
	},
}

func init() {
	dockerCmd.Flags().Bool("start", false, "spin up wazuh instance")
	dockerCmd.Flags().Bool("stop", false, "stop wazuh instance")
	dockerCmd.Flags().Bool("clean", false, "remove wazuh instance")
	dockerCmd.MarkFlagsOneRequired("start", "stop", "clean")
	dockerCmd.MarkFlagsMutuallyExclusive("start", "stop", "clean")
}
