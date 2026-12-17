package cmd

import (
	"fmt"

	"github.com/adversitydotdev/wazctl/internal/instance/local/docker"
	"github.com/spf13/cobra"
)

func newLocalenvCmd(app *App) *cobra.Command {
	localenvCmd := &cobra.Command{
		Use:   "localenv",
		Short: "Launch or manage a local Wazuh instance",
	}
	localenvCmd.AddCommand(newDockerCmd(app))
	return localenvCmd
}

func newDockerCmd(app *App) *cobra.Command {
	var (
		startFlag bool
		stopFlag  bool
		cleanFlag bool
	)

	dockerCmd := &cobra.Command{
		Use:   "docker",
		Short: "Manage a local Wazuh instance in Docker",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !startFlag && !stopFlag && !cleanFlag {
				return cmd.Help()
			}
			mgr, err := app.NewDockerManager(docker.ManagerOptions{
				ConfigPath: app.ConfigPath,
				Out:        cmd.OutOrStdout(),
				ErrOut:     cmd.ErrOrStderr(),
			})
			if err != nil {
				return err
			}
			switch {
			case startFlag:
				return mgr.Start(cmd.Context(), true)
			case stopFlag:
				return mgr.Stop(cmd.Context())
			case cleanFlag:
				return mgr.Clean(cmd.Context())
			default:
				return cmd.Help()
			}
		},
	}

	// Retain legacy flags for backwards compatibility while encouraging subcommands.
	f := dockerCmd.Flags()
	f.BoolVar(&startFlag, "start", false, "spin up wazuh instance (prefer 'localenv docker start')")
	f.BoolVar(&stopFlag, "stop", false, "stop wazuh instance (prefer 'localenv docker stop')")
	f.BoolVar(&cleanFlag, "clean", false, "remove wazuh instance and volumes (prefer 'localenv docker clean')")
	dockerCmd.MarkFlagsMutuallyExclusive("start", "stop", "clean")

	dockerCmd.AddCommand(
		newDockerStartCmd(app),
		newDockerStopCmd(app),
		newDockerCleanCmd(app),
	)
	return dockerCmd
}

func newDockerStartCmd(app *App) *cobra.Command {
	var (
		repoVersion string
		noWait      bool
	)

	cmd := &cobra.Command{
		Use:   "start",
		Short: "Clone wazuh-docker (if needed), generate certs/credentials, and start the local stack",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := app.NewDockerManager(docker.ManagerOptions{
				ConfigPath:  app.ConfigPath,
				RepoVersion: repoVersion,
				Out:         cmd.OutOrStdout(),
				ErrOut:      cmd.ErrOrStderr(),
			})
			if err != nil {
				return err
			}
			return mgr.Start(cmd.Context(), !noWait)
		},
	}

	cmd.Flags().StringVar(&repoVersion, "version", "", "wazuh-docker git tag to clone (e.g. v5.0.0, v4.14.3; default: "+docker.DefaultRepoVersion+")")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "do not wait for the Wazuh dashboard to become ready")
	return cmd
}

func newDockerStopCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "Stop local Wazuh Docker containers while keeping volumes and data",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := app.NewDockerManager(docker.ManagerOptions{
				ConfigPath: app.ConfigPath,
				Out:        cmd.OutOrStdout(),
				ErrOut:     cmd.ErrOrStderr(),
			})
			if err != nil {
				return err
			}
			return mgr.Stop(cmd.Context())
		},
	}
}

func newDockerCleanCmd(app *App) *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:   "clean",
		Short: "Stop containers, remove Docker volumes, and delete ~/.wazuh-docker",
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := confirmAction(cmd, "Remove local Wazuh containers, volumes, and ~/.wazuh-docker?", yes)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("aborted")
			}

			mgr, err := app.NewDockerManager(docker.ManagerOptions{
				ConfigPath: app.ConfigPath,
				Out:        cmd.OutOrStdout(),
				ErrOut:     cmd.ErrOrStderr(),
			})
			if err != nil {
				return err
			}
			return mgr.Clean(cmd.Context())
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}
