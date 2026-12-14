package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/adversitydotdev/wazctl/config"
	"github.com/adversitydotdev/wazctl/internal/instance/local/docker"
	"github.com/adversitydotdev/wazctl/internal/printers"
	"github.com/adversitydotdev/wazctl/models/configurations"
	"github.com/adversitydotdev/wazctl/pkg/actions"
	"github.com/spf13/cobra"
)

// version is set at build time via -ldflags "-X github.com/adversitydotdev/wazctl/cmd.version=..."
var version = "dev"

type dockerLifecycle interface {
	Start(ctx context.Context, waitForDashboard bool) error
	Stop(ctx context.Context) error
	Clean(ctx context.Context) error
}

// App holds global CLI options and injectable dependencies for testing.
type App struct {
	ConfigPath       string
	OutputFormat     string
	Timeout          time.Duration
	Verbose          bool
	SkipVersionCheck bool

	LoadConfig       func(path string) (*configurations.WazuhCtlConfig, error)
	NewWazuhClient   func(ctx context.Context, cfg *configurations.WazuhCtlConfig, opts actions.ClientOptions) (*actions.WazctlClient, error)
	NewIndexerClient func(cfg *configurations.WazuhCtlConfig, opts actions.ClientOptions) (*actions.IndexerClient, error)
	NewDockerManager func(opts docker.ManagerOptions) (dockerLifecycle, error)
}

func defaultApp() *App {
	return &App{
		OutputFormat:     string(printers.FormatTable),
		Timeout:          actions.DefaultTimeout,
		LoadConfig:       config.Load,
		NewWazuhClient:   actions.NewWazctlClient,
		NewIndexerClient: actions.NewIndexerClient,
		NewDockerManager: func(opts docker.ManagerOptions) (dockerLifecycle, error) {
			return docker.NewWazuhDockerManager(opts)
		},
	}
}

func (a *App) clientOptions(cmd *cobra.Command) actions.ClientOptions {
	return actions.ClientOptions{
		Timeout:          a.Timeout,
		SkipVersionCheck: a.SkipVersionCheck,
		Verbose:          a.Verbose,
		ErrOut:           cmd.ErrOrStderr(),
	}
}

func (a *App) wazuhClient(cmd *cobra.Command) (*actions.WazctlClient, error) {
	cfg, err := a.LoadConfig(a.ConfigPath)
	if err != nil {
		return nil, err
	}
	return a.NewWazuhClient(cmd.Context(), cfg, a.clientOptions(cmd))
}

func (a *App) indexerClient(cmd *cobra.Command) (*actions.IndexerClient, error) {
	cfg, err := a.LoadConfig(a.ConfigPath)
	if err != nil {
		return nil, err
	}
	return a.NewIndexerClient(cfg, a.clientOptions(cmd))
}

func (a *App) print(cmd *cobra.Command, value any, table *printers.TableData) error {
	format, err := printers.ParseFormat(a.OutputFormat)
	if err != nil {
		return err
	}
	return printers.Print(cmd.OutOrStdout(), format, value, table)
}

// NewRootCmd constructs a fresh root Cobra command tree with no shared global state.
func NewRootCmd(app *App) *cobra.Command {
	if app == nil {
		app = defaultApp()
	} else {
		def := defaultApp()
		if app.OutputFormat == "" {
			app.OutputFormat = def.OutputFormat
		}
		if app.Timeout == 0 {
			app.Timeout = def.Timeout
		}
		if app.LoadConfig == nil {
			app.LoadConfig = def.LoadConfig
		}
		if app.NewWazuhClient == nil {
			app.NewWazuhClient = def.NewWazuhClient
		}
		if app.NewIndexerClient == nil {
			app.NewIndexerClient = def.NewIndexerClient
		}
		if app.NewDockerManager == nil {
			app.NewDockerManager = def.NewDockerManager
		}
	}

	rootCmd := &cobra.Command{
		Use:   "wazctl",
		Short: "CLI control for Wazuh instances",
		// Reported as e.g. "0.6.0 (built for Wazuh 4.12.0)": the Wazuh version this
		// build supports. See README "Wazuh compatibility".
		Version:       version + " (built for Wazuh " + actions.SupportedWazuhVersion + ")",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	pf := rootCmd.PersistentFlags()
	pf.StringVar(&app.ConfigPath, "config", "", "path to config file (overrides default search and WAZCTL_CONFIG)")
	pf.StringVarP(&app.OutputFormat, "output", "o", app.OutputFormat, "output format: table, json, or yaml")
	pf.DurationVar(&app.Timeout, "timeout", app.Timeout, "HTTP request timeout")
	pf.BoolVar(&app.Verbose, "verbose", false, "enable verbose diagnostic output on stderr")
	pf.BoolVar(&app.SkipVersionCheck, "skip-version-check", false, "skip checking Wazuh server version compatibility")

	rootCmd.AddCommand(
		newInitCmd(app),
		newAgentsCmd(app),
		newGroupsCmd(app),
		newRulesCmd(app),
		newDecodersCmd(app),
		newListsCmd(app),
		newLogtestCmd(app),
		newManagerCmd(app),
		newClusterCmd(app),
		newTasksCmd(app),
		newUserCmd(app),
		newRBACCmd(app),
		newAPICmd(app),
		newTestCmd(app),
		newLocalenvCmd(app),
	)

	// Backwards-compatible top-level aliases for 'init config' and 'init rule'.
	// Constructed as distinct commands so each has its own parent pointer.
	legacyConfig := newInitConfigCmd()
	legacyConfig.Deprecated = "use 'wazctl init config' instead"
	legacyRule := newInitRuleCmd(app)
	legacyRule.Deprecated = "use 'wazctl init rule' instead"
	rootCmd.AddCommand(legacyConfig, legacyRule)

	return rootCmd
}

// Execute runs the CLI with signal cancellation and prints any error to stderr.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := NewRootCmd(nil).ExecuteContext(ctx)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
