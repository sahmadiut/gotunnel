package cli

import (
	"github.com/spf13/cobra"
)

// GlobalOptions holds persistent root CLI flags.
type GlobalOptions struct {
	ConfigPath string
	LogLevel   string
}

// NewRootCmd constructs the GoTunnel Cobra root command and attaches all subcommands.
func NewRootCmd() *cobra.Command {
	opts := &GlobalOptions{}

	root := &cobra.Command{
		Use:           "gotunnel",
		Short:         "GoTunnel — ECH-enabled reverse TCP tunnel",
		Long:          "GoTunnel is a single-binary Edge/Exit reverse TCP tunnel with static ECH, uTLS, decoy fallback, and multiplexed connection pooling.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().StringVarP(&opts.ConfigPath, "config", "c", "", "path to YAML configuration file")
	root.PersistentFlags().StringVar(&opts.LogLevel, "log-level", "", "override log level (debug|info|warn|error)")

	root.AddCommand(
		newInitCmd(),
		newTokenCmd(),
		newVersionCmd(),
		newRunCmd(opts),
		newEdgeCmd(opts),
		newExitCmd(opts),
		newStatusCmd(opts),
		newPingCmd(opts),
		newServiceCmd(opts),
		newTuneCmd(),
		newProbeCmd(),
	)

	return root
}

// Execute runs the root CLI command.
func Execute() error {
	return NewRootCmd().Execute()
}
