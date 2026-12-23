package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newRunCmd(_ *GlobalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "run",
		Short: "Run GoTunnel in auto-detected mode (edge or exit) from --config",
		RunE: func(_ *cobra.Command, _ []string) error {
			return fmt.Errorf("gotunnel run is not yet implemented (scheduled for Phase 3)")
		},
	}
}

func newEdgeCmd(_ *GlobalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "edge",
		Short: "Run GoTunnel in Edge server mode",
		RunE: func(_ *cobra.Command, _ []string) error {
			return fmt.Errorf("gotunnel edge is not yet implemented (scheduled for Phase 3)")
		},
	}
}

func newExitCmd(_ *GlobalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "exit",
		Short: "Run GoTunnel in Exit client mode",
		RunE: func(_ *cobra.Command, _ []string) error {
			return fmt.Errorf("gotunnel exit is not yet implemented (scheduled for Phase 3)")
		},
	}
}
