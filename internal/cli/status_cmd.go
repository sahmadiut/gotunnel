package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newStatusCmd(_ *GlobalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Query runtime health, pool slots, and forwarding stats over the admin Unix socket",
		RunE: func(_ *cobra.Command, _ []string) error {
			return fmt.Errorf("gotunnel status is not yet implemented (scheduled for Phase 4)")
		},
	}
}
