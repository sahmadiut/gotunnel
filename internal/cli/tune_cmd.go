package cli

import (
	"context"
	"errors"

	"github.com/sahmadiut/gotunnel/internal/tune"
	"github.com/spf13/cobra"
)

func newTuneCmd() *cobra.Command {
	var (
		check  bool
		revert bool
	)

	cmd := &cobra.Command{
		Use:   "tune",
		Short: "Apply, check, or revert Linux BBR + FQ + high-BDP TCP sysctl settings",
		Long:  "Safely configure reversible Linux kernel TCP tuning (BBR, FQ, 16 MiB socket buffers, MTU probing, no slow-start after idle) via /etc/sysctl.d/99-gotunnel.conf.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if check && revert {
				return errors.New("cannot combine --check and --revert")
			}

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			t := tune.NewTuner()
			out := cmd.OutOrStdout()

			switch {
			case check:
				res, err := t.Check()
				if err != nil {
					return err
				}
				tune.FormatCheck(out, res)
				return nil
			case revert:
				res, err := t.Revert(ctx)
				if err != nil {
					return err
				}
				tune.FormatRevert(out, res)
				return nil
			default:
				res, err := t.Apply(ctx)
				if err != nil {
					return err
				}
				tune.FormatApply(out, res)
				return nil
			}
		},
	}

	cmd.Flags().BoolVar(&check, "check", false, "read-only check of current TCP sysctl settings and ulimit -n")
	cmd.Flags().BoolVar(&revert, "revert", false, "remove GoTunnel sysctl/module drop-ins and reload sysctl --system")
	return cmd
}
