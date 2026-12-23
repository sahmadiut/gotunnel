package cli

import (
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"
)

// Build metadata injected via -ldflags at build time.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print GoTunnel version, build metadata, and Go/dependency versions",
		Run: func(cmd *cobra.Command, _ []string) {
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "GoTunnel %s\n", Version)
			fmt.Fprintf(out, "Commit:     %s\n", Commit)
			fmt.Fprintf(out, "Build Date: %s\n", BuildDate)
			fmt.Fprintf(out, "Go Version: %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)

			if info, ok := debug.ReadBuildInfo(); ok && len(info.Deps) > 0 {
				fmt.Fprintln(out, "Dependencies:")
				for _, dep := range info.Deps {
					fmt.Fprintf(out, "  - %s %s\n", dep.Path, dep.Version)
				}
			}
		},
	}
}
