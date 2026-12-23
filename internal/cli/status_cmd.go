package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/spf13/cobra"
)

func newStatusCmd(opts *GlobalOptions) *cobra.Command {
	var (
		socketPath string
		verbose    bool
		asJSON     bool
	)

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Query runtime health, pool slots, and forwarding stats over the admin Unix socket",
		RunE: func(cmd *cobra.Command, _ []string) error {
			sock := strings.TrimSpace(socketPath)
			if sock == "" && strings.TrimSpace(opts.ConfigPath) != "" {
				if rawCfg, err := config.LoadFile(opts.ConfigPath); err == nil {
					switch cfg := rawCfg.(type) {
					case *config.EdgeConfig:
						sock = cfg.Listen.AdminSocket
					case *config.ExitConfig:
						sock = cfg.Server.AdminSocket
					}
				}
			}
			if sock == "" {
				// Auto-detect standard Edge or Exit socket path.
				for _, candidate := range []string{"/run/gotunnel/edge.sock", "/run/gotunnel/exit.sock"} {
					if _, err := os.Stat(candidate); err == nil {
						sock = candidate
						break
					}
				}
			}
			if sock == "" {
				sock = "/run/gotunnel/edge.sock"
			}

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			client := admin.NewClient(sock)
			st, err := client.FetchStatus(ctx, verbose)
			if err != nil {
				return fmt.Errorf("query status: %w", err)
			}

			out := cmd.OutOrStdout()
			if asJSON {
				return admin.FormatJSON(out, st)
			}
			admin.FormatTable(out, st, verbose)
			return nil
		},
	}

	cmd.Flags().StringVarP(&socketPath, "socket", "s", "", "path to GoTunnel admin Unix socket")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "include per-port breakdown for active range ports")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw indented JSON status output")
	return cmd
}
