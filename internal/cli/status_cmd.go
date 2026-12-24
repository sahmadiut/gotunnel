package cli

import (
	"context"
	"fmt"
	"path/filepath"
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
		Use:   "status [name]",
		Short: "Query runtime health, pool slots, and forwarding stats over the admin Unix socket",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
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

			mgr := configuredServiceManager(cmd)
			if sock == "" && len(args) == 1 {
				resolved, err := mgr.ResolveAdminSocket(args[0])
				if err != nil {
					return err
				}
				sock = resolved
			}

			if sock == "" {
				live := admin.DiscoverLiveSockets(mgr.RunDir)
				switch len(live) {
				case 0:
					return fmt.Errorf("no active GoTunnel instances found in %s (pass -s <socket>, -c <config>, or a service name)", mgr.RunDir)
				case 1:
					sock = live[0]
				default:
					names := make([]string, 0, len(live))
					for _, p := range live {
						base := strings.TrimSuffix(filepath.Base(p), ".sock")
						names = append(names, base)
					}
					return fmt.Errorf("multiple active GoTunnel instances found (%s); run 'gotunnel status <name>'", strings.Join(names, ", "))
				}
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
