package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/sahmadiut/gotunnel/internal/service"
	"github.com/spf13/cobra"
)

// newServiceManager is injectable for deterministic CLI unit tests.
var newServiceManager = func() *service.Manager {
	return service.NewManager()
}

func configuredServiceManager(cmd *cobra.Command) *service.Manager {
	mgr := newServiceManager()
	mgr.Stdin = cmd.InOrStdin()
	mgr.Stdout = cmd.OutOrStdout()
	mgr.Stderr = cmd.ErrOrStderr()
	return mgr
}

func cmdContext(cmd *cobra.Command) context.Context {
	if cmd != nil && cmd.Context() != nil {
		return cmd.Context()
	}
	return context.Background()
}

func newServiceCmd(opts *GlobalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "service",
		Aliases: []string{"svc"},
		Short:   "Manage multi-instance GoTunnel systemd services",
		Long:    "Install, list, inspect logs, start, stop, restart, and remove multiple Edge or Exit systemd services on Linux.",
	}

	cmd.AddCommand(
		newSvcInstallCmd(opts),
		newSvcListCmd(),
		newSvcLogsCmd(),
		newSvcStartCmd(),
		newSvcStopCmd(),
		newSvcRestartCmd(),
		newSvcStatusCmd(),
		newSvcRemoveCmd(),
	)

	return cmd
}

func newSvcInstallCmd(opts *GlobalOptions) *cobra.Command {
	var (
		name  string
		force bool
	)

	cmd := &cobra.Command{
		Use:     "install",
		Aliases: []string{"add"},
		Short:   "Install, enable, and start a GoTunnel systemd service from a config file",
		RunE: func(cmd *cobra.Command, _ []string) error {
			mgr := configuredServiceManager(cmd)
			info, err := mgr.Install(cmdContext(cmd), service.InstallOptions{
				ConfigPath: opts.ConfigPath,
				Name:       name,
				Force:      force,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Installed and started %s (%s) using %s\n", info.Name, info.UnitName, info.ConfigPath)
			return nil
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "custom instance name (^[a-zA-Z0-9_-]+$; inferred from config if omitted)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing systemd unit file")
	return cmd
}

func newSvcListCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List all installed GoTunnel systemd services (running and stopped)",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mgr := configuredServiceManager(cmd)
			units, err := mgr.List(cmdContext(cmd))
			if err != nil {
				return err
			}
			service.FormatListTable(cmd.OutOrStdout(), units)
			return nil
		},
	}
}

func newSvcLogsCmd() *cobra.Command {
	var (
		follow bool
		lines  int
	)

	cmd := &cobra.Command{
		Use:     "logs [name]",
		Aliases: []string{"log", "l"},
		Short:   "View or stream journalctl logs for a GoTunnel service",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var name string
			if len(args) == 1 {
				name = args[0]
			}
			mgr := configuredServiceManager(cmd)
			return mgr.Logs(cmdContext(cmd), name, follow, lines)
		},
	}

	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "follow log output in real time")
	cmd.Flags().IntVarP(&lines, "lines", "n", 100, "number of recent log lines to show")
	return cmd
}

func newSvcStartCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "start [name]",
		Short: "Start a GoTunnel systemd service",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var name string
			if len(args) == 1 {
				name = args[0]
			}
			mgr := configuredServiceManager(cmd)
			started, err := mgr.Start(cmdContext(cmd), name)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Started %s (%s)\n", started, service.UnitName(started))
			return nil
		},
	}
}

func newSvcStopCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "stop [name|all]",
		Short: "Stop a GoTunnel systemd service (or 'all' installed services)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var name string
			if len(args) == 1 {
				name = args[0]
			}
			mgr := configuredServiceManager(cmd)
			stopped, err := mgr.Stop(cmdContext(cmd), name)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Stopped %s\n", strings.Join(stopped, ", "))
			return nil
		},
	}
}

func newSvcRestartCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "restart [name|all]",
		Aliases: []string{"rs"},
		Short:   "Restart a GoTunnel systemd service (or 'all' installed services)",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var name string
			if len(args) == 1 {
				name = args[0]
			}
			mgr := configuredServiceManager(cmd)
			restarted, err := mgr.Restart(cmdContext(cmd), name)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Restarted %s\n", strings.Join(restarted, ", "))
			return nil
		},
	}
}

func newSvcStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "status [name]",
		Aliases: []string{"st"},
		Short:   "Show systemd status and live admin socket summary for a GoTunnel service",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var name string
			if len(args) == 1 {
				name = args[0]
			}
			mgr := configuredServiceManager(cmd)
			return mgr.Status(cmdContext(cmd), name)
		},
	}
}

func newSvcRemoveCmd() *cobra.Command {
	var (
		purge bool
		yes   bool
		force bool
	)

	cmd := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"remove", "del"},
		Short:   "Stop, disable, and remove a GoTunnel systemd service",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr := configuredServiceManager(cmd)
			if err := mgr.Remove(cmdContext(cmd), service.RemoveOptions{
				Name:  args[0],
				Purge: purge,
				Yes:   yes,
				Force: force,
			}); err != nil {
				return err
			}
			norm, _ := service.NormalizeName(args[0])
			if norm == "" {
				norm = args[0]
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed %s (%s)\n", norm, service.UnitName(norm))
			return nil
		},
	}

	cmd.Flags().BoolVar(&purge, "purge", false, "also remove unshared config, inner cert/key, log, and socket files")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation prompt when using --purge")
	cmd.Flags().BoolVar(&force, "force", false, "remove unit even if missing the managed header")
	return cmd
}
