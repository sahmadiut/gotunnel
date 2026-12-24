package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/spf13/cobra"
)

const minWatchInterval = 200 * time.Millisecond

// isTerminal reports whether w is an interactive terminal (TTY).
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// colorEnabled returns true when writing to a TTY and NO_COLOR is not set.
func colorEnabled(tty bool) bool {
	if !tty {
		return false
	}
	_, disabled := os.LookupEnv("NO_COLOR")
	return !disabled
}

// resolveAdminSocket resolves the target admin Unix socket using -s, -c, [name], or auto-discovery.
func resolveAdminSocket(cmd *cobra.Command, opts *GlobalOptions, socketPath string, args []string, cmdName string) (string, error) {
	sock := strings.TrimSpace(socketPath)
	if sock == "" && opts != nil && strings.TrimSpace(opts.ConfigPath) != "" {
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
			return "", err
		}
		sock = resolved
	}

	if sock == "" {
		live := admin.DiscoverLiveSockets(mgr.RunDir)
		switch len(live) {
		case 0:
			return "", fmt.Errorf("no active GoTunnel instances found in %s (pass -s <socket>, -c <config>, or a service name)", mgr.RunDir)
		case 1:
			sock = live[0]
		default:
			names := make([]string, 0, len(live))
			for _, p := range live {
				base := strings.TrimSuffix(filepath.Base(p), ".sock")
				names = append(names, base)
			}
			return "", fmt.Errorf("multiple active GoTunnel instances found (%s); run 'gotunnel %s <name>'", strings.Join(names, ", "), cmdName)
		}
	}
	return sock, nil
}

func newStatusCmd(opts *GlobalOptions) *cobra.Command {
	var (
		socketPath string
		verbose    bool
		asJSON     bool
		watch      bool
		interval   time.Duration
	)

	cmd := &cobra.Command{
		Use:   "status [name]",
		Short: "Query runtime health, pool slots, and forwarding stats over the admin Unix socket",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sock, err := resolveAdminSocket(cmd, opts, socketPath, args, "status")
			if err != nil {
				return err
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}

			client := admin.NewClient(sock)
			out := cmd.OutOrStdout()
			tty := isTerminal(out)
			useColor := colorEnabled(tty)

			if !watch {
				st, err := client.FetchStatus(baseCtx, verbose)
				if err != nil {
					return fmt.Errorf("query status: %w", err)
				}
				if asJSON {
					return admin.FormatJSON(out, st)
				}
				admin.FormatDashboard(out, st, admin.RenderOptions{Verbose: verbose, Color: useColor})
				return nil
			}

			if interval < minWatchInterval {
				interval = minWatchInterval
			}
			ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			return runStatusWatch(ctx, client, out, sock, verbose, asJSON, tty, useColor, interval)
		},
	}

	cmd.Flags().StringVarP(&socketPath, "socket", "s", "", "path to GoTunnel admin Unix socket")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "include per-session table and active range ports")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON status output (compact NDJSON with --watch)")
	cmd.Flags().BoolVarP(&watch, "watch", "w", false, "continuously refresh the live status dashboard")
	cmd.Flags().DurationVar(&interval, "interval", 2*time.Second, "refresh interval for --watch mode")
	return cmd
}

type unreachableWatchJSON struct {
	State     string `json:"state"`
	Socket    string `json:"socket"`
	Timestamp string `json:"timestamp"`
	Error     string `json:"err"`
}

func runStatusWatch(
	ctx context.Context,
	client *admin.Client,
	out io.Writer,
	sock string,
	verbose bool,
	asJSON bool,
	tty bool,
	useColor bool,
	interval time.Duration,
) error {
	if !asJSON && tty {
		_, _ = io.WriteString(out, "\033[?25l\033[2J")
		defer func() { _, _ = io.WriteString(out, "\033[?25h") }()
	}

	renderOnce := func(first bool) {
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		st, err := client.FetchStatus(reqCtx, verbose)
		cancel()

		if asJSON {
			if err != nil {
				line, _ := json.Marshal(unreachableWatchJSON{
					State:     "unreachable",
					Socket:    sock,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
					Error:     err.Error(),
				})
				_, _ = fmt.Fprintf(out, "%s\n", line)
				return
			}
			_ = admin.FormatCompactJSON(out, st)
			return
		}

		var buf bytes.Buffer
		if err != nil {
			renderUnreachableFrame(&buf, sock, interval, err, useColor)
		} else {
			admin.FormatDashboard(&buf, st, admin.RenderOptions{Verbose: verbose, Color: useColor})
			_, _ = fmt.Fprintf(&buf, "\nUpdated %s (every %s) — Ctrl+C to exit\n",
				time.Now().Format("15:04:05"), interval)
		}

		if tty {
			_, _ = io.WriteString(out, "\033[H")
			_, _ = out.Write(buf.Bytes())
			_, _ = io.WriteString(out, "\033[J")
		} else {
			if !first {
				_, _ = io.WriteString(out, "\n")
			}
			_, _ = out.Write(buf.Bytes())
		}
	}

	renderOnce(true)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			renderOnce(false)
		}
	}
}

func renderUnreachableFrame(w io.Writer, sock string, interval time.Duration, err error, useColor bool) {
	badge := "unreachable"
	if useColor {
		badge = "\033[31m\033[1m✖ unreachable\033[0m"
	}
	name := strings.TrimSuffix(filepath.Base(sock), ".sock")
	_, _ = fmt.Fprintf(w, "GoTunnel %s  %s\n", name, badge)
	_, _ = fmt.Fprintf(w, "Socket: %s\n", sock)
	_, _ = fmt.Fprintf(w, "Error:  %v\n", err)
	_, _ = fmt.Fprintf(w, "\nRetrying every %s (%s) — Ctrl+C to exit\n", interval, time.Now().Format("15:04:05"))
}
