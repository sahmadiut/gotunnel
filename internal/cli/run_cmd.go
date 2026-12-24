package cli

import (
	"context"
	"errors"
	"fmt"
	"os/signal"
	"strings"
	"syscall"

	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/edge"
	"github.com/sahmadiut/gotunnel/internal/exit"
	"github.com/sahmadiut/gotunnel/internal/logging"
	"github.com/spf13/cobra"
)

// ExitCodeConfigError is EX_CONFIG (78), paired with systemd RestartPreventExitStatus=78
// so invalid configuration does not cause tight restart loops.
const ExitCodeConfigError = 78

// ExitCodeError wraps an error with an explicit process exit status code.
type ExitCodeError struct {
	Code int
	Err  error
}

func (e *ExitCodeError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit status %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitCodeError) Unwrap() error {
	return e.Err
}

func configErr(err error) error {
	if err == nil {
		return nil
	}
	return &ExitCodeError{Code: ExitCodeConfigError, Err: err}
}

func newRunCmd(opts *GlobalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "run",
		Short: "Run GoTunnel in auto-detected mode (edge or exit) from --config",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(opts.ConfigPath) == "" {
				return configErr(errors.New("--config (-c) is required"))
			}
			rawCfg, err := config.LoadFile(opts.ConfigPath)
			if err != nil {
				return configErr(err)
			}
			switch cfg := rawCfg.(type) {
			case *config.EdgeConfig:
				return runEdgeWithConfig(cmd.Context(), cfg, opts.LogLevel)
			case *config.ExitConfig:
				return runExitWithConfig(cmd.Context(), cfg, opts.LogLevel)
			default:
				return configErr(fmt.Errorf("unexpected config type %T", rawCfg))
			}
		},
	}
}

func newEdgeCmd(opts *GlobalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "edge",
		Short: "Run GoTunnel in Edge server mode",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(opts.ConfigPath) == "" {
				return configErr(errors.New("--config (-c) is required"))
			}
			cfg, err := config.LoadEdgeConfig(opts.ConfigPath)
			if err != nil {
				return configErr(err)
			}
			return runEdgeWithConfig(cmd.Context(), cfg, opts.LogLevel)
		},
	}
}

func newExitCmd(opts *GlobalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "exit",
		Short: "Run GoTunnel in Exit client mode",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(opts.ConfigPath) == "" {
				return configErr(errors.New("--config (-c) is required"))
			}
			cfg, err := config.LoadExitConfig(opts.ConfigPath)
			if err != nil {
				return configErr(err)
			}
			return runExitWithConfig(cmd.Context(), cfg, opts.LogLevel)
		},
	}
}

func runEdgeWithConfig(parentCtx context.Context, cfg *config.EdgeConfig, logLevelOverride string) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	logCfg := logging.Config{
		Level:      cfg.Logging.Level,
		Format:     cfg.Logging.Format,
		File:       cfg.Logging.File,
		MaxSizeMB:  cfg.Logging.MaxSizeMB,
		MaxBackups: cfg.Logging.MaxBackups,
		MaxAgeDays: cfg.Logging.MaxAgeDays,
		Compress:   cfg.Logging.Compress,
	}
	if strings.TrimSpace(logLevelOverride) != "" {
		logCfg.Level = logLevelOverride
	}
	logger, closer, err := logging.New(logCfg)
	if err != nil {
		return configErr(err)
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}

	srv, err := edge.NewServer(cfg, nil, logger)
	if err != nil {
		return configErr(err)
	}
	srv.SetBuildInfo(Version, Commit)

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return srv.Run(ctx)
}

func runExitWithConfig(parentCtx context.Context, cfg *config.ExitConfig, logLevelOverride string) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	logCfg := logging.Config{
		Level:      cfg.Logging.Level,
		Format:     cfg.Logging.Format,
		File:       cfg.Logging.File,
		MaxSizeMB:  cfg.Logging.MaxSizeMB,
		MaxBackups: cfg.Logging.MaxBackups,
		MaxAgeDays: cfg.Logging.MaxAgeDays,
		Compress:   cfg.Logging.Compress,
	}
	if strings.TrimSpace(logLevelOverride) != "" {
		logCfg.Level = logLevelOverride
	}
	logger, closer, err := logging.New(logCfg)
	if err != nil {
		return configErr(err)
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}

	cli, err := exit.NewClient(cfg, logger)
	if err != nil {
		return configErr(err)
	}
	cli.SetBuildInfo(Version, Commit)

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return cli.Run(ctx)
}
