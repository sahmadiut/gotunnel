package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
)

// RunSeparator is emitted at process startup and shutdown to visually separate runs in log output.
const RunSeparator = "========================================="

// Config configures structured logging with optional file rotation.
type Config struct {
	Level      string
	Format     string
	File       string
	MaxSizeMB  int
	MaxBackups int
	MaxAgeDays int
	Compress   bool
}

// DefaultConfig returns sensible default logging settings.
func DefaultConfig() Config {
	return Config{
		Level:      "info",
		Format:     "json",
		MaxSizeMB:  50,
		MaxBackups: 5,
		MaxAgeDays: 14,
		Compress:   true,
	}
}

// ParseLevel converts a level string ("debug", "info", "warn", "error") into slog.Level.
func ParseLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q (must be debug, info, warn, or error)", level)
	}
}

// New constructs a configured *slog.Logger and an optional io.Closer (non-nil when logging to a rotating file).
// When File is configured, logs are written to both stderr (for systemd/journald) and the rotating log file.
func New(cfg Config) (*slog.Logger, io.Closer, error) {
	var writer io.Writer = os.Stderr
	var closer io.Closer

	if strings.TrimSpace(cfg.File) != "" {
		maxSize := cfg.MaxSizeMB
		if maxSize <= 0 {
			maxSize = 50
		}
		maxBackups := cfg.MaxBackups
		if maxBackups < 0 {
			maxBackups = 0
		}
		maxAge := cfg.MaxAgeDays
		if maxAge < 0 {
			maxAge = 0
		}
		rotator := &lumberjack.Logger{
			Filename:   cfg.File,
			MaxSize:    maxSize,
			MaxBackups: maxBackups,
			MaxAge:     maxAge,
			Compress:   cfg.Compress,
		}
		writer = io.MultiWriter(os.Stderr, rotator)
		closer = rotator
	}

	logger, err := NewWithWriter(cfg, writer)
	if err != nil {
		if closer != nil {
			_ = closer.Close()
		}
		return nil, nil, err
	}
	return logger, closer, nil
}

// NewWithWriter constructs a configured *slog.Logger writing to w.
func NewWithWriter(cfg Config, w io.Writer) (*slog.Logger, error) {
	if w == nil {
		w = os.Stderr
	}
	lvl, err := ParseLevel(cfg.Level)
	if err != nil {
		return nil, err
	}

	opts := &slog.HandlerOptions{
		Level: lvl,
	}

	var handler slog.Handler
	switch strings.ToLower(strings.TrimSpace(cfg.Format)) {
	case "", "json":
		handler = slog.NewJSONHandler(w, opts)
	case "text":
		handler = slog.NewTextHandler(w, opts)
	default:
		return nil, fmt.Errorf("invalid log format %q (must be json or text)", cfg.Format)
	}

	return slog.New(handler), nil
}

// ConnID returns a structured correlation attribute for a tunnel connection ID.
func ConnID(id string) slog.Attr {
	return slog.String("conn_id", id)
}

// StreamID returns a structured correlation attribute for a multiplexed stream ID.
func StreamID(id uint32) slog.Attr {
	return slog.Uint64("stream_id", uint64(id))
}

// Rule returns a structured correlation attribute for a forwarding rule name.
func Rule(name string) slog.Attr {
	return slog.String("rule", name)
}

// Port returns a structured correlation attribute for a TCP port number.
func Port(port uint16) slog.Attr {
	return slog.Int("port", int(port))
}

// RTTMs returns a structured correlation attribute for round-trip time in milliseconds.
func RTTMs(d time.Duration) slog.Attr {
	return slog.Float64("rtt_ms", float64(d.Microseconds())/1000.0)
}
